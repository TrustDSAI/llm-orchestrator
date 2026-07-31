import argparse
import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


GITHUB_API_BASE = "https://api.github.com"
DEFAULT_BRANCH_REGEX = r"^(baseline|CWE-\d+-Injected)$"


@dataclass(frozen=True)
class HistoryEntry:
    started_at_utc: datetime
    target_branch: str


@dataclass(frozen=True)
class WorkflowRun:
    id: int
    run_number: int
    name: str
    head_branch: str
    created_at: datetime
    artifacts_url: str


@dataclass(frozen=True)
class ArtifactEntry:
    id: int
    name: str
    archive_download_url: str
    expired: bool


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download GitHub Actions artifacts for benchmark branches and organize them into results folders."
    )
    parser.add_argument(
        "--repo",
        required=True,
        help="GitHub repository in owner/name form.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("results"),
        help="Destination directory for organized artifacts.",
    )
    parser.add_argument(
        "--token",
        default=os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN"),
        help="GitHub API token. Defaults to GITHUB_TOKEN or GH_TOKEN.",
    )
    parser.add_argument(
        "--history-json",
        type=Path,
        default=Path("reports") / "orchestrator_metrics_history.json",
        help="Optional orchestrator metrics history JSON used to map branches into scenario folders and attempts.",
    )
    parser.add_argument(
        "--baseline-branch",
        default="baseline",
        help="Branch name to treat as the baseline scenario.",
    )
    parser.add_argument(
        "--branch-regex",
        default=DEFAULT_BRANCH_REGEX,
        help="Regex used to select benchmark branches when no history JSON is provided.",
    )
    parser.add_argument(
        "--include-expired",
        action="store_true",
        help="Include expired artifacts in the download scan. They will usually fail to download.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite existing files in the output directory.",
    )
    parser.add_argument(
        "--auth-scheme",
        choices=["auto", "bearer", "token"],
        default="auto",
        help="Authorization header style to use for GitHub API and artifact downloads.",
    )
    parser.add_argument(
        "--min-run-number",
        type=int,
        default=1,
        help="Only download artifacts from workflow run number this value or newer.",
    )
    return parser.parse_args()


def parse_iso_datetime(value: Any) -> datetime:
    text = str(value or "").strip()
    if not text:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def load_history(path: Path | None) -> list[HistoryEntry]:
    if not path or not path.exists():
        return []

    with path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)

    entries: list[HistoryEntry] = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        branch = str(item.get("target_branch", "")).strip()
        if not branch:
            continue
        entries.append(
            HistoryEntry(
                started_at_utc=parse_iso_datetime(item.get("started_at_utc")),
                target_branch=branch,
            )
        )

    return sorted(entries, key=lambda row: row.started_at_utc)


def build_headers(token: str | None, auth_scheme: str = "auto") -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "thesis-orchestrator-artifact-downloader",
    }
    if token:
        if auth_scheme == "token":
            headers["Authorization"] = f"token {token}"
        else:
            headers["Authorization"] = f"Bearer {token}"
    return headers


def github_api_request(url: str, token: str | None, auth_scheme: str = "auto") -> Any:
    request = urllib.request.Request(url, headers=build_headers(token, auth_scheme))
    with urllib.request.urlopen(request) as response:
        payload = response.read()
        content_type = response.headers.get("Content-Type", "")

    if "json" in content_type.lower() or payload[:1] in {b"{", b"["}:
        return json.loads(payload.decode("utf-8"))
    return payload


def paginate_collection(url: str, token: str | None, collection_key: str, auth_scheme: str = "auto") -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    page = 1
    while True:
        separator = "&" if "?" in url else "?"
        page_url = f"{url}{separator}per_page=100&page={page}"
        payload = github_api_request(page_url, token, auth_scheme)
        if not isinstance(payload, dict):
            break
        batch = payload.get(collection_key) or []
        if not isinstance(batch, list) or not batch:
            break
        items.extend(item for item in batch if isinstance(item, dict))
        if len(batch) < 100:
            break
        page += 1
    return items


def fetch_workflow_runs(repo: str, token: str | None, auth_scheme: str = "auto") -> list[WorkflowRun]:
    url = f"{GITHUB_API_BASE}/repos/{repo}/actions/runs"
    raw_runs = paginate_collection(url, token, "workflow_runs", auth_scheme)
    print(f"[*] Found {len(raw_runs)} workflow runs for {repo}")

    runs: list[WorkflowRun] = []
    for item in raw_runs:
        try:
            runs.append(
                WorkflowRun(
                    id=int(item["id"]),
                    run_number=int(item.get("run_number", 0)),
                    name=str(item.get("name", "")),
                    head_branch=str(item.get("head_branch", "")),
                    created_at=parse_iso_datetime(item.get("created_at")),
                    artifacts_url=str(item["artifacts_url"]),
                )
            )
        except Exception:
            continue
    return sorted(runs, key=lambda row: row.created_at)


def fetch_run_artifacts(artifacts_url: str, token: str | None, auth_scheme: str = "auto") -> list[ArtifactEntry]:
    payload = github_api_request(artifacts_url, token, auth_scheme)
    artifacts: list[ArtifactEntry] = []
    if not isinstance(payload, dict):
        return artifacts

    for item in payload.get("artifacts") or []:
        if not isinstance(item, dict):
            continue
        try:
            artifacts.append(
                ArtifactEntry(
                    id=int(item["id"]),
                    name=str(item.get("name", "")),
                    archive_download_url=str(item["archive_download_url"]),
                    expired=bool(item.get("expired", False)),
                )
            )
        except Exception:
            continue

    return artifacts


def sanitize_folder_name(value: str) -> str:
    text = value.strip().lower()
    text = re.sub(r"[^a-z0-9._-]+", "-", text)
    text = re.sub(r"-{2,}", "-", text).strip("-_.")
    return text or "unknown"


def scenario_folder_from_branch(branch: str, baseline_branch: str) -> str:
    if branch.casefold() == baseline_branch.casefold():
        return "baseline"

    match = re.search(r"cwe-(\d+)", branch, re.IGNORECASE)
    if match:
        return f"cwe-{match.group(1)}"

    return sanitize_folder_name(branch)


def build_attempt_labels(entries: list[WorkflowRun]) -> dict[int, str]:
    """
    Assign base/retry labels by chronological order.

    The first run for a branch becomes `base`; subsequent runs become
    `retry_1`, `retry_2`, and so on. This gives the downloader a structure that
    matches the normalized analysis scripts.
    """

    attempt_labels: dict[int, str] = {}
    per_branch: dict[str, list[WorkflowRun]] = defaultdict(list)
    for run in entries:
        per_branch[run.head_branch].append(run)

    for branch, runs in per_branch.items():
        runs_sorted = sorted(runs, key=lambda row: row.created_at)
        for index, run in enumerate(runs_sorted):
            if index == 0:
                attempt_labels[run.id] = "base"
            else:
                attempt_labels[run.id] = f"retry_{index}"
    return attempt_labels


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    with zipfile.ZipFile(zip_path, "r") as archive:
        for member in archive.infolist():
            member_path = Path(member.filename)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise RuntimeError(f"Unsafe archive member path: {member.filename}")
        archive.extractall(dest_dir)


class StripAuthOnRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    GitHub artifact downloads usually redirect to a signed blob URL.

    The initial request needs authorization, but the redirected blob request
    must not carry the Authorization header or the signature can be rejected.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        headers_dict = dict(req.headers.items())
        headers_dict.pop("Authorization", None)
        return urllib.request.Request(
            newurl,
            headers=headers_dict,
            origin_req_host=req.origin_req_host,
            unverifiable=True,
            method=req.get_method(),
        )


def download_file(url: str, token: str | None, destination: Path) -> None:
    last_error: Exception | None = None
    opener = urllib.request.build_opener(StripAuthOnRedirectHandler())

    for auth_scheme in ("Bearer", "token", "") if token else ("",):
        headers = build_headers(token, auth_scheme.lower() if auth_scheme else "auto")
        request = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(request) as response, destination.open("wb") as handle:
                shutil.copyfileobj(response, handle)
            return
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code not in {401, 403}:
                raise
        except Exception as exc:
            last_error = exc

    if last_error:
        raise last_error


def select_relevant_runs(
    runs: list[WorkflowRun],
    history: list[HistoryEntry],
    branch_regex: str,
    baseline_branch: str,
    min_run_number: int,
) -> list[WorkflowRun]:
    runs = [run for run in runs if run.run_number >= min_run_number]

    if history:
        allowed = {entry.target_branch.casefold() for entry in history}
        allowed.add(baseline_branch.casefold())
        return [run for run in runs if run.head_branch.casefold() in allowed]

    pattern = re.compile(branch_regex, re.IGNORECASE)
    return [run for run in runs if pattern.search(run.head_branch or "")]


def organize_runs(runs: list[WorkflowRun], baseline_branch: str, history: list[HistoryEntry]) -> dict[str, dict[int, str]]:
    """
    Map workflow run IDs to scenario folders and attempt labels.

    History data is used when available so the mapping matches the benchmark
    chronology. Otherwise we infer the scenario from the branch name.
    """

    runs_by_scenario: dict[str, list[WorkflowRun]] = defaultdict(list)
    if history:
        for run in runs:
            scenario = scenario_folder_from_branch(run.head_branch, baseline_branch)
            runs_by_scenario[scenario].append(run)
    else:
        for run in runs:
            scenario = scenario_folder_from_branch(run.head_branch, baseline_branch)
            runs_by_scenario[scenario].append(run)

    run_map: dict[str, dict[int, str]] = {}
    for scenario, scenario_runs in runs_by_scenario.items():
        attempt_labels = build_attempt_labels(scenario_runs)
        run_map[scenario] = attempt_labels
    return run_map


def ensure_clean_directory(path: Path, overwrite: bool) -> None:
    if path.exists() and overwrite:
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def download_artifacts_for_run(
    run: WorkflowRun,
    scenario_folder: str,
    attempt_label: str,
    token: str | None,
    auth_scheme: str,
    output_dir: Path,
    include_expired: bool,
) -> list[tuple[str, Path]]:
    downloaded: list[tuple[str, Path]] = []
    artifacts = fetch_run_artifacts(run.artifacts_url, token, auth_scheme)
    attempt_root = output_dir / scenario_folder / attempt_label
    attempt_root.mkdir(parents=True, exist_ok=True)

    for artifact in artifacts:
        if artifact.expired and not include_expired:
            continue

        artifact_dir = attempt_root / sanitize_folder_name(artifact.name or f"artifact-{artifact.id}")
        artifact_dir.mkdir(parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory() as tmpdir:
            zip_path = Path(tmpdir) / f"{artifact.id}.zip"
            try:
                download_file(artifact.archive_download_url, token, zip_path)
                safe_extract_zip(zip_path, artifact_dir)
                downloaded.append((artifact.name, artifact_dir))
            except urllib.error.HTTPError as exc:
                if exc.code == 401:
                    print(
                        f"[warn] Failed to download artifact {artifact.name} for run {run.id}: {exc}. "
                        "This usually means the token does not have access to the artifact repo or is missing Actions read permissions.",
                        file=sys.stderr,
                    )
                else:
                    print(f"[warn] Failed to download artifact {artifact.name} for run {run.id}: {exc}", file=sys.stderr)
            except Exception as exc:
                print(f"[warn] Failed to extract artifact {artifact.name} for run {run.id}: {exc}", file=sys.stderr)

    return downloaded


def write_manifest(manifest_path: Path, rows: list[dict[str, Any]]) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "run_id",
                "workflow_name",
                "head_branch",
                "scenario_folder",
                "attempt_label",
                "artifact_name",
                "artifact_dir",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    args = parse_args()
    if not args.token:
        raise SystemExit("Missing GitHub token. Set GITHUB_TOKEN, GH_TOKEN, or pass --token.")

    history = load_history(args.history_json)
    ensure_clean_directory(args.output_dir, args.overwrite)

    print(f"[*] Fetching workflow runs for {args.repo}...")
    workflow_runs = fetch_workflow_runs(args.repo, args.token, args.auth_scheme)
    relevant_runs = select_relevant_runs(
        workflow_runs,
        history,
        args.branch_regex,
        args.baseline_branch,
        args.min_run_number,
    )
    if not relevant_runs:
        raise SystemExit("No matching workflow runs found.")

    organized = organize_runs(relevant_runs, args.baseline_branch, history)
    run_lookup = {run.id: run for run in relevant_runs}

    manifest_rows: list[dict[str, Any]] = []
    downloaded_artifacts = 0

    for scenario, run_ids_to_attempts in organized.items():
        scenario_runs = [run_lookup[run_id] for run_id in sorted(run_ids_to_attempts.keys())]
        for run in sorted(scenario_runs, key=lambda row: row.created_at):
            attempt_label = run_ids_to_attempts[run.id]
            print(f"[*] Downloading {run.head_branch} -> {scenario}/{attempt_label} (run {run.id})")
            downloaded = download_artifacts_for_run(
                run=run,
                scenario_folder=scenario,
                attempt_label=attempt_label,
                token=args.token,
                auth_scheme=args.auth_scheme,
                output_dir=args.output_dir,
                include_expired=args.include_expired,
            )
            for artifact_name, artifact_dir in downloaded:
                manifest_rows.append(
                    {
                        "run_id": run.id,
                        "workflow_name": run.name,
                        "head_branch": run.head_branch,
                        "scenario_folder": scenario,
                        "attempt_label": attempt_label,
                        "artifact_name": artifact_name,
                        "artifact_dir": str(artifact_dir),
                    }
                )
            downloaded_artifacts += len(downloaded)

    write_manifest(args.output_dir / "artifact_manifest.csv", manifest_rows)
    print(f"[+] Downloaded {downloaded_artifacts} artifacts into {args.output_dir}")
    print(f"[+] Wrote manifest to {args.output_dir / 'artifact_manifest.csv'}")
    print("[+] You can now run normalize_scanner_results.py against the organized output.")


if __name__ == "__main__":
    main()
