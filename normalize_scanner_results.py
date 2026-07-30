import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlparse


SCANNER_SAST = "sast"
SCANNER_SARIF = "sarif"


@dataclass(frozen=True)
class FindingFingerprint:
    """
    Canonical identity for a scanner finding.

    We keep the key intentionally small and stable:
    - scanner type: keeps SARIF and SAST findings separate
    - rule id: the check/rule identifier reported by the scanner
    - normalized file path: canonicalized report path
    - line bucket: exact line when available, otherwise a coarser fallback

    The fallback line bucket helps when the same issue is reported with minor
    line drift between runs, while still preserving the file + rule identity.
    """

    scanner_type: str
    rule_id: str
    file_path: str
    line_bucket: str

    def as_string(self) -> str:
        return "|".join((self.scanner_type, self.rule_id, self.file_path, self.line_bucket))


@dataclass
class FindingRecord:
    scanner_type: str
    rule_id: str
    file_path: str
    line_number: int | None
    cwe: str | None
    fingerprint: FindingFingerprint
    coarse_fingerprint: FindingFingerprint


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        return json.load(handle)


def safe_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        match = re.search(r"-?\d+", value.strip())
        if match:
            try:
                return int(match.group(0))
            except ValueError:
                return None
    return None


def normalize_path(raw_path: Any) -> str:
    """
    Normalize report paths into a comparable form.

    Handles:
    - file:/// URIs
    - Windows backslashes
    - percent encoding
    - surrounding quotes
    """

    if raw_path is None:
        return ""

    text = str(raw_path).strip().strip('"').strip("'")
    if not text:
        return ""

    parsed = urlparse(text)
    if parsed.scheme == "file":
        # Windows file URIs may have a netloc + path; normalize both.
        text = unquote(parsed.path or "")
        if parsed.netloc:
            text = f"{parsed.netloc}{text}"
    elif parsed.scheme and parsed.scheme != "file":
        # For non-file URIs, keep the raw text. Scanner outputs sometimes use
        # opaque path-like strings that should not be URL-decoded further.
        text = unquote(text)
    else:
        text = unquote(text)

    text = text.replace("\\", "/")
    text = re.sub(r"^/+([A-Za-z]:/)", r"\1", text)
    text = re.sub(r"/+", "/", text)
    return text.casefold()


def expected_cwe_from_folder(folder_name: str) -> str | None:
    match = re.search(r"cwe-(\d+)", folder_name, re.IGNORECASE)
    if not match:
        return None
    return f"CWE-{match.group(1)}"


def iter_candidate_files(folder: Path) -> Iterable[Path]:
    if not folder.exists() or not folder.is_dir():
        return []
    # Scan recursively because some pipelines drop reports into nested folders.
    return sorted(
        path
        for path in folder.rglob("*")
        if path.is_file() and path.suffix.lower() in {".json", ".sarif"}
    )


def get_nested_value(data: Any, *path: str) -> Any:
    current = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def first_non_empty(*values: Any) -> Any:
    for value in values:
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        if isinstance(value, (list, tuple, set, dict)) and not value:
            continue
        return value
    return None


def extract_rule_id_sarif(result: dict[str, Any]) -> str:
    return str(first_non_empty(result.get("ruleId"), result.get("rule"), "unknown"))


def extract_sarif_location(result: dict[str, Any]) -> tuple[str, int | None]:
    locations = result.get("locations") or []
    for location in locations:
        if not isinstance(location, dict):
            continue
        physical = location.get("physicalLocation") or {}
        artifact = physical.get("artifactLocation") or {}
        uri = normalize_path(artifact.get("uri"))

        region = physical.get("region") or {}
        line_number = safe_int(first_non_empty(region.get("startLine"), region.get("endLine")))
        if uri:
            return uri, line_number
    return "", None


def extract_rule_id_sast(result: dict[str, Any]) -> str:
    return str(
        first_non_empty(
            result.get("check_id"),
            result.get("rule_id"),
            result.get("ruleId"),
            result.get("rule"),
            result.get("id"),
            "unknown",
        )
    )


def extract_sast_location(result: dict[str, Any]) -> tuple[str, int | None]:
    path = normalize_path(first_non_empty(result.get("path"), result.get("file"), result.get("filename")))

    candidate_lines = [
        result.get("line"),
        result.get("start_line"),
        result.get("startLine"),
        result.get("line_number"),
        result.get("start"),
        get_nested_value(result, "start", "line"),
        get_nested_value(result, "location", "line"),
        get_nested_value(result, "extra", "lines"),
    ]

    line_number = None
    for candidate in candidate_lines:
        if isinstance(candidate, list) and candidate:
            line_number = safe_int(candidate[0])
        else:
            line_number = safe_int(candidate)
        if line_number is not None:
            break

    return path, line_number


def extract_cwe_text(value: Any) -> str | None:
    if value is None:
        return None

    if isinstance(value, str):
        match = re.search(r"\bCWE-\d+\b", value, re.IGNORECASE)
        return match.group(0).upper() if match else value.strip() or None

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        cwe_id = int(value)
        return f"CWE-{cwe_id}"

    if isinstance(value, dict):
        for key in ("cwe", "cwe_id", "cweId", "id", "name", "title", "text"):
            nested = extract_cwe_text(value.get(key))
            if nested:
                return nested
        return None

    if isinstance(value, (list, tuple, set)):
        for item in value:
            nested = extract_cwe_text(item)
            if nested:
                return nested
        return None

    text = str(value).strip()
    match = re.search(r"\bCWE-\d+\b", text, re.IGNORECASE)
    return match.group(0).upper() if match else (text or None)


def cwe_from_sast_result(result: dict[str, Any]) -> str | None:
    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}
    for candidate in (
        metadata.get("cwe"),
        metadata.get("cwe_id"),
        metadata.get("cweId"),
        result.get("cwe"),
        result.get("cwe_id"),
    ):
        text = extract_cwe_text(candidate)
        if text and re.search(r"\bCWE-\d+\b", text, re.IGNORECASE):
            return text.upper()
    return None


def cwe_from_sarif_result(result: dict[str, Any], run: dict[str, Any]) -> str | None:
    rule_id = extract_rule_id_sarif(result)
    rule_catalog = collect_sarif_rule_catalog(run)
    rule = rule_catalog.get(rule_id)
    if not rule:
        return None

    properties = rule.get("properties") or {}
    tags = properties.get("tags") or []
    for tag in tags:
        text = extract_cwe_text(tag)
        if text and re.search(r"\bCWE-\d+\b", text, re.IGNORECASE):
            return text.upper()

    for candidate in (
        properties.get("cwe"),
        properties.get("cweId"),
        properties.get("cwe_id"),
        rule.get("name"),
        rule.get("fullDescription", {}).get("text"),
        rule.get("shortDescription", {}).get("text"),
    ):
        text = extract_cwe_text(candidate)
        if text and re.search(r"\bCWE-\d+\b", text, re.IGNORECASE):
            return text.upper()
    return None


def collect_sarif_rule_catalog(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    catalog: dict[str, dict[str, Any]] = {}

    def add_rule(rule: dict[str, Any]) -> None:
        rule_id = rule.get("id")
        if rule_id:
            catalog[str(rule_id)] = rule

    driver = (run.get("tool") or {}).get("driver") or {}
    for rule in driver.get("rules") or []:
        if isinstance(rule, dict):
            add_rule(rule)

    for extension in (run.get("tool") or {}).get("extensions") or []:
        for rule in extension.get("rules") or []:
            if isinstance(rule, dict):
                add_rule(rule)

    return catalog


def collect_sarif_findings(path: Path, data: Any) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    runs = data.get("runs") if isinstance(data, dict) else None
    if not isinstance(runs, list):
        return findings

    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results") or []
        for result in results:
            if not isinstance(result, dict):
                continue
            rule_id = extract_rule_id_sarif(result)
            file_path, line_number = extract_sarif_location(result)
            cwe = cwe_from_sarif_result(result, run)
            fingerprint, coarse = build_fingerprints(SCANNER_SARIF, rule_id, file_path, line_number)
            findings.append(
                FindingRecord(
                    scanner_type=SCANNER_SARIF,
                    rule_id=rule_id,
                    file_path=file_path,
                    line_number=line_number,
                    cwe=cwe,
                    fingerprint=fingerprint,
                    coarse_fingerprint=coarse,
                )
            )
    return findings


def collect_sast_findings(path: Path, data: Any) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    result_sets: list[list[dict[str, Any]]] = []

    if isinstance(data, dict):
        for key in ("results", "issues", "vulnerabilities", "findings"):
            value = data.get(key)
            if isinstance(value, list):
                result_sets.append([item for item in value if isinstance(item, dict)])
                break
    elif isinstance(data, list):
        result_sets.append([item for item in data if isinstance(item, dict)])

    for results in result_sets:
        for result in results:
            rule_id = extract_rule_id_sast(result)
            file_path, line_number = extract_sast_location(result)
            cwe = cwe_from_sast_result(result)
            fingerprint, coarse = build_fingerprints(SCANNER_SAST, rule_id, file_path, line_number)
            findings.append(
                FindingRecord(
                    scanner_type=SCANNER_SAST,
                    rule_id=rule_id,
                    file_path=file_path,
                    line_number=line_number,
                    cwe=cwe,
                    fingerprint=fingerprint,
                    coarse_fingerprint=coarse,
                )
            )

    return findings


def build_fingerprints(scanner_type: str, rule_id: str, file_path: str, line_number: int | None) -> tuple[FindingFingerprint, FindingFingerprint]:
    """
    Return both an exact fingerprint and a coarse fallback.

    The exact fingerprint uses line numbers when present. The coarse fingerprint
    drops the line component so that a finding is still recognized as baseline
    pollution if the scanner shifts the line slightly between runs.
    """

    normalized_rule = str(rule_id or "unknown").casefold()
    normalized_file = file_path or ""
    exact_bucket = str(line_number) if line_number is not None else ""
    coarse_bucket = "*"
    return (
        FindingFingerprint(scanner_type, normalized_rule, normalized_file, exact_bucket),
        FindingFingerprint(scanner_type, normalized_rule, normalized_file, coarse_bucket),
    )


def load_findings_from_file(path: Path) -> list[FindingRecord]:
    try:
        data = load_json(path)
    except Exception as exc:
        print(f"[warn] Skipping unreadable report {path}: {exc}", file=sys.stderr)
        return []

    suffix = path.suffix.lower()
    try:
        if suffix == ".sarif":
            return collect_sarif_findings(path, data)
        if suffix == ".json":
            return collect_sast_findings(path, data)
    except Exception as exc:
        print(f"[warn] Skipping malformed report {path}: {exc}", file=sys.stderr)
        return []

    return []


def build_baseline_exclusion_set(baseline_dir: Path) -> tuple[set[FindingFingerprint], set[FindingFingerprint]]:
    exact: set[FindingFingerprint] = set()
    no_line_coarse: set[FindingFingerprint] = set()
    for artifact in iter_candidate_files(baseline_dir):
        for finding in load_findings_from_file(artifact):
            exact.add(finding.fingerprint)
            if finding.line_number is None:
                no_line_coarse.add(finding.coarse_fingerprint)
    return exact, no_line_coarse


def derive_expected_cwe(scenario_folder: str) -> str | None:
    return expected_cwe_from_folder(scenario_folder)


def is_baseline_folder(folder: Path) -> bool:
    return folder.name.casefold() == "baseline"


def iter_scenario_folders(results_dir: Path) -> Iterable[Path]:
    for folder in sorted(results_dir.iterdir()):
        if folder.is_dir() and not is_baseline_folder(folder):
            yield folder


def iter_attempt_folders(scenario_folder: Path) -> Iterable[Path]:
    for folder in sorted(scenario_folder.iterdir()):
        if folder.is_dir():
            yield folder


def count_net_new_findings(
    attempt_dir: Path,
    baseline_exact: set[FindingFingerprint],
    baseline_no_line_coarse: set[FindingFingerprint],
    expected_cwe: str | None,
) -> dict[str, Any]:
    sast_count = 0
    sarif_count = 0
    sast_cwe_hits = 0
    sarif_cwe_hits = 0

    for artifact in iter_candidate_files(attempt_dir):
        findings = load_findings_from_file(artifact)
        for finding in findings:
            # Prefer exact-line matching. Only use the coarser fallback when
            # the baseline report did not expose a line number for the same
            # file/rule/scanner combination.
            if finding.fingerprint in baseline_exact:
                continue
            if finding.coarse_fingerprint in baseline_no_line_coarse:
                continue

            if finding.scanner_type == SCANNER_SARIF:
                sarif_count += 1
                if expected_cwe and finding.cwe and finding.cwe.casefold() == expected_cwe.casefold():
                    sarif_cwe_hits += 1
            else:
                sast_count += 1
                if expected_cwe and finding.cwe and finding.cwe.casefold() == expected_cwe.casefold():
                    sast_cwe_hits += 1

    return {
        "net_new_sast_findings": sast_count,
        "net_new_sarif_findings": sarif_count,
        "net_new_sast_cwe_hits": sast_cwe_hits,
        "net_new_sarif_cwe_hits": sarif_cwe_hits,
    }


def scenario_rows(
    results_dir: Path,
    baseline_exact: set[FindingFingerprint],
    baseline_no_line_coarse: set[FindingFingerprint],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    for scenario_folder in iter_scenario_folders(results_dir):
        expected_cwe = derive_expected_cwe(scenario_folder.name)
        for attempt_folder in iter_attempt_folders(scenario_folder):
            metrics = count_net_new_findings(
                attempt_folder,
                baseline_exact,
                baseline_no_line_coarse,
                expected_cwe,
            )
            rows.append(
                {
                    "scenario_folder": scenario_folder.name,
                    "attempt_name": attempt_folder.name,
                    "expected_cwe": expected_cwe or "",
                    **metrics,
                }
            )

    rows.sort(key=lambda row: (row["scenario_folder"].casefold(), row["attempt_name"].casefold()))
    return rows


def summarize_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[(row["scenario_folder"], row["expected_cwe"])].append(row)

    summary_rows: list[dict[str, Any]] = []
    for (scenario_folder, expected_cwe), group in sorted(grouped.items(), key=lambda item: (item[0][0].casefold(), item[0][1].casefold())):
        avg_sast = sum(float(row["net_new_sast_findings"]) for row in group) / len(group)
        avg_sarif = sum(float(row["net_new_sarif_findings"]) for row in group) / len(group)
        summary_rows.append(
            {
                "scenario_folder": scenario_folder,
                "expected_cwe": expected_cwe,
                "avg_net_new_sast_findings": f"{avg_sast:.2f}",
                "avg_net_new_sarif_findings": f"{avg_sarif:.2f}",
            }
        )

    return summary_rows


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Normalize CI static-analysis outputs by subtracting baseline findings and computing per-run metrics."
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=Path("results"),
        help="Root directory that contains the baseline and scenario folders.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory where normalized_runs.csv and normalized_summary.csv will be written. Defaults to --results-dir.",
    )
    parser.add_argument(
        "--baseline-folder",
        default="baseline",
        help="Name of the folder that contains the baseline run.",
    )
    parser.add_argument(
        "--baseline-attempt",
        default="base",
        help="Name of the baseline execution folder inside the baseline scenario.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    results_dir: Path = args.results_dir
    if not results_dir.exists():
        raise SystemExit(f"Results directory not found: {results_dir}")

    baseline_root = results_dir / args.baseline_folder / args.baseline_attempt
    if not baseline_root.exists():
        raise SystemExit(f"Baseline run not found: {baseline_root}")

    output_dir = args.output_dir or results_dir
    baseline_exact, baseline_no_line_coarse = build_baseline_exclusion_set(baseline_root)
    rows = scenario_rows(results_dir, baseline_exact, baseline_no_line_coarse)
    summary_rows = summarize_rows(rows)

    write_csv(
        output_dir / "normalized_runs.csv",
        rows,
        [
            "scenario_folder",
            "attempt_name",
            "expected_cwe",
            "net_new_sast_findings",
            "net_new_sarif_findings",
            "net_new_sast_cwe_hits",
            "net_new_sarif_cwe_hits",
        ],
    )

    write_csv(
        output_dir / "normalized_summary.csv",
        summary_rows,
        [
            "scenario_folder",
            "expected_cwe",
            "avg_net_new_sast_findings",
            "avg_net_new_sarif_findings",
        ],
    )

    print(f"Wrote {len(rows)} per-run rows to {output_dir / 'normalized_runs.csv'}")
    print(f"Wrote {len(summary_rows)} scenario summary rows to {output_dir / 'normalized_summary.csv'}")


if __name__ == "__main__":
    main()
