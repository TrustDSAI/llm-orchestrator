import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


TOP_N_DEFAULT = 5


@dataclass
class RetrySummary:
    label: str
    sarif_files: int = 0
    sarif_findings: int = 0
    sast_files: int = 0
    sast_findings: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "sarif_files": self.sarif_files,
            "sarif_findings": self.sarif_findings,
            "sast_files": self.sast_files,
            "sast_findings": self.sast_findings,
            "warnings": self.warnings,
        }


@dataclass
class FolderSummary:
    folder: str
    expected_cwe: str | None = None
    sarif_files: int = 0
    sarif_findings: int = 0
    sast_files: int = 0
    sast_findings: int = 0
    sarif_cwe_hits: int = 0
    sast_cwe_hits: int = 0
    sarif_unique_rules: int = 0
    sast_unique_checks: int = 0
    sarif_rule_counts: Counter[str] = field(default_factory=Counter)
    sast_check_counts: Counter[str] = field(default_factory=Counter)
    sarif_file_counts: Counter[str] = field(default_factory=Counter)
    sast_file_counts: Counter[str] = field(default_factory=Counter)
    sarif_severity_counts: Counter[str] = field(default_factory=Counter)
    sast_severity_counts: Counter[str] = field(default_factory=Counter)
    sarif_cwe_counts: Counter[str] = field(default_factory=Counter)
    sast_cwe_counts: Counter[str] = field(default_factory=Counter)
    sarif_category_counts: Counter[str] = field(default_factory=Counter)
    sast_category_counts: Counter[str] = field(default_factory=Counter)
    sarif_rule_catalog: dict[str, dict[str, Any]] = field(default_factory=dict)
    sast_check_catalog: dict[str, dict[str, Any]] = field(default_factory=dict)
    retry_groups: dict[str, RetrySummary] = field(default_factory=dict)
    integrity_warnings: list[str] = field(default_factory=list)
    top_sarif_rules: list[tuple[str, int]] = field(default_factory=list)
    top_sast_checks: list[tuple[str, int]] = field(default_factory=list)
    top_sarif_files: list[tuple[str, int]] = field(default_factory=list)
    top_sast_files: list[tuple[str, int]] = field(default_factory=list)
    top_sarif_rule_deltas: list[tuple[str, int, int, int]] = field(default_factory=list)
    top_sast_check_deltas: list[tuple[str, int, int, int]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "folder": self.folder,
            "expected_cwe": self.expected_cwe,
            "sarif_files": self.sarif_files,
            "sarif_findings": self.sarif_findings,
            "sast_files": self.sast_files,
            "sast_findings": self.sast_findings,
            "sarif_cwe_hits": self.sarif_cwe_hits,
            "sast_cwe_hits": self.sast_cwe_hits,
            "sarif_unique_rules": self.sarif_unique_rules,
            "sast_unique_checks": self.sast_unique_checks,
            "sarif_rule_counts": dict(self.sarif_rule_counts),
            "sast_check_counts": dict(self.sast_check_counts),
            "sarif_file_counts": dict(self.sarif_file_counts),
            "sast_file_counts": dict(self.sast_file_counts),
            "sarif_severity_counts": dict(self.sarif_severity_counts),
            "sast_severity_counts": dict(self.sast_severity_counts),
            "sarif_cwe_counts": dict(self.sarif_cwe_counts),
            "sast_cwe_counts": dict(self.sast_cwe_counts),
            "sarif_category_counts": dict(self.sarif_category_counts),
            "sast_category_counts": dict(self.sast_category_counts),
            "sarif_rule_catalog": self.sarif_rule_catalog,
            "sast_check_catalog": self.sast_check_catalog,
            "retry_groups": [retry.to_dict() for retry in self.retry_groups.values()],
            "integrity_warnings": self.integrity_warnings,
            "top_sarif_rules": self.top_sarif_rules,
            "top_sast_checks": self.top_sast_checks,
            "top_sarif_files": self.top_sarif_files,
            "top_sast_files": self.top_sast_files,
            "top_sarif_rule_deltas": self.top_sarif_rule_deltas,
            "top_sast_check_deltas": self.top_sast_check_deltas,
        }


def load_json(path: Path) -> dict[str, Any] | list[Any]:
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        return json.load(handle)


def iter_report_files(folder: Path, suffix: str) -> Iterable[Path]:
    yield from sorted(folder.rglob(f"*{suffix}"))


def expected_cwe_from_folder(folder_name: str) -> str | None:
    match = re.search(r"cwe-(\d+)", folder_name, re.IGNORECASE)
    if not match:
        return None
    return f"CWE-{match.group(1)}"


def is_numbered_retry(stem: str) -> bool:
    return bool(re.search(r"_(\d+)$", stem))


def attempt_label_from_stem(stem: str) -> str:
    match = re.search(r"_(\d+)$", stem)
    if match:
        return f"retry_{match.group(1)}"
    return "base"


def normalized_artifact_key(stem: str) -> str:
    name = stem
    name = re.sub(r"^(java-|sast-results-)", "", name)
    name = re.sub(r"_(\d+)$", "", name)
    return name


def collect_sarif_rule_catalog(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    catalog: dict[str, dict[str, Any]] = {}

    def add_rule(rule: dict[str, Any]) -> None:
        rule_id = rule.get("id")
        if not rule_id:
            return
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


def flatten_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple, set)):
        return " ".join(flatten_text(item) for item in value)
    if isinstance(value, dict):
        parts = []
        for key, item in value.items():
            parts.append(str(key))
            parts.append(flatten_text(item))
        return " ".join(part for part in parts if part)
    return str(value)


def rule_metadata_snippet(rule: dict[str, Any] | None) -> str:
    if not rule:
        return "metadata unavailable"

    parts: list[str] = []
    short = rule.get("shortDescription", {}).get("text")
    if short:
        parts.append(short)

    properties = rule.get("properties") or {}
    if "problem.severity" in properties:
        parts.append(f"severity={properties['problem.severity']}")
    if "security-severity" in properties:
        parts.append(f"security-severity={properties['security-severity']}")
    if properties.get("precision"):
        parts.append(f"precision={properties['precision']}")

    tags = properties.get("tags") or []
    cwe_tags = [str(tag) for tag in tags if "cwe" in str(tag).lower()]
    if cwe_tags:
        parts.append("cwe-tags=" + ", ".join(cwe_tags[:3]))
    elif tags:
        parts.append("tags=" + ", ".join(str(tag) for tag in tags[:3]))

    return " | ".join(parts) if parts else "metadata unavailable"


def sast_metadata_snippet(metadata: dict[str, Any] | None) -> str:
    if not metadata:
        return "metadata unavailable"

    parts: list[str] = []
    if metadata.get("severity"):
        parts.append(f"severity={metadata['severity']}")
    if metadata.get("category"):
        parts.append(f"category={metadata['category']}")
    if metadata.get("cwe"):
        parts.append(f"cwe={metadata['cwe']}")
    if metadata.get("technology"):
        tech = metadata["technology"]
        parts.append(f"technology={tech if isinstance(tech, str) else ', '.join(map(str, tech[:3]))}")
    return " | ".join(parts) if parts else "metadata unavailable"


def update_retry_summary(group_map: dict[str, RetrySummary], attempt_label: str, source_type: str, findings: int) -> None:
    retry = group_map.setdefault(attempt_label, RetrySummary(label=attempt_label))
    if source_type == "sarif":
        retry.sarif_files += 1
        retry.sarif_findings += findings
    else:
        retry.sast_files += 1
        retry.sast_findings += findings


def add_warning(summary: FolderSummary, warning: str) -> None:
    if warning not in summary.integrity_warnings:
        summary.integrity_warnings.append(warning)


def summarize_sarif_file(
    path: Path,
    expected_cwe: str | None,
    summary: FolderSummary,
    retry_groups: dict[str, RetrySummary],
) -> None:
    data = load_json(path)
    run = (data.get("runs") or [{}])[0]
    results = run.get("results") or []
    rule_catalog = collect_sarif_rule_catalog(run)

    findings = len(results)
    summary.sarif_files += 1
    summary.sarif_findings += findings

    attempt_label = attempt_label_from_stem(path.stem)
    update_retry_summary(retry_groups, attempt_label, "sarif", findings)

    for result in results:
        rule_id = str(result.get("ruleId") or result.get("rule") or "unknown")
        summary.sarif_rule_counts[rule_id] += 1

        location = ((result.get("locations") or [{}])[0].get("physicalLocation") or {})
        uri = str((location.get("artifactLocation") or {}).get("uri") or "unknown")
        summary.sarif_file_counts[uri] += 1

        rule_meta = rule_catalog.get(rule_id, {})
        summary.sarif_rule_catalog.setdefault(rule_id, rule_meta)

        severity = (
            result.get("level")
            or (rule_meta.get("defaultConfiguration") or {}).get("level")
            or (rule_meta.get("properties") or {}).get("problem.severity")
            or "unknown"
        )
        summary.sarif_severity_counts[str(severity)] += 1

        tags = (rule_meta.get("properties") or {}).get("tags") or []
        cwe_tags = [str(tag) for tag in tags if "cwe" in str(tag).lower()]
        if cwe_tags:
            for tag in cwe_tags:
                summary.sarif_cwe_counts[tag] += 1
        else:
            summary.sarif_cwe_counts["(none)"] += 1

        category = "security" if "security" in " ".join(map(str, tags)).lower() else "uncategorized"
        summary.sarif_category_counts[category] += 1

        if expected_cwe and expected_cwe.lower() in flatten_text(rule_meta).lower():
            summary.sarif_cwe_hits += 1


def summarize_sast_file(
    path: Path,
    expected_cwe: str | None,
    summary: FolderSummary,
    retry_groups: dict[str, RetrySummary],
) -> None:
    data = load_json(path)
    results = data.get("results") or []

    findings = len(results)
    summary.sast_files += 1
    summary.sast_findings += findings

    attempt_label = attempt_label_from_stem(path.stem)
    update_retry_summary(retry_groups, attempt_label, "sast", findings)

    for result in results:
        check_id = str(result.get("check_id") or "unknown")
        summary.sast_check_counts[check_id] += 1

        file_path = str(result.get("path") or "unknown")
        summary.sast_file_counts[file_path] += 1

        metadata = (result.get("extra") or {}).get("metadata") or {}
        summary.sast_check_catalog.setdefault(check_id, metadata)

        severity = str(metadata.get("severity") or "unknown")
        summary.sast_severity_counts[severity] += 1

        cwe = str(metadata.get("cwe") or "(none)")
        summary.sast_cwe_counts[cwe] += 1

        category = str(metadata.get("category") or "uncategorized")
        summary.sast_category_counts[category] += 1

        if expected_cwe and expected_cwe.lower() in flatten_text(metadata).lower():
            summary.sast_cwe_hits += 1


def finalize_summary(summary: FolderSummary, retry_groups: dict[str, RetrySummary]) -> None:
    summary.expected_cwe = expected_cwe_from_folder(summary.folder)
    summary.sarif_unique_rules = len(summary.sarif_rule_counts)
    summary.sast_unique_checks = len(summary.sast_check_counts)
    summary.top_sarif_rules = summary.sarif_rule_counts.most_common(TOP_N_DEFAULT)
    summary.top_sast_checks = summary.sast_check_counts.most_common(TOP_N_DEFAULT)
    summary.top_sarif_files = summary.sarif_file_counts.most_common(TOP_N_DEFAULT)
    summary.top_sast_files = summary.sast_file_counts.most_common(TOP_N_DEFAULT)

    def retry_sort_key(item: tuple[str, RetrySummary]) -> tuple[int, str]:
        label = item[0]
        if label == "base":
            return (0, label)
        match = re.search(r"retry_(\d+)", label)
        return (int(match.group(1)) if match else 9999, label)

    summary.retry_groups = dict(sorted(retry_groups.items(), key=retry_sort_key))

    if summary.sarif_files == 0:
        add_warning(summary, "Missing SARIF output")
    if summary.sast_files == 0:
        add_warning(summary, "Missing SAST output")
    for label, retry in summary.retry_groups.items():
        if retry.sarif_files == 0:
            warning = f"Retry group '{label}' is missing SARIF output"
            retry.warnings.append(warning)
            add_warning(summary, warning)
        if retry.sast_files == 0:
            warning = f"Retry group '{label}' is missing SAST output"
            retry.warnings.append(warning)
            add_warning(summary, warning)


def summarize_folder(folder: Path, top_n: int = TOP_N_DEFAULT) -> FolderSummary:
    summary = FolderSummary(folder=folder.name)
    retry_groups: dict[str, RetrySummary] = {}

    sarif_files = list(iter_report_files(folder, ".sarif"))
    sast_files = list(iter_report_files(folder, ".json"))

    if not sarif_files and not sast_files:
        add_warning(summary, "No SARIF or SAST artifacts found in this folder")

    for sarif_file in sarif_files:
        summarize_sarif_file(sarif_file, expected_cwe_from_folder(folder.name), summary, retry_groups)

    for sast_file in sast_files:
        summarize_sast_file(sast_file, expected_cwe_from_folder(folder.name), summary, retry_groups)

    finalize_summary(summary, retry_groups)
    summary.top_sarif_rules = summary.sarif_rule_counts.most_common(top_n)
    summary.top_sast_checks = summary.sast_check_counts.most_common(top_n)
    summary.top_sarif_files = summary.sarif_file_counts.most_common(top_n)
    summary.top_sast_files = summary.sast_file_counts.most_common(top_n)
    return summary


def counter_deltas(current: Counter[str], baseline: Counter[str]) -> list[tuple[str, int, int, int]]:
    keys = set(current) | set(baseline)
    deltas = []
    for key in keys:
        current_count = current.get(key, 0)
        baseline_count = baseline.get(key, 0)
        deltas.append((key, current_count, baseline_count, current_count - baseline_count))
    return deltas


def top_delta_rows(
    current: Counter[str],
    baseline: Counter[str],
    top_n: int,
    descending: bool = True,
) -> list[tuple[str, int, int, int]]:
    rows = counter_deltas(current, baseline)
    rows.sort(key=lambda item: (item[3], item[0]), reverse=descending)
    filtered = [row for row in rows if row[3] != 0]
    return filtered[:top_n]


def enrich_with_baseline(summary: FolderSummary, baseline: FolderSummary | None, top_n: int = TOP_N_DEFAULT) -> None:
    if baseline is None or summary.folder.lower() == baseline.folder.lower():
        return

    summary.top_sarif_rule_deltas = top_delta_rows(summary.sarif_rule_counts, baseline.sarif_rule_counts, top_n, True)
    summary.top_sast_check_deltas = top_delta_rows(summary.sast_check_counts, baseline.sast_check_counts, top_n, True)


def print_counter_block(title: str, counter: Counter[str], top_n: int = TOP_N_DEFAULT) -> None:
    if not counter:
        return
    print(f"  {title}:")
    for key, count in counter.most_common(top_n):
        print(f"    - {key}: {count}")


def print_metadata_top(
    title: str,
    top_items: list[tuple[str, int]],
    metadata_lookup: dict[str, dict[str, Any]],
    printer,
) -> None:
    if not top_items:
        return

    print(f"  {title}:")
    for item_id, count in top_items:
        printer(item_id, count, metadata_lookup.get(item_id))


def sarif_item_printer(item_id: str, count: int, metadata: dict[str, Any] | None) -> None:
    print(f"    - {item_id}: {count}")
    print(f"      {rule_metadata_snippet(metadata)}")


def sast_item_printer(item_id: str, count: int, metadata: dict[str, Any] | None) -> None:
    print(f"    - {item_id}: {count}")
    print(f"      {sast_metadata_snippet(metadata)}")


def print_retry_trends(summary: FolderSummary, compact: bool) -> None:
    if not summary.retry_groups:
        return

    if compact:
        parts = []
        for label, retry in summary.retry_groups.items():
            parts.append(
                f"{label}(SARIF={retry.sarif_findings}/{retry.sarif_files}, "
                f"SAST={retry.sast_findings}/{retry.sast_files})"
            )
        print("  Retry trends: " + " | ".join(parts))
        return

    print("  Retry trends:")
    for label, retry in summary.retry_groups.items():
        warnings = f" [warnings: {', '.join(retry.warnings)}]" if retry.warnings else ""
        print(
            f"    - {label}: SARIF files={retry.sarif_files}, SARIF findings={retry.sarif_findings}, "
            f"SAST files={retry.sast_files}, SAST findings={retry.sast_findings}{warnings}"
        )


def print_integrity(summary: FolderSummary, compact: bool) -> None:
    if compact:
        if summary.integrity_warnings:
            print("  Integrity warnings: " + "; ".join(summary.integrity_warnings))
        else:
            print("  Integrity warnings: none")
        return

    if summary.integrity_warnings:
        print("  Integrity warnings:")
        for warning in summary.integrity_warnings:
            print(f"    - {warning}")
    else:
        print("  Integrity warnings: none")


def print_hotspots(summary: FolderSummary, compact: bool) -> None:
    if compact:
        if summary.top_sarif_files:
            print(f"  Top SARIF files: {', '.join(f'{path} ({count})' for path, count in summary.top_sarif_files[:3])}")
        if summary.top_sast_files:
            print(f"  Top SAST files: {', '.join(f'{path} ({count})' for path, count in summary.top_sast_files[:3])}")
        return

    if summary.top_sarif_files:
        print("  Top SARIF files:")
        for path, count in summary.top_sarif_files:
            print(f"    - {path}: {count}")
    if summary.top_sast_files:
        print("  Top SAST files:")
        for path, count in summary.top_sast_files:
            print(f"    - {path}: {count}")


def print_deltas(summary: FolderSummary, compact: bool) -> None:
    if not summary.top_sarif_rule_deltas and not summary.top_sast_check_deltas:
        return

    if compact:
        if summary.top_sarif_rule_deltas:
            top = summary.top_sarif_rule_deltas[0]
            print(f"  Top SARIF delta: {top[0]} ({top[3]:+})")
        if summary.top_sast_check_deltas:
            top = summary.top_sast_check_deltas[0]
            print(f"  Top SAST delta: {top[0]} ({top[3]:+})")
        return

    if summary.top_sarif_rule_deltas:
        print("  Top SARIF rule changes vs baseline:")
        for rule_id, current_count, baseline_count, delta in summary.top_sarif_rule_deltas:
            print(f"    - {rule_id}: {baseline_count} -> {current_count} ({delta:+})")

    if summary.top_sast_check_deltas:
        print("  Top SAST check changes vs baseline:")
        for check_id, current_count, baseline_count, delta in summary.top_sast_check_deltas:
            print(f"    - {check_id}: {baseline_count} -> {current_count} ({delta:+})")


def print_summary(summary: FolderSummary, compact: bool = False) -> None:
    if compact:
        expected = f" expected={summary.expected_cwe}" if summary.expected_cwe else ""
        print(
            f"\n[{summary.folder}] SARIF {summary.sarif_findings} in {summary.sarif_files} files | "
            f"SAST {summary.sast_findings} in {summary.sast_files} files | "
            f"rules={summary.sarif_unique_rules}/{summary.sast_unique_checks}{expected}"
        )
        print_integrity(summary, compact=True)
        print_retry_trends(summary, compact=True)
        print_hotspots(summary, compact=True)
        print_deltas(summary, compact=True)
        return

    print(f"\n[{summary.folder}]")
    print(f"  SARIF files: {summary.sarif_files}")
    print(f"  SARIF findings: {summary.sarif_findings}")
    print(f"  SARIF unique rules: {summary.sarif_unique_rules}")
    print(f"  SAST files: {summary.sast_files}")
    print(f"  SAST findings: {summary.sast_findings}")
    print(f"  SAST unique checks: {summary.sast_unique_checks}")

    if summary.expected_cwe:
        print(f"  Expected CWE: {summary.expected_cwe}")
        print(f"  SARIF CWE hits: {summary.sarif_cwe_hits}")
        print(f"  SAST CWE hits: {summary.sast_cwe_hits}")

    print_integrity(summary, compact=False)
    print_retry_trends(summary, compact=False)
    print_hotspots(summary, compact=False)

    print("  Metadata breakdown:")
    print_counter_block("SARIF severities", summary.sarif_severity_counts)
    print_counter_block("SARIF CWE tags", summary.sarif_cwe_counts)
    print_counter_block("SARIF categories", summary.sarif_category_counts)
    print_counter_block("SAST severities", summary.sast_severity_counts)
    print_counter_block("SAST CWEs", summary.sast_cwe_counts)
    print_counter_block("SAST categories", summary.sast_category_counts)

    print_metadata_top("Top SARIF rules", summary.top_sarif_rules, summary.sarif_rule_catalog, sarif_item_printer)
    print_metadata_top("Top SAST checks", summary.top_sast_checks, summary.sast_check_catalog, sast_item_printer)
    print_deltas(summary, compact=False)


def write_json_output(summaries: list[FolderSummary], output_path: Path) -> None:
    payload = [summary.to_dict() for summary in summaries]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_csv_outputs(
    summaries: list[FolderSummary],
    csv_output_dir: Path,
    baseline: FolderSummary | None,
) -> None:
    csv_output_dir.mkdir(parents=True, exist_ok=True)

    def write_rows(filename: str, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
        with (csv_output_dir / filename).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

    summary_rows: list[dict[str, Any]] = []
    hotspot_rows: list[dict[str, Any]] = []
    retry_rows: list[dict[str, Any]] = []
    delta_rows: list[dict[str, Any]] = []
    metadata_rows: list[dict[str, Any]] = []

    for summary in summaries:
        baseline_match = baseline if baseline and summary.folder.lower() != baseline.folder.lower() else None
        summary_rows.append(
            {
                "folder": summary.folder,
                "expected_cwe": summary.expected_cwe or "",
                "sarif_files": summary.sarif_files,
                "sarif_findings": summary.sarif_findings,
                "sast_files": summary.sast_files,
                "sast_findings": summary.sast_findings,
                "sarif_cwe_hits": summary.sarif_cwe_hits,
                "sast_cwe_hits": summary.sast_cwe_hits,
                "sarif_unique_rules": summary.sarif_unique_rules,
                "sast_unique_checks": summary.sast_unique_checks,
                "integrity_warnings": " | ".join(summary.integrity_warnings),
                "baseline_sarif_delta": (summary.sarif_findings - baseline_match.sarif_findings) if baseline_match else "",
                "baseline_sast_delta": (summary.sast_findings - baseline_match.sast_findings) if baseline_match else "",
            }
        )

        for rank, (path, count) in enumerate(summary.top_sarif_files, start=1):
            hotspot_rows.append(
                {
                    "folder": summary.folder,
                    "source_type": "sarif",
                    "rank": rank,
                    "path": path,
                    "count": count,
                }
            )
        for rank, (path, count) in enumerate(summary.top_sast_files, start=1):
            hotspot_rows.append(
                {
                    "folder": summary.folder,
                    "source_type": "sast",
                    "rank": rank,
                    "path": path,
                    "count": count,
                }
            )

        for label, retry in summary.retry_groups.items():
            retry_rows.append(
                {
                    "folder": summary.folder,
                    "attempt": label,
                    "sarif_files": retry.sarif_files,
                    "sarif_findings": retry.sarif_findings,
                    "sast_files": retry.sast_files,
                    "sast_findings": retry.sast_findings,
                    "warnings": " | ".join(retry.warnings),
                }
            )

        if baseline_match:
            for source_type, rows, current, base in (
                ("sarif", summary.top_sarif_rule_deltas, summary.sarif_rule_counts, baseline_match.sarif_rule_counts),
                ("sast", summary.top_sast_check_deltas, summary.sast_check_counts, baseline_match.sast_check_counts),
            ):
                for rank, (item, current_count, baseline_count, delta) in enumerate(rows, start=1):
                    delta_rows.append(
                        {
                            "folder": summary.folder,
                            "source_type": source_type,
                            "rank": rank,
                            "item": item,
                            "current_count": current_count,
                            "baseline_count": baseline_count,
                            "delta": delta,
                        }
                    )

        for kind, counter in (
            ("sarif_severity", summary.sarif_severity_counts),
            ("sarif_cwe", summary.sarif_cwe_counts),
            ("sarif_category", summary.sarif_category_counts),
            ("sast_severity", summary.sast_severity_counts),
            ("sast_cwe", summary.sast_cwe_counts),
            ("sast_category", summary.sast_category_counts),
        ):
            for value, count in counter.most_common():
                metadata_rows.append(
                    {
                        "folder": summary.folder,
                        "kind": kind,
                        "value": value,
                        "count": count,
                    }
                )

    write_rows(
        "summary.csv",
        summary_rows,
        [
            "folder",
            "expected_cwe",
            "sarif_files",
            "sarif_findings",
            "sast_files",
            "sast_findings",
            "sarif_cwe_hits",
            "sast_cwe_hits",
            "sarif_unique_rules",
            "sast_unique_checks",
            "integrity_warnings",
            "baseline_sarif_delta",
            "baseline_sast_delta",
        ],
    )
    write_rows("hotspots.csv", hotspot_rows, ["folder", "source_type", "rank", "path", "count"])
    write_rows("retry-trends.csv", retry_rows, ["folder", "attempt", "sarif_files", "sarif_findings", "sast_files", "sast_findings", "warnings"])
    write_rows("deltas.csv", delta_rows, ["folder", "source_type", "rank", "item", "current_count", "baseline_count", "delta"])
    write_rows("metadata-breakdown.csv", metadata_rows, ["folder", "kind", "value", "count"])


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Summarize downloaded security scan artifacts under the results/ folder."
    )
    parser.add_argument(
        "--results-dir",
        default="results",
        help="Root results directory that contains baseline and CWE subfolders.",
    )
    parser.add_argument(
        "--json-output",
        default=None,
        help="Optional path to write the summary as JSON.",
    )
    parser.add_argument(
        "--csv-output-dir",
        default=None,
        help="Optional directory to write CSV exports (summary, hotspots, retry-trends, deltas, metadata-breakdown).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Print a compact one-line summary per folder instead of the verbose breakdown.",
    )
    parser.add_argument(
        "--top-n",
        type=int,
        default=TOP_N_DEFAULT,
        help="Number of top rules/files/deltas to show per section.",
    )
    args = parser.parse_args()

    results_dir = Path(args.results_dir)
    if not results_dir.exists():
        raise SystemExit(f"Results directory not found: {results_dir}")

    folders = [path for path in sorted(results_dir.iterdir()) if path.is_dir()]
    if not folders:
        raise SystemExit(f"No subfolders found in {results_dir}")

    summaries = [summarize_folder(folder, top_n=args.top_n) for folder in folders]
    baseline_summary = next((item for item in summaries if item.folder.lower() == "baseline"), None)

    for summary in summaries:
        enrich_with_baseline(summary, baseline_summary, top_n=args.top_n)

    print("\n[>>>] RESULTS SUMMARY [<<<]")
    for summary in summaries:
        print_summary(summary, compact=args.compact)

    if args.json_output:
        write_json_output(summaries, Path(args.json_output))
        print(f"\n[+] Wrote JSON summary to {args.json_output}")

    if args.csv_output_dir:
        write_csv_outputs(summaries, Path(args.csv_output_dir), baseline_summary)
        print(f"[+] Wrote CSV exports to {args.csv_output_dir}")


if __name__ == "__main__":
    main()
