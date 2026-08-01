import argparse
import csv
import html
import json
import math
import statistics
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from datetime import timezone
from pathlib import Path
from typing import Any


@dataclass
class RunRow:
    scenario_folder: str
    attempt_name: str
    expected_cwe: str
    net_new_sast_findings: int
    net_new_sarif_findings: int
    net_new_sast_cwe_hits: int
    net_new_sarif_cwe_hits: int


@dataclass
class SummaryRow:
    scenario_folder: str
    expected_cwe: str
    avg_net_new_sast_findings: float
    avg_net_new_sarif_findings: float


@dataclass
class HistoryRow:
    started_at_utc: datetime
    completed_at_utc: datetime
    run_id: str
    target_branch: str
    ci_workflow_name: str
    termination_reason: str
    ai_requests: int
    build_attempts: int
    build_successes: int
    build_failures: int
    total_ai_seconds: float
    total_build_seconds: float
    completed_attempt: int
    pushed_to_target_repo: bool
    ci_workflow_triggered: bool


@dataclass
class ScenarioStats:
    scenario_folder: str
    expected_cwe: str
    run_count: int
    avg_sast: float
    avg_sarif: float
    avg_total: float
    median_total: float
    std_total: float
    min_total: float
    max_total: float
    cwe_hit_rate_sast: float
    cwe_hit_rate_sarif: float
    retry_span_total: float
    consistency_score: float


@dataclass
class AttemptStats:
    attempt_name: str
    run_count: int
    avg_sast: float
    avg_sarif: float
    avg_total: float
    cwe_hit_rate: float


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return list(reader)


def parse_int(value: Any) -> int:
    try:
        return int(float(str(value).strip()))
    except Exception:
        return 0


def parse_float(value: Any) -> float:
    try:
        return float(str(value).strip())
    except Exception:
        return 0.0


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def parse_iso_datetime(value: Any) -> datetime:
    text = str(value).strip()
    if not text:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def load_runs(path: Path) -> list[RunRow]:
    rows = []
    for row in read_csv_rows(path):
        rows.append(
            RunRow(
                scenario_folder=row.get("scenario_folder", ""),
                attempt_name=row.get("attempt_name", ""),
                expected_cwe=row.get("expected_cwe", ""),
                net_new_sast_findings=parse_int(row.get("net_new_sast_findings")),
                net_new_sarif_findings=parse_int(row.get("net_new_sarif_findings")),
                net_new_sast_cwe_hits=parse_int(row.get("net_new_sast_cwe_hits")),
                net_new_sarif_cwe_hits=parse_int(row.get("net_new_sarif_cwe_hits")),
            )
        )
    return rows


def load_summary(path: Path) -> list[SummaryRow]:
    rows = []
    for row in read_csv_rows(path):
        rows.append(
            SummaryRow(
                scenario_folder=row.get("scenario_folder", ""),
                expected_cwe=row.get("expected_cwe", ""),
                avg_net_new_sast_findings=parse_float(row.get("avg_net_new_sast_findings")),
                avg_net_new_sarif_findings=parse_float(row.get("avg_net_new_sarif_findings")),
            )
        )
    return rows


def load_history(path: Path | None) -> list[HistoryRow]:
    if not path or not path.exists():
        return []

    with path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)

    rows: list[HistoryRow] = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        rows.append(
            HistoryRow(
                started_at_utc=parse_iso_datetime(item.get("started_at_utc")),
                completed_at_utc=parse_iso_datetime(item.get("completed_at_utc")),
                run_id=str(item.get("run_id", "")),
                target_branch=str(item.get("target_branch", "")),
                ci_workflow_name=str(item.get("ci_workflow_name", "")),
                termination_reason=str(item.get("termination_reason", "")),
                ai_requests=parse_int(item.get("ai_requests")),
                build_attempts=parse_int(item.get("build_attempts")),
                build_successes=parse_int(item.get("build_successes")),
                build_failures=parse_int(item.get("build_failures")),
                total_ai_seconds=parse_float(item.get("total_ai_seconds")),
                total_build_seconds=parse_float(item.get("total_build_seconds")),
                completed_attempt=parse_int(item.get("completed_attempt")),
                pushed_to_target_repo=parse_bool(item.get("pushed_to_target_repo")),
                ci_workflow_triggered=parse_bool(item.get("ci_workflow_triggered")),
            )
        )

    return sorted(rows, key=lambda item: item.started_at_utc)


def group_runs_by_scenario(runs: list[RunRow]) -> dict[str, list[RunRow]]:
    grouped: dict[str, list[RunRow]] = defaultdict(list)
    for run in runs:
        grouped[run.scenario_folder].append(run)
    return dict(sorted(grouped.items(), key=lambda item: item[0].casefold()))


def group_runs_by_attempt(runs: list[RunRow]) -> dict[str, list[RunRow]]:
    grouped: dict[str, list[RunRow]] = defaultdict(list)
    for run in runs:
        grouped[run.attempt_name].append(run)
    return dict(sorted(grouped.items(), key=lambda item: item[0].casefold()))


def mean_or_zero(values: list[float]) -> float:
    return statistics.fmean(values) if values else 0.0


def median_or_zero(values: list[float]) -> float:
    return statistics.median(values) if values else 0.0


def stdev_or_zero(values: list[float]) -> float:
    return statistics.stdev(values) if len(values) > 1 else 0.0


def safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def compute_scenario_stats(runs: list[RunRow]) -> list[ScenarioStats]:
    grouped = group_runs_by_scenario(runs)
    stats_rows: list[ScenarioStats] = []

    for scenario, items in grouped.items():
        total_values = [row.net_new_sast_findings + row.net_new_sarif_findings for row in items]
        sast_values = [row.net_new_sast_findings for row in items]
        sarif_values = [row.net_new_sarif_findings for row in items]
        sast_hits = [row.net_new_sast_cwe_hits for row in items]
        sarif_hits = [row.net_new_sarif_cwe_hits for row in items]
        total_findings = sum(total_values)
        total_hits = sum(sast_hits) + sum(sarif_hits)
        retry_span = (max(total_values) - min(total_values)) if total_values else 0.0
        consistency = 1.0 - safe_div(stdev_or_zero(total_values), mean_or_zero(total_values) or 1.0)
        consistency = max(0.0, min(1.0, consistency))
        stats_rows.append(
            ScenarioStats(
                scenario_folder=scenario,
                expected_cwe=items[0].expected_cwe if items else "",
                run_count=len(items),
                avg_sast=mean_or_zero(sast_values),
                avg_sarif=mean_or_zero(sarif_values),
                avg_total=mean_or_zero(total_values),
                median_total=median_or_zero(total_values),
                std_total=stdev_or_zero(total_values),
                min_total=min(total_values) if total_values else 0.0,
                max_total=max(total_values) if total_values else 0.0,
                cwe_hit_rate_sast=safe_div(sum(sast_hits), sum(sast_values)),
                cwe_hit_rate_sarif=safe_div(sum(sarif_hits), sum(sarif_values)),
                retry_span_total=retry_span,
                consistency_score=consistency if total_findings else 0.0,
            )
        )

    return sorted(stats_rows, key=lambda item: item.scenario_folder.casefold())


def compute_attempt_stats(runs: list[RunRow]) -> list[AttemptStats]:
    grouped = group_runs_by_attempt(runs)
    rows: list[AttemptStats] = []
    for attempt, items in grouped.items():
        total_values = [row.net_new_sast_findings + row.net_new_sarif_findings for row in items]
        all_findings = sum(total_values)
        all_hits = sum(row.net_new_sast_cwe_hits + row.net_new_sarif_cwe_hits for row in items)
        rows.append(
            AttemptStats(
                attempt_name=attempt,
                run_count=len(items),
                avg_sast=mean_or_zero([row.net_new_sast_findings for row in items]),
                avg_sarif=mean_or_zero([row.net_new_sarif_findings for row in items]),
                avg_total=mean_or_zero(total_values),
                cwe_hit_rate=safe_div(all_hits, all_findings),
            )
        )
    return rows


def escape_text(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def latex_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    replacements = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    for source, target in replacements.items():
        text = text.replace(source, target)
    return text


def svg_shell(title: str, width: int, height: int, chart_id: str, filename: str) -> list[str]:
    return [
        f'<svg viewBox="0 0 {width} {height}" id="{escape_text(chart_id)}" class="chart chart-export" data-filename="{escape_text(filename)}" role="img" aria-label="{escape_text(title)}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="18" class="chart-bg" />',
        f'<text x="{width / 2}" y="34" text-anchor="middle" class="chart-title">{escape_text(title)}</text>',
    ]


def svg_bar_chart(
    title: str,
    labels: list[str],
    series: list[tuple[str, list[float], str]],
    chart_id: str,
    filename: str,
    width: int = 1100,
    height: int = 420,
    y_label: str = "Count",
) -> str:
    margin_left = 90
    margin_right = 30
    margin_top = 60
    margin_bottom = 90
    plot_width = width - margin_left - margin_right
    plot_height = height - margin_top - margin_bottom

    max_value = max((max(values) if values else 0 for _, values, _ in series), default=0.0)
    max_value = max(max_value, 1.0)

    group_count = max(len(labels), 1)
    bar_series_count = max(len(series), 1)
    group_width = plot_width / group_count
    bar_width = min(36, group_width / (bar_series_count + 1))
    gap = max(6, (group_width - bar_width * bar_series_count) / (bar_series_count + 1))

    svg_parts = svg_shell(title, width, height, chart_id, filename)
    svg_parts.append(f'<text x="20" y="{height / 2}" transform="rotate(-90 20 {height / 2})" class="chart-axis-label">{escape_text(y_label)}</text>')

    # Axes
    axis_x = margin_left
    axis_y = margin_top + plot_height
    svg_parts.append(f'<line x1="{axis_x}" y1="{margin_top}" x2="{axis_x}" y2="{axis_y}" class="axis-line" />')
    svg_parts.append(f'<line x1="{axis_x}" y1="{axis_y}" x2="{width - margin_right}" y2="{axis_y}" class="axis-line" />')

    tick_count = 5
    for tick in range(tick_count + 1):
        value = max_value * tick / tick_count
        y = axis_y - (value / max_value) * plot_height
        svg_parts.append(f'<line x1="{axis_x - 6}" y1="{y}" x2="{width - margin_right}" y2="{y}" class="grid-line" />')
        svg_parts.append(f'<text x="{axis_x - 12}" y="{y + 4}" text-anchor="end" class="tick-label">{value:.0f}</text>')

    for index, label in enumerate(labels):
        group_start = margin_left + index * group_width
        label_x = group_start + group_width / 2
        svg_parts.append(
            f'<text x="{label_x}" y="{height - 46}" text-anchor="middle" class="x-label">{escape_text(label)}</text>'
        )

        for series_index, (series_name, values, color) in enumerate(series):
            value = values[index] if index < len(values) else 0.0
            bar_height = (value / max_value) * plot_height
            bar_x = group_start + gap + series_index * (bar_width + gap)
            bar_y = axis_y - bar_height
            tooltip = f"{series_name}: {value:.2f}"
            svg_parts.append(
                f'<rect x="{bar_x:.2f}" y="{bar_y:.2f}" width="{bar_width:.2f}" height="{bar_height:.2f}" '
                f'rx="8" class="bar" style="fill:{color};" >'
                f'<title>{escape_text(tooltip)}</title></rect>'
            )

    legend_x = width - margin_right - 10
    legend_y = 48
    for idx, (name, _, color) in enumerate(series):
        row_y = legend_y + idx * 22
        svg_parts.append(f'<rect x="{legend_x - 150}" y="{row_y - 10}" width="14" height="14" rx="3" style="fill:{color};" />')
        svg_parts.append(
            f'<text x="{legend_x - 128}" y="{row_y + 1}" class="legend-label">{escape_text(name)}</text>'
        )

    svg_parts.append("</svg>")
    return "".join(svg_parts)


def svg_line_chart(
    title: str,
    labels: list[str],
    series: list[tuple[str, list[float], str]],
    chart_id: str,
    filename: str,
    width: int = 1200,
    height: int = 420,
    y_label: str = "Count",
) -> str:
    margin_left = 90
    margin_right = 30
    margin_top = 60
    margin_bottom = 90
    plot_width = width - margin_left - margin_right
    plot_height = height - margin_top - margin_bottom

    max_value = max((max(values) if values else 0 for _, values, _ in series), default=0.0)
    max_value = max(max_value, 1.0)

    point_count = max(len(labels), 1)
    x_step = plot_width / max(point_count - 1, 1)

    svg_parts = svg_shell(title, width, height, chart_id, filename)
    svg_parts.append(f'<text x="20" y="{height / 2}" transform="rotate(-90 20 {height / 2})" class="chart-axis-label">{escape_text(y_label)}</text>')

    axis_x = margin_left
    axis_y = margin_top + plot_height
    svg_parts.append(f'<line x1="{axis_x}" y1="{margin_top}" x2="{axis_x}" y2="{axis_y}" class="axis-line" />')
    svg_parts.append(f'<line x1="{axis_x}" y1="{axis_y}" x2="{width - margin_right}" y2="{axis_y}" class="axis-line" />')

    tick_count = 5
    for tick in range(tick_count + 1):
        value = max_value * tick / tick_count
        y = axis_y - (value / max_value) * plot_height
        svg_parts.append(f'<line x1="{axis_x - 6}" y1="{y}" x2="{width - margin_right}" y2="{y}" class="grid-line" />')
        svg_parts.append(f'<text x="{axis_x - 12}" y="{y + 4}" text-anchor="end" class="tick-label">{value:.0f}</text>')

    for index, label in enumerate(labels):
        x = margin_left + index * x_step
        svg_parts.append(
            f'<text x="{x}" y="{height - 46}" text-anchor="middle" class="x-label">{escape_text(label)}</text>'
        )

    for series_name, values, color in series:
        points = []
        for index in range(point_count):
            value = values[index] if index < len(values) else 0.0
            x = margin_left + index * x_step
            y = axis_y - (value / max_value) * plot_height
            points.append((x, y))

        if points:
            path = "M " + " L ".join(f"{x:.2f} {y:.2f}" for x, y in points)
            svg_parts.append(
                f'<path d="{path}" fill="none" stroke="{color}" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round" />'
            )
            for x, y in points:
                svg_parts.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="4.5" fill="{color}" />')

    legend_x = width - margin_right - 10
    legend_y = 48
    for idx, (name, _, color) in enumerate(series):
        row_y = legend_y + idx * 22
        svg_parts.append(f'<rect x="{legend_x - 150}" y="{row_y - 10}" width="14" height="14" rx="3" style="fill:{color};" />')
        svg_parts.append(f'<text x="{legend_x - 128}" y="{row_y + 1}" class="legend-label">{escape_text(name)}</text>')

    svg_parts.append("</svg>")
    return "".join(svg_parts)


def short_history_label(row: HistoryRow) -> str:
    branch = row.target_branch or row.run_id[:8]
    stamp = row.started_at_utc.strftime("%m-%d %H:%M")
    return f"{branch} | {stamp}"


def svg_history_duration_chart(history: list[HistoryRow], width: int = 1200, height: int = 460) -> str:
    labels = [short_history_label(row) for row in history]
    series = [
        ("AI seconds", [row.total_ai_seconds for row in history], "#58a6ff"),
        ("Build seconds", [row.total_build_seconds for row in history], "#f4a261"),
    ]
    return svg_bar_chart(
        "Orchestrator Run Durations",
        labels,
        series,
        chart_id="history-durations",
        filename="history-durations.svg",
        width=width,
        height=height,
        y_label="Seconds",
    )


def history_summary_cards(history: list[HistoryRow]) -> str:
    if not history:
        return ""

    total_runs = len(history)
    successful = sum(1 for row in history if row.termination_reason == "build_success")
    pushed = sum(1 for row in history if row.pushed_to_target_repo)
    total_ai = sum(row.total_ai_seconds for row in history)
    total_build = sum(row.total_build_seconds for row in history)
    avg_build_attempts = sum(row.build_attempts for row in history) / total_runs

    return "".join(
        [
            "<div class='grid history-grid'>",
            f"<div class='card'><div class='label'>Orchestrator Runs</div><div class='value'>{total_runs}</div><div class='hint'>History records loaded</div></div>",
            f"<div class='card'><div class='label'>Build Success Rate</div><div class='value'>{successful}/{total_runs}</div><div class='hint'>Termination reason = build_success</div></div>",
            f"<div class='card'><div class='label'>Target Repo Pushes</div><div class='value'>{pushed}</div><div class='hint'>Runs that reached the target repo</div></div>",
            f"<div class='card'><div class='label'>Total Time</div><div class='value'>{total_ai + total_build:.1f}s</div><div class='hint'>AI + build seconds across runs</div></div>",
            f"<div class='card'><div class='label'>Avg Build Attempts</div><div class='value'>{avg_build_attempts:.2f}</div><div class='hint'>Mean attempts per run</div></div>",
            "</div>",
        ]
    )


def history_analysis_rows(history: list[HistoryRow]) -> list[list[Any]]:
    if not history:
        return []

    rows: list[list[Any]] = []
    for row in history:
        duration = (row.completed_at_utc - row.started_at_utc).total_seconds()
        rows.append(
            [
                row.target_branch,
                row.ai_requests,
                row.build_attempts,
                row.build_successes,
                row.build_failures,
                f"{row.total_ai_seconds:.1f}",
                f"{row.total_build_seconds:.1f}",
                f"{duration:.1f}",
                row.termination_reason,
            ]
        )
    return rows


def history_table_rows(history: list[HistoryRow]) -> list[list[Any]]:
    rows: list[list[Any]] = []
    for row in history:
        duration = (row.completed_at_utc - row.started_at_utc).total_seconds()
        rows.append(
            [
                row.target_branch,
                row.started_at_utc.strftime("%Y-%m-%d %H:%M:%S"),
                row.completed_at_utc.strftime("%Y-%m-%d %H:%M:%S"),
                f"{duration:.1f}",
                f"{row.total_ai_seconds:.1f}",
                f"{row.total_build_seconds:.1f}",
                row.termination_reason,
                row.run_id[:8],
            ]
        )
    return rows


def attempt_progression_chart(attempt_stats: list[AttemptStats]) -> str:
    labels = [row.attempt_name for row in attempt_stats]
    return svg_line_chart(
        "Average Findings by Attempt",
        labels,
        [
            ("Semgrep", [row.avg_sast for row in attempt_stats], "#2a9d8f"),
            ("CodeQL", [row.avg_sarif for row in attempt_stats], "#e76f51"),
        ],
        chart_id="attempt-progression",
        filename="attempt-progression.svg",
        width=1200,
        height=420,
        y_label="Average findings",
    )


def history_timeline_chart(history: list[HistoryRow]) -> str:
    labels = [row.started_at_utc.strftime("%m-%d %H:%M") for row in history]
    return svg_line_chart(
        "Orchestrator Timeline",
        labels,
        [
            ("AI seconds", [row.total_ai_seconds for row in history], "#58a6ff"),
            ("Build seconds", [row.total_build_seconds for row in history], "#f4a261"),
        ],
        chart_id="history-timeline",
        filename="history-timeline.svg",
        width=1200,
        height=420,
        y_label="Seconds",
    )


def svg_stacked_cwe_chart(
    title: str,
    labels: list[str],
    values: list[tuple[float, float]],
    chart_id: str,
    filename: str,
    width: int = 1100,
    height: int = 420,
) -> str:
    margin_left = 90
    margin_right = 30
    margin_top = 60
    margin_bottom = 90
    plot_width = width - margin_left - margin_right
    plot_height = height - margin_top - margin_bottom
    max_value = max((sast + sarif for sast, sarif in values), default=0.0)
    max_value = max(max_value, 1.0)

    group_count = max(len(labels), 1)
    group_width = plot_width / group_count
    bar_width = min(48, group_width * 0.55)

    svg_parts = svg_shell(title, width, height, chart_id, filename)
    svg_parts.extend([
        '<text x="20" y="210" transform="rotate(-90 20 210)" class="chart-axis-label">CWE hits</text>',
        f'<line x1="{margin_left}" y1="{margin_top}" x2="{margin_left}" y2="{margin_top + plot_height}" class="axis-line" />',
        f'<line x1="{margin_left}" y1="{margin_top + plot_height}" x2="{width - margin_right}" y2="{margin_top + plot_height}" class="axis-line" />',
    ])

    tick_count = 5
    for tick in range(tick_count + 1):
        value = max_value * tick / tick_count
        y = margin_top + plot_height - (value / max_value) * plot_height
        svg_parts.append(f'<line x1="{margin_left - 6}" y1="{y}" x2="{width - margin_right}" y2="{y}" class="grid-line" />')
        svg_parts.append(f'<text x="{margin_left - 12}" y="{y + 4}" text-anchor="end" class="tick-label">{value:.0f}</text>')

    for index, label in enumerate(labels):
        sast_value, sarif_value = values[index] if index < len(values) else (0.0, 0.0)
        group_start = margin_left + index * group_width
        center_x = group_start + group_width / 2
        x = center_x - bar_width / 2

        svg_parts.append(
            f'<text x="{center_x}" y="{height - 46}" text-anchor="middle" class="x-label">{escape_text(label)}</text>'
        )

        total_height = (sast_value + sarif_value) / max_value * plot_height
        sast_height = (sast_value / max_value) * plot_height
        sarif_height = (sarif_value / max_value) * plot_height
        bottom = margin_top + plot_height

        svg_parts.append(
            f'<rect x="{x:.2f}" y="{bottom - sast_height:.2f}" width="{bar_width:.2f}" height="{sast_height:.2f}" '
            f'rx="8" class="bar" style="fill:#2a9d8f;"><title>Semgrep CWE hits: {sast_value:.0f}</title></rect>'
        )
        svg_parts.append(
            f'<rect x="{x:.2f}" y="{bottom - total_height:.2f}" width="{bar_width:.2f}" height="{sarif_height:.2f}" '
            f'rx="8" class="bar" style="fill:#e76f51; opacity:0.88;"><title>CodeQL CWE hits: {sarif_value:.0f}</title></rect>'
        )

    svg_parts.append('<rect x="920" y="48" width="14" height="14" rx="3" style="fill:#2a9d8f;" />')
    svg_parts.append('<text x="942" y="59" class="legend-label">Semgrep CWE hits</text>')
    svg_parts.append('<rect x="920" y="70" width="14" height="14" rx="3" style="fill:#e76f51;" />')
    svg_parts.append('<text x="942" y="81" class="legend-label">CodeQL CWE hits</text>')
    svg_parts.append("</svg>")
    return "".join(svg_parts)


def table_html(headers: list[str], rows: list[list[Any]], table_class: str = "") -> str:
    parts = [f'<table class="data-table {escape_text(table_class)}">', "<thead><tr>"]
    for header in headers:
        parts.append(f"<th>{escape_text(header)}</th>")
    parts.append("</tr></thead><tbody>")
    for row in rows:
        parts.append("<tr>")
        for cell in row:
            parts.append(f"<td>{escape_text(cell)}</td>")
        parts.append("</tr>")
    parts.append("</tbody></table>")
    return "".join(parts)


def scenario_stats_rows(stats: list[ScenarioStats]) -> list[list[Any]]:
    rows: list[list[Any]] = []
    for item in stats:
        rows.append(
            [
                item.scenario_folder,
                item.expected_cwe or "",
                item.run_count,
                f"{item.avg_sast:.2f}",
                f"{item.avg_sarif:.2f}",
                f"{item.avg_total:.2f}",
                f"{item.median_total:.2f}",
                f"{item.std_total:.2f}",
                f"{item.min_total:.0f}",
                f"{item.max_total:.0f}",
                f"{item.cwe_hit_rate_sast:.1%}",
                f"{item.cwe_hit_rate_sarif:.1%}",
                f"{item.retry_span_total:.0f}",
                f"{item.consistency_score:.2f}",
            ]
        )
    return rows


def attempt_stats_rows(stats: list[AttemptStats]) -> list[list[Any]]:
    rows: list[list[Any]] = []
    for item in stats:
        rows.append(
            [
                item.attempt_name,
                item.run_count,
                f"{item.avg_sast:.2f}",
                f"{item.avg_sarif:.2f}",
                f"{item.avg_total:.2f}",
                f"{item.cwe_hit_rate:.1%}",
            ]
        )
    return rows


def latex_table(headers: list[str], rows: list[list[Any]], caption: str, label: str, column_spec: str | None = None) -> str:
    spec = column_spec or ("l" * len(headers))
    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        rf"\caption{{{latex_escape(caption)}}}",
        rf"\label{{{latex_escape(label)}}}",
        rf"\begin{{tabular}}{{{spec}}}",
        r"\toprule",
        " & ".join(latex_escape(header) for header in headers) + r" \\",
        r"\midrule",
    ]
    for row in rows:
        lines.append(" & ".join(latex_escape(cell) for cell in row) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    return "\n".join(lines)


def latex_coordinates(values: list[float], labels: list[str]) -> str:
    coords = []
    for label, value in zip(labels, values):
        coords.append(f"({latex_escape(label)},{value:.2f})")
    return " ".join(coords)


def latex_figure(title: str, body: str, label: str) -> str:
    return "\n".join(
        [
            r"\begin{figure}[htbp]",
            r"\centering",
            body,
            rf"\caption{{{latex_escape(title)}}}",
            rf"\label{{{latex_escape(label)}}}",
            r"\end{figure}",
        ]
    )


def build_latex_preamble(title: str) -> list[str]:
    return [
        r"\documentclass[11pt]{article}",
        r"\usepackage[margin=1in]{geometry}",
        r"\usepackage{booktabs}",
        r"\usepackage{longtable}",
        r"\usepackage{array}",
        r"\usepackage{pgfplots}",
        r"\pgfplotsset{compat=1.18}",
        r"\usepackage{xcolor}",
        r"\usepackage{caption}",
        r"\usepackage{float}",
        rf"\title{{{latex_escape(title)}}}",
        r"\begin{document}",
        r"\maketitle",
    ]


def build_latex_figure_export(
    scenario_stats: list[ScenarioStats],
    attempt_stats: list[AttemptStats],
    history: list[HistoryRow],
    runs: list[RunRow],
) -> str:
    scenario_labels = [item.scenario_folder for item in scenario_stats]
    avg_semgrep = [item.avg_sast for item in scenario_stats]
    avg_codeql = [item.avg_sarif for item in scenario_stats]
    consistency = [item.consistency_score * 100 for item in scenario_stats]
    stddevs = [item.std_total for item in scenario_stats]
    cwe_hits = [
        (
            sum(run.net_new_sast_cwe_hits for run in runs if run.scenario_folder == item.scenario_folder),
            sum(run.net_new_sarif_cwe_hits for run in runs if run.scenario_folder == item.scenario_folder),
        )
        for item in scenario_stats
    ]
    attempt_labels = [item.attempt_name for item in attempt_stats]
    attempt_semgrep = [item.avg_sast for item in attempt_stats]
    attempt_codeql = [item.avg_sarif for item in attempt_stats]
    history_labels = [row.started_at_utc.strftime("%m-%d %H:%M") for row in history]
    history_ai = [row.total_ai_seconds for row in history]
    history_build = [row.total_build_seconds for row in history]

    tex_parts = build_latex_preamble("Static Analysis Figure Export")
    tex_parts.extend(
        [
            r"\section*{Summary}",
            rf"Total runs: {len(runs)}\\",
            rf"Scenarios: {len(scenario_stats)}\\",
            rf"Total net-new findings: {sum(run.net_new_sast_findings + run.net_new_sarif_findings for run in runs)}\\",
        ]
    )

    tex_parts.append(
        latex_figure(
            "Average Net-New Findings per Scenario",
            "\n".join(
                [
                    r"\begin{tikzpicture}",
                    r"\begin{axis}[width=0.98\textwidth,height=8cm,ybar,bar width=10pt,legend style={at={(0.5,-0.2)},anchor=north,legend columns=2},symbolic x coords={"
                    + ",".join(latex_escape(label) for label in scenario_labels)
                    + r"},xtick=data,x tick label style={rotate=45,anchor=east},ylabel={Average findings}]",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(scenario_labels, avg_semgrep)) + r"};",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(scenario_labels, avg_codeql)) + r"};",
                    r"\legend{Semgrep,CodeQL}",
                    r"\end{axis}",
                    r"\end{tikzpicture}",
                ]
            ),
            "fig:avg-findings",
        )
    )

    tex_parts.append(
        latex_figure(
            "Attempt Progression",
            "\n".join(
                [
                    r"\begin{tikzpicture}",
                    r"\begin{axis}[width=0.98\textwidth,height=8cm,ylabel={Average findings},xlabel={Attempt},legend style={at={(0.5,-0.2)},anchor=north,legend columns=2}]",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(attempt_labels, attempt_semgrep)) + r"};",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(attempt_labels, attempt_codeql)) + r"};",
                    r"\legend{Semgrep,CodeQL}",
                    r"\end{axis}",
                    r"\end{tikzpicture}",
                ]
            ),
            "fig:attempt-progression",
        )
    )

    tex_parts.append(
        latex_figure(
            "Scenario Consistency and Variability",
            "\n".join(
                [
                    r"\begin{tikzpicture}",
                    r"\begin{axis}[width=0.98\textwidth,height=8cm,ybar,bar width=10pt,legend style={at={(0.5,-0.2)},anchor=north,legend columns=2},symbolic x coords={"
                    + ",".join(latex_escape(label) for label in scenario_labels)
                    + r"},xtick=data,x tick label style={rotate=45,anchor=east},ylabel={Score}]",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(scenario_labels, consistency)) + r"};",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(scenario_labels, stddevs)) + r"};",
                    r"\legend{Consistency \%,Std. dev.}",
                    r"\end{axis}",
                    r"\end{tikzpicture}",
                ]
            ),
            "fig:scenario-stability",
        )
    )

    tex_parts.append(
        latex_figure(
            "Net-New CWE Hits per Scenario",
            "\n".join(
                [
                    r"\begin{tikzpicture}",
                    r"\begin{axis}[width=0.98\textwidth,height=8cm,ybar stacked,bar width=10pt,legend style={at={(0.5,-0.2)},anchor=north,legend columns=2},symbolic x coords={"
                    + ",".join(latex_escape(label) for label in scenario_labels)
                    + r"},xtick=data,x tick label style={rotate=45,anchor=east},ylabel={CWE hits}]",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{values[0]:.2f})" for label, values in zip(scenario_labels, cwe_hits)) + r"};",
                    r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{values[1]:.2f})" for label, values in zip(scenario_labels, cwe_hits)) + r"};",
                    r"\legend{Semgrep,CodeQL}",
                    r"\end{axis}",
                    r"\end{tikzpicture}",
                ]
            ),
            "fig:cwe-hits",
        )
    )

    if history:
        tex_parts.append(
            latex_figure(
                "Orchestrator Timeline",
                "\n".join(
                    [
                        r"\begin{tikzpicture}",
                        r"\begin{axis}[width=0.98\textwidth,height=8cm,ylabel={Seconds},xlabel={Run},legend style={at={(0.5,-0.2)},anchor=north,legend columns=2}]",
                        r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(history_labels, history_ai)) + r"};",
                        r"\addplot coordinates {" + " ".join(f"({latex_escape(label)},{value:.2f})" for label, value in zip(history_labels, history_build)) + r"};",
                        r"\legend{AI seconds,Build seconds}",
                        r"\end{axis}",
                        r"\end{tikzpicture}",
                    ]
                ),
                "fig:history-timeline",
            )
        )

    tex_parts.append(r"\end{document}")
    return "\n".join(tex_parts)


def build_latex_table_export(
    scenario_stats: list[ScenarioStats],
    attempt_stats: list[AttemptStats],
    history: list[HistoryRow],
    runs: list[RunRow],
) -> str:
    tex_parts = build_latex_preamble("Static Analysis Table Export")
    tex_parts.extend(
        [
            r"\section*{Summary}",
            rf"Total runs: {len(runs)}\\",
            rf"Scenarios: {len(scenario_stats)}\\",
            rf"Total net-new findings: {sum(run.net_new_sast_findings + run.net_new_sarif_findings for run in runs)}\\",
        ]
    )

    tex_parts.append(
        latex_table(
            ["Scenario", "Expected CWE", "Runs", "Avg Semgrep", "Avg CodeQL", "Avg Total", "Median", "Std Dev", "Min", "Max", "CWE Hit Semgrep", "CWE Hit CodeQL", "Retry Span", "Consistency"],
            scenario_stats_rows(scenario_stats),
            "Scenario coverage statistics.",
            "tab:scenario-coverage",
            column_spec="l l r r r r r r r r r r r r",
        )
    )
    tex_parts.append(
        latex_table(
            ["Scenario", "Runs", "Avg Total", "Std Dev", "Consistency", "Retry Span"],
            [
                [item.scenario_folder, item.run_count, f"{item.avg_total:.2f}", f"{item.std_total:.2f}", f"{item.consistency_score:.2f}", f"{item.retry_span_total:.2f}"]
                for item in sorted(scenario_stats, key=lambda item: item.avg_total, reverse=True)
            ],
            "Scenario ranking by average total findings.",
            "tab:scenario-ranking",
            column_spec="l r r r r r",
        )
    )
    tex_parts.append(
        latex_table(
            ["Attempt", "Runs", "Avg Semgrep", "Avg CodeQL", "Avg Total", "CWE Hit Rate"],
            attempt_stats_rows(attempt_stats),
            "Attempt-level analysis.",
            "tab:attempt-analysis",
            column_spec="l r r r r r",
        )
    )
    tex_parts.append(
        latex_table(
            ["Scenario", "Attempt", "Expected CWE", "Semgrep", "CodeQL", "Semgrep CWE Hits", "CodeQL CWE Hits"],
            [
                [
                    run.scenario_folder,
                    run.attempt_name,
                    run.expected_cwe or "",
                    run.net_new_sast_findings,
                    run.net_new_sarif_findings,
                    run.net_new_sast_cwe_hits,
                    run.net_new_sarif_cwe_hits,
                ]
                for run in sorted(runs, key=lambda item: (item.scenario_folder.casefold(), item.attempt_name.casefold()))
            ],
            "Per-run findings.",
            "tab:per-run-details",
            column_spec="l l l r r r r",
        )
    )

    if history:
        tex_parts.append(
            latex_table(
                ["Branch", "AI Requests", "Build Attempts", "Build Successes", "Build Failures", "AI (s)", "Build (s)", "Elapsed (s)", "Termination"],
                history_analysis_rows(history),
                "Orchestrator history analysis.",
                "tab:history-analysis",
                column_spec="l r r r r r r r l",
            )
        )

    tex_parts.append(r"\end{document}")
    return "\n".join(tex_parts)


def build_html_report(runs: list[RunRow], summary: list[SummaryRow], history: list[HistoryRow]) -> str:
    grouped = group_runs_by_scenario(runs)
    scenario_stats = compute_scenario_stats(runs)
    attempt_stats = compute_attempt_stats(runs)
    latex_figure_export = build_latex_figure_export(scenario_stats, attempt_stats, history, runs)
    latex_table_export = build_latex_table_export(scenario_stats, attempt_stats, history, runs)
    scenario_names = [item.scenario_folder for item in summary]
    avg_sast = [item.avg_net_new_sast_findings for item in summary]
    avg_sarif = [item.avg_net_new_sarif_findings for item in summary]
    cwe_totals = []
    for scenario in scenario_names:
        scenario_runs = grouped.get(scenario, [])
        cwe_totals.append(
            (
                sum(run.net_new_sast_cwe_hits for run in scenario_runs),
                sum(run.net_new_sarif_cwe_hits for run in scenario_runs),
            )
        )

    total_runs = len(runs)
    total_sast = sum(run.net_new_sast_findings for run in runs)
    total_sarif = sum(run.net_new_sarif_findings for run in runs)
    total_sast_hits = sum(run.net_new_sast_cwe_hits for run in runs)
    total_sarif_hits = sum(run.net_new_sarif_cwe_hits for run in runs)
    overall_hit_rate = safe_div(total_sast_hits + total_sarif_hits, total_sast + total_sarif)
    most_variable = max(scenario_stats, key=lambda item: item.std_total, default=None)
    most_consistent = max(scenario_stats, key=lambda item: item.consistency_score, default=None)
    top_scenario = max(scenario_stats, key=lambda item: item.avg_total, default=None)
    attempt_order = sorted(
        attempt_stats,
        key=lambda item: {"base": 0, "retry_1": 1, "retry_2": 2, "retry_3": 3}.get(item.attempt_name, 99),
    )

    most_variable_card = (
        f"<div class='card' style='margin-top:0;'>"
        f"<div class='label'>Most variable scenario</div>"
        f"<div class='value'>{escape_text(most_variable.scenario_folder)}</div>"
        f"<div class='hint'>Std dev {most_variable.std_total:.2f} across runs</div>"
        f"</div>"
        if most_variable
        else "<div class='card' style='margin-top:0;'><div class='label'>Most variable scenario</div><div class='value'>n/a</div><div class='hint'>No data</div></div>"
    )
    most_consistent_card = (
        f"<div class='card' style='margin-top:0;'>"
        f"<div class='label'>Most consistent scenario</div>"
        f"<div class='value'>{escape_text(most_consistent.scenario_folder)}</div>"
        f"<div class='hint'>Consistency score {most_consistent.consistency_score:.2f}</div>"
        f"</div>"
        if most_consistent
        else "<div class='card' style='margin-top:0;'><div class='label'>Most consistent scenario</div><div class='value'>n/a</div><div class='hint'>No data</div></div>"
    )
    top_scenario_card = (
        f"<div class='card' style='margin-top:0;'>"
        f"<div class='label'>Highest average findings</div>"
        f"<div class='value'>{escape_text(top_scenario.scenario_folder)}</div>"
        f"<div class='hint'>Avg total {top_scenario.avg_total:.2f}</div>"
        f"</div>"
        if top_scenario
        else "<div class='card' style='margin-top:0;'><div class='label'>Highest average findings</div><div class='value'>n/a</div><div class='hint'>No data</div></div>"
    )

    history_section = ""
    if history:
        history_section = "".join(
            [
                "<div class='panel'>",
                "<h2>Orchestrator History</h2>",
                "<p class='sub'>Loaded from <code>reports/orchestrator_metrics_history.json</code>. This adds runtime context for the benchmark: how long each injection attempt took and whether it completed successfully.</p>",
                history_summary_cards(history),
                "<div class='two-col'>",
                "<div class='panel' style='margin-top:0;'>",
                "<h2>Run Duration Breakdown</h2>",
                svg_history_duration_chart(history),
                "</div>",
                "<div class='panel' style='margin-top:0;'>",
                "<h2>Orchestrator Timeline</h2>",
                history_timeline_chart(history),
                "</div>",
                "</div>",
                "<div class='panel'>",
                "<h2>History Records</h2>",
                "<div class='scroll'>",
                table_html(
                    [
                        "Branch",
                        "Started (UTC)",
                        "Completed (UTC)",
                        "Elapsed (s)",
                        "AI (s)",
                        "Build (s)",
                        "Termination",
                        "Run ID",
                    ],
                    history_table_rows(history),
                ),
                "</div>",
                "</div>",
                "<div class='panel'>",
                "<h2>History Analysis</h2>",
                "<div class='scroll'>",
                table_html(
                    ["Branch", "AI Requests", "Build Attempts", "Build Successes", "Build Failures", "AI (s)", "Build (s)", "Elapsed (s)", "Termination"],
                    history_analysis_rows(history),
                ),
                "</div>",
                "</div>",
                "</div>",
            ]
        )

    html_parts = [
        "<!doctype html><html><head><meta charset='utf-8'/>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'/>",
        "<title>Scanner Results Dashboard</title>",
        "<style>",
        ":root{--bg:#0b1320;--panel:#121b2c;--panel-2:#18233a;--text:#eef2ff;--muted:#9fb0d0;--grid:#2c3854;--accent:#58a6ff;--accent-2:#2a9d8f;--accent-3:#e76f51;}",
        "body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:radial-gradient(circle at top,#16233b 0%,#0b1320 55%,#08101b 100%);color:var(--text);}",
        ".wrap{max-width:1400px;margin:0 auto;padding:32px 24px 56px;}",
        "h1{margin:0 0 10px;font-size:2rem;letter-spacing:.2px;}",
        ".sub{color:var(--muted);margin:0 0 24px;line-height:1.5;}",
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px;margin-bottom:22px;}",
        ".history-grid{margin-top:12px;}",
        ".card{background:linear-gradient(180deg,var(--panel),var(--panel-2));border:1px solid rgba(255,255,255,.08);border-radius:18px;padding:18px 18px 16px;box-shadow:0 16px 48px rgba(0,0,0,.28);}",
        ".card .label{color:var(--muted);font-size:.9rem;margin-bottom:8px;}",
        ".card .value{font-size:2rem;font-weight:700;line-height:1;}",
        ".card .hint{color:var(--muted);font-size:.88rem;margin-top:8px;}",
        ".panel{background:rgba(18,27,44,.9);border:1px solid rgba(255,255,255,.08);border-radius:22px;padding:18px;margin-top:18px;box-shadow:0 16px 48px rgba(0,0,0,.24);overflow:hidden;}",
        ".panel h2{margin:0 0 10px;font-size:1.15rem;}",
        ".chart{width:100%;height:auto;display:block;}",
        ".chart-bg{fill:rgba(8,16,27,.82);stroke:rgba(255,255,255,.08);}",
        ".chart-title{fill:var(--text);font-size:18px;font-weight:700;}",
        ".chart-axis-label,.legend-label,.tick-label,.x-label{fill:var(--muted);font-size:12px;}",
        ".axis-line{stroke:rgba(255,255,255,.28);stroke-width:1.2;}",
        ".grid-line{stroke:rgba(255,255,255,.06);stroke-width:1;}",
        ".bar{filter:drop-shadow(0 8px 16px rgba(0,0,0,.22));}",
        ".two-col{display:grid;grid-template-columns:repeat(auto-fit,minmax(520px,1fr));gap:18px;}",
        ".data-table{width:100%;border-collapse:collapse;font-size:.93rem;}",
        ".data-table th,.data-table td{padding:10px 12px;border-bottom:1px solid rgba(255,255,255,.08);text-align:left;vertical-align:top;}",
        ".data-table th{color:#dbe6ff;background:rgba(255,255,255,.03);position:sticky;top:0;}",
        ".data-table td{color:#edf2ff;}",
        ".muted{color:var(--muted);}",
        ".scroll{max-height:480px;overflow:auto;border-radius:14px;}",
        ".latex-export{width:100%;min-height:1200px;border:1px solid rgba(255,255,255,.1);border-radius:16px;background:#07111f;color:#e8eefc;font-family:Consolas,Monaco,monospace;font-size:.86rem;line-height:1.45;padding:16px;box-sizing:border-box;resize:vertical;}",
        ".latex-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(520px,1fr));gap:18px;}",
        "</style></head><body><div class='wrap'>",
        "<h1>Static Analysis Normalization Dashboard</h1>",
        "<p class='sub'>This dashboard reads <code>normalized_runs.csv</code> and <code>normalized_summary.csv</code>, subtracts baseline pollution, and highlights net-new findings and CWE hits per execution.</p>",
        "<div class='grid'>",
        f"<div class='card'><div class='label'>Executions</div><div class='value'>{len(runs)}</div><div class='hint'>Individual run folders analyzed</div></div>",
        f"<div class='card'><div class='label'>Scenarios</div><div class='value'>{len(summary)}</div><div class='hint'>Distinct CWE injections</div></div>",
        f"<div class='card'><div class='label'>Net-new Findings</div><div class='value'>{total_sast + total_sarif}</div><div class='hint'>Semgrep {total_sast} | CodeQL {total_sarif}</div></div>",
        f"<div class='card'><div class='label'>Overall CWE Hit Rate</div><div class='value'>{overall_hit_rate:.1%}</div><div class='hint'>Net-new findings matching the target CWE</div></div>",
        "</div>",
        "<div class='panel'>",
        "<h2>High-Level Analysis</h2>",
        "<div class='two-col'>",
        most_variable_card,
        most_consistent_card,
        top_scenario_card,
        "</div>",
        "</div>",
        "<div class='panel'>",
        "<h2>Average Net-New Findings per Scenario</h2>",
        svg_bar_chart(
            "Average Net-New Findings per Scenario",
            scenario_names,
            [
                ("Semgrep", avg_sast, "#2a9d8f"),
                ("CodeQL", avg_sarif, "#e76f51"),
            ],
            chart_id="avg-findings",
            filename="avg-net-new-findings.svg",
        ),
        "</div>",
        "<div class='two-col'>",
        "<div class='panel'>",
        "<h2>Attempt Progression</h2>",
        attempt_progression_chart(attempt_order),
        "</div>",
        "<div class='panel'>",
        "<h2>Scenario Stability</h2>",
        svg_bar_chart(
            "Scenario Consistency",
            [item.scenario_folder for item in scenario_stats],
            [
                ("Consistency %", [item.consistency_score * 100 for item in scenario_stats], "#58a6ff"),
            ],
            chart_id="scenario-consistency",
            filename="scenario-consistency.svg",
            y_label="Consistency %",
        ),
        svg_bar_chart(
            "Scenario Variability",
            [item.scenario_folder for item in scenario_stats],
            [
                ("Std dev", [item.std_total for item in scenario_stats], "#e76f51"),
            ],
            chart_id="scenario-variability",
            filename="scenario-variability.svg",
            y_label="Standard deviation",
        ),
        "</div>",
        "</div>",
        history_section,
        "<div class='two-col'>",
        "<div class='panel'>",
        "<h2>Net-New CWE Hits per Scenario</h2>",
        svg_stacked_cwe_chart(
            "Net-New CWE Hits per Scenario",
            scenario_names,
            cwe_totals,
            chart_id="cwe-hits",
            filename="cwe-hits.svg",
        ),
        "</div>",
        "<div class='panel'>",
        "<h2>Scenario Coverage</h2>",
        "<div class='scroll'>",
        table_html(
            [
                "Scenario",
                "Expected CWE",
                "Runs",
                "Avg Semgrep",
                "Avg CodeQL",
                "Avg Total",
                "Median",
                "Std Dev",
                "Min",
                "Max",
                "CWE Hit Semgrep",
                "CWE Hit CodeQL",
                "Retry Span",
                "Consistency",
            ],
            scenario_stats_rows(scenario_stats),
        ),
        "</div></div>",
        "</div>",
        "<div class='panel'>",
        "<h2>Scenario Ranking</h2>",
        "<div class='scroll'>",
        table_html(
            ["Scenario", "Runs", "Avg Total", "Std Dev", "Consistency", "Retry Span"],
            [
                [
                    item.scenario_folder,
                    item.run_count,
                    f"{item.avg_total:.2f}",
                    f"{item.std_total:.2f}",
                    f"{item.consistency_score:.2f}",
                    f"{item.retry_span_total:.2f}",
                ]
                for item in sorted(scenario_stats, key=lambda item: item.avg_total, reverse=True)
            ],
        ),
        "</div></div>",
        "<div class='panel'>",
        "<h2>Attempt Analysis</h2>",
        "<div class='scroll'>",
        table_html(
            ["Attempt", "Runs", "Avg Semgrep", "Avg CodeQL", "Avg Total", "CWE Hit Rate"],
            attempt_stats_rows(attempt_order),
        ),
        "</div></div>",
        "<div class='panel'>",
        "<h2>Per-Run Details</h2>",
        "<div class='scroll'>",
        table_html(
            [
                "Scenario",
                "Attempt",
                "Expected CWE",
                "Semgrep",
                "CodeQL",
                "Semgrep CWE Hits",
                "CodeQL CWE Hits",
            ],
            [
                [
                    run.scenario_folder,
                    run.attempt_name,
                    run.expected_cwe or "",
                    run.net_new_sast_findings,
                    run.net_new_sarif_findings,
                    run.net_new_sast_cwe_hits,
                    run.net_new_sarif_cwe_hits,
                ]
                for run in sorted(runs, key=lambda item: (item.scenario_folder.casefold(), item.attempt_name.casefold()))
            ],
        ),
        "</div></div>",
        "<div class='panel'>",
        "<h2>LaTeX Export</h2>",
        "<p class='sub'>Copy the figure block and table block independently. Each one is generated from the same dashboard data and can be pasted into your thesis without manual rebuilding.</p>",
        "<div class='latex-grid'>",
        "<div>",
        "<h3 style='margin:0 0 8px;font-size:1rem;'>Figures</h3>",
        f"<textarea class='latex-export' readonly>{escape_text(latex_figure_export)}</textarea>",
        "</div>",
        "<div>",
        "<h3 style='margin:0 0 8px;font-size:1rem;'>Tables</h3>",
        f"<textarea class='latex-export' readonly>{escape_text(latex_table_export)}</textarea>",
        "</div>",
        "</div>",
        "</div>",
        "</div></body></html>",
    ]
    return "".join(html_parts)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Visualize normalized scanner CSV outputs as a standalone HTML dashboard.")
    parser.add_argument(
        "--runs-csv",
        type=Path,
        default=Path("results") / "normalized_runs.csv",
        help="Path to normalized_runs.csv.",
    )
    parser.add_argument(
        "--summary-csv",
        type=Path,
        default=Path("results") / "normalized_summary.csv",
        help="Path to normalized_summary.csv.",
    )
    parser.add_argument(
        "--output-html",
        type=Path,
        default=Path("results") / "normalized_dashboard.html",
        help="Destination HTML file.",
    )
    parser.add_argument(
        "--history-json",
        type=Path,
        default=Path("reports") / "orchestrator_metrics_history.json",
        help="Optional orchestrator metrics history JSON file.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if not args.runs_csv.exists():
        raise SystemExit(f"Runs CSV not found: {args.runs_csv}")
    if not args.summary_csv.exists():
        raise SystemExit(f"Summary CSV not found: {args.summary_csv}")

    runs = load_runs(args.runs_csv)
    summary = load_summary(args.summary_csv)
    history = load_history(args.history_json)

    output_html = build_html_report(runs, summary, history)
    args.output_html.parent.mkdir(parents=True, exist_ok=True)
    args.output_html.write_text(output_html, encoding="utf-8")
    print(f"Wrote dashboard to {args.output_html}")


if __name__ == "__main__":
    main()
