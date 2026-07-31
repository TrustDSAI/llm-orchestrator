import argparse
import csv
import html
import json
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


def escape_text(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def svg_bar_chart(
    title: str,
    labels: list[str],
    series: list[tuple[str, list[float], str]],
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

    svg_parts = [
        f'<svg viewBox="0 0 {width} {height}" class="chart" role="img" aria-label="{escape_text(title)}">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="20" class="chart-bg" />',
        f'<text x="{width / 2}" y="34" text-anchor="middle" class="chart-title">{escape_text(title)}</text>',
        f'<text x="20" y="{height / 2}" transform="rotate(-90 20 {height / 2})" class="chart-axis-label">{escape_text(y_label)}</text>',
    ]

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


def svg_stacked_cwe_chart(
    title: str,
    labels: list[str],
    values: list[tuple[float, float]],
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

    svg_parts = [
        f'<svg viewBox="0 0 {width} {height}" class="chart" role="img" aria-label="{escape_text(title)}">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="20" class="chart-bg" />',
        f'<text x="{width / 2}" y="34" text-anchor="middle" class="chart-title">{escape_text(title)}</text>',
        '<text x="20" y="210" transform="rotate(-90 20 210)" class="chart-axis-label">CWE hits</text>',
        f'<line x1="{margin_left}" y1="{margin_top}" x2="{margin_left}" y2="{margin_top + plot_height}" class="axis-line" />',
        f'<line x1="{margin_left}" y1="{margin_top + plot_height}" x2="{width - margin_right}" y2="{margin_top + plot_height}" class="axis-line" />',
    ]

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


def build_html_report(runs: list[RunRow], summary: list[SummaryRow], history: list[HistoryRow]) -> str:
    grouped = group_runs_by_scenario(runs)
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
                "</div></div>",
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
        "</style></head><body><div class='wrap'>",
        "<h1>Static Analysis Normalization Dashboard</h1>",
        "<p class='sub'>This dashboard reads <code>normalized_runs.csv</code> and <code>normalized_summary.csv</code>, subtracts baseline pollution, and highlights net-new findings and CWE hits per execution.</p>",
        "<div class='grid'>",
        f"<div class='card'><div class='label'>Executions</div><div class='value'>{len(runs)}</div><div class='hint'>Individual run folders analyzed</div></div>",
        f"<div class='card'><div class='label'>Scenarios</div><div class='value'>{len(summary)}</div><div class='hint'>Distinct CWE injections</div></div>",
        f"<div class='card'><div class='label'>Net-new SAST findings</div><div class='value'>{sum(run.net_new_sast_findings for run in runs)}</div><div class='hint'>Across all executions</div></div>",
        f"<div class='card'><div class='label'>Net-new SARIF findings</div><div class='value'>{sum(run.net_new_sarif_findings for run in runs)}</div><div class='hint'>Across all executions</div></div>",
        "</div>",
        "<div class='panel'>",
        "<h2>Average Net-New Findings per Scenario</h2>",
        svg_bar_chart(
            "Average Net-New Findings per Scenario",
            scenario_names,
            [
                ("SAST", avg_sast, "#2a9d8f"),
                ("SARIF", avg_sarif, "#e76f51"),
            ],
        ),
        "</div>",
        history_section,
        "<div class='two-col'>",
        "<div class='panel'>",
        "<h2>Net-New CWE Hits per Scenario</h2>",
        svg_stacked_cwe_chart(
            "Net-New CWE Hits per Scenario",
            scenario_names,
            cwe_totals,
        ),
        "</div>",
        "<div class='panel'>",
        "<h2>Scenario Coverage</h2>",
        "<div class='scroll'>",
        table_html(
            ["Scenario", "Expected CWE", "Runs", "Avg SAST", "Avg SARIF"],
            [
                [
                    item.scenario_folder,
                    item.expected_cwe or "",
                    len(grouped.get(item.scenario_folder, [])),
                    f"{item.avg_net_new_sast_findings:.2f}",
                    f"{item.avg_net_new_sarif_findings:.2f}",
                ]
                for item in summary
            ],
        ),
        "</div></div>",
        "</div>",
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
