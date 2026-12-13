"""Render the README engineering benchmark summary from canonical project artifacts."""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
import re
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports" / "project-benchmark" / "current.json"
ANALYSIS = ROOT / "reports" / "project-benchmark" / "analysis-summary.json"
README = ROOT / "README.md"
START = "<!-- FUSE PROJECT BENCHMARK SUMMARY:START -->"
END = "<!-- FUSE PROJECT BENCHMARK SUMMARY:END -->"


def _text(value: object) -> str:
    value = " ".join(str(value).split())
    value = html.escape(value, quote=False)
    return re.sub(r"([\\`*_{}\[\]|!>#+])", r"\\\1", value)


def _code(value: object) -> str:
    value = " ".join(str(value).split())
    value = html.escape(value, quote=False).replace("`", "&#96;").replace("|", "&#124;")
    return f"`{value}`"


def _count(value: object) -> str:
    if not isinstance(value, (int, float)):
        return "n/a"
    return f"{value:,.0f}"


def _rate(value: object, unit: str) -> str:
    if not isinstance(value, (int, float)):
        return "NOT_MEASURED"
    return f"{value:,.3f} {unit}"


def _seconds(value: object) -> str:
    if not isinstance(value, (int, float)):
        return "NOT_MEASURED"
    return f"{value:.3f} s"


def _platform_summary(report: dict[str, Any]) -> str:
    rows = report.get("cross_platform", {})
    return ", ".join(
        f"{platform}: tests {rows.get(platform, {}).get('tests', 'NOT_TESTED')}, wheel {rows.get(platform, {}).get('wheel_install', 'NOT_TESTED')}, core scan {rows.get(platform, {}).get('core_scan', 'NOT_TESTED')}, doctor {rows.get(platform, {}).get('doctor', 'NOT_TESTED')}"
        for platform in ("windows", "linux", "macos")
    )


def render_summary(report: dict[str, Any], analysis_artifact: dict[str, Any]) -> str:
    analysis = analysis_artifact.get("analysis", {})
    if analysis != report.get("analysis_summary"):
        raise ValueError("R analysis summary does not match the canonical project benchmark")
    benchmark = report["benchmark"]
    engine = report["engine"]
    engine_analysis = analysis["engine"]
    coverage = report["controlled_coverage"]
    release = report["release_comparison"]
    release_analysis = analysis.get("release_comparison", {}).get("aggregate", {})
    wheel = report["packaging"].get("wheel", {})
    sdist = report["packaging"].get("sdist", {})
    rss_values = [
        scope.get("process_tree_rss_bytes", {}).get("maximum")
        for scope in engine.get("scopes", [])
        if isinstance(scope.get("process_tree_rss_bytes", {}).get("maximum"), (int, float))
    ]
    max_rss_mib = max(rss_values) / 1048576 if rss_values else None

    lines = [
        "## FUSE engineering benchmark",
        "",
        "This measures the FUSE scanner, RTL parsers, validation, reporting, packaging, and platform checks. It is separate from the optional [model review benchmark](site/benchmarks/model/).",
        "",
        f"FUSE {_code(benchmark.get('fuse_version', 'unknown'))} at {_code(benchmark.get('fuse_sha') or 'unknown')}; benchmark method {_code(benchmark.get('method_version', 'unknown'))}; corpus {_code(benchmark.get('corpus', {}).get('sha256', 'unknown'))}.",
        "",
        f"The campaign measured {_count(engine.get('repository_count'))} pinned repository scopes and {_count(engine.get('files_scanned'))} files ({_count(engine.get('source_bytes_read'))} bytes). Median per-scope throughput was {_rate(engine_analysis.get('median_scope_files_per_second'), 'files/s')} and {_rate(engine_analysis.get('median_scope_mebibytes_per_second'), 'MiB/s')}. Maximum sampled process-tree RSS was {_rate(max_rss_mib, 'MiB')}; no composite FUSE score is calculated.",
        "",
        "| Repository | Files | Median | Files/s | MiB/s | Peak RSS | Candidate observations | Coverage |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for scope in engine.get("scopes", []):
        rss = scope.get("process_tree_rss_bytes", {})
        rss_mib = (
            rss.get("maximum") / 1048576 if isinstance(rss.get("maximum"), (int, float)) else None
        )
        lines.append(
            "| {} | {} | {} | {} | {} | {} | {} | {} |".format(
                _text(scope.get("repository", scope.get("repository_id", "unknown"))),
                _count(scope.get("files_scanned")),
                _seconds(scope.get("wall_time_seconds", {}).get("median")),
                _rate(scope.get("files_per_second_at_median"), "files/s"),
                _rate(scope.get("mebibytes_per_second_at_median"), "MiB/s"),
                _rate(rss_mib, "MiB"),
                _count(scope.get("finding_count")),
                _text(scope.get("native_analysis_status", "unknown")),
            )
        )

    formal = report.get("formal", {})
    active = report.get("active_validation", {})
    lines.extend(
        [
            "",
            f"Controlled coverage contains {_count(coverage.get('case_count'))} frozen cases: {_count(coverage.get('supported_cases'))} supported, {_count(coverage.get('partial_cases'))} partial, {_count(coverage.get('expected_abstentions'))} expected abstentions, and {_count(coverage.get('unsupported_cases'))} unsupported. Expected signal matches were {_count(coverage.get('expected_signal_matches'))}/{_count(coverage.get('expected_signal_match_eligible'))}; this is fixture agreement, not vulnerability accuracy.",
            "",
            f"RTL parser evaluation covered {_count(report.get('rtl', {}).get('selected_files'))} files in three cohorts. Native and ANTLR timings and structure counts are shown per cohort; parser equivalence is not claimed. Formal status: {_code(formal.get('status', 'NOT_MEASURED'))}; model-incomplete fixture: {_code(formal.get('model_incomplete_fixture', 'NOT_REPRESENTED'))}.",
            "",
            f"Active validation policy: {_count(active.get('policy_cases_passed'))}/{_count(active.get('policy_case_count'))} cases passed; live target runs: {_count(active.get('live_target_runs'))}. These are authorization invariants, not attack-detection accuracy.",
            "",
            f"Packaging measured a {_count(wheel.get('size_bytes'))}-byte wheel and {_count(sdist.get('size_bytes'))}-byte source distribution. Platform results: {_text(_platform_summary(report))}.",
            "",
        ]
    )
    if release.get("status") == "MEASURED" and release_analysis:
        ratio = release_analysis.get("speedup_baseline_over_candidate")
        if isinstance(ratio, (int, float)) and ratio > 0:
            relative = (1 / ratio - 1) * 100
            direction = "slower" if relative > 0 else "faster" if relative < 0 else "unchanged"
            lines.append(
                f"The comparable 0.6.0 and 0.7.0rc2 core runs covered {_count(release.get('comparable_scope_count'))} identical scopes. Summed median time was {_seconds(release_analysis.get('baseline_summed_median_seconds'))} for 0.6.0 and {_seconds(release_analysis.get('candidate_summed_median_seconds'))} for 0.7.0rc2; the candidate was {abs(relative):.1f}% {direction}. This single Windows machine comparison does not establish cross-platform performance."
            )
    else:
        lines.append("A comparable 0.6.0 release measurement was not available.")
    lines.extend(
        [
            "",
            "Candidate observations are unadjudicated scan telemetry, not confirmed vulnerabilities. The hosted platform matrix is not a cross-platform performance benchmark. Dedicated clean optional-extra install, doctor-state, zero-finding semantics, malformed-input, and cancellation cohorts were not run. The model benchmark remains separate.",
            "",
            "See the [canonical machine-readable report](reports/project-benchmark/current.json), [generated report and charts](reports/project-benchmark/current.md), [methodology and reproduction guide](research/project-benchmark/README.md), and [interactive FUSE dashboard](https://vigil-fuse.vercel.app/benchmarks/fuse/).",
            "",
        ]
    )
    return "\n".join(lines)


def update_readme(readme_text: str, summary: str) -> str:
    if readme_text.count(START) != readme_text.count(END) or readme_text.count(START) > 1:
        raise ValueError("README project benchmark markers are unbalanced or duplicated")
    block = f"{START}\n{summary}{END}"
    if START in readme_text:
        start = readme_text.index(START)
        end = readme_text.index(END, start) + len(END)
        return readme_text[:start] + block + readme_text[end:]
    model_marker = "<!-- FUSE MODEL BENCHMARK SUMMARY:START -->"
    anchor = model_marker if model_marker in readme_text else "## Language composition"
    if anchor not in readme_text:
        raise ValueError("README is missing a benchmark summary insertion point")
    position = readme_text.index(anchor)
    return readme_text[:position] + block + "\n\n" + readme_text[position:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=REPORT)
    parser.add_argument("--analysis", type=Path, default=ANALYSIS)
    parser.add_argument("--readme", type=Path, default=README)
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        report = json.loads(arguments.report.read_text(encoding="utf-8"))
        analysis = json.loads(arguments.analysis.read_text(encoding="utf-8"))
        source = arguments.readme.read_text(encoding="utf-8")
        rendered = update_readme(source, render_summary(report, analysis))
        if arguments.check:
            if rendered != source:
                raise ValueError("README project benchmark summary is stale")
            print("README project benchmark summary matches canonical JSON and R analysis")
        else:
            arguments.readme.write_text(rendered, encoding="utf-8", newline="\n")
            print(f"Updated {arguments.readme}")
        return 0
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        print(f"project benchmark README error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
