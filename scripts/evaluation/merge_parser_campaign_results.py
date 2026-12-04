from __future__ import annotations

import argparse
import hashlib
import json
import statistics
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = ROOT / "reports" / "evaluation-program" / "0.7-ground-truth"
STATE_KEYS = (
    "fully_parsed_files",
    "partially_parsed_files",
    "unparseable_files",
    "unsupported_files",
    "failed_files",
    "not_processed_files",
)


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path.name}")
    return value


def _quantile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return round(ordered[low] + (ordered[high] - ordered[low]) * (position - low), 3)


def _timing(values: list[float]) -> dict[str, float]:
    return {
        "median_seconds": round(statistics.median(values), 3),
        "p90_seconds": _quantile(values, 0.90),
        "p95_seconds": _quantile(values, 0.95),
        "max_seconds": max(values),
    }


def _rebuild(
    first_path: Path,
    repeat_path: Path,
    extension_path: Path,
    reverification_path: Path,
    report_path: Path,
    markdown_path: Path,
) -> tuple[dict[str, Any], str]:
    first = _read(first_path)
    repeat = _read(repeat_path)
    extension = _read(extension_path)
    reverification = _read(reverification_path)
    manifest_path = OUTPUT_DIR / "parser-stress-manifest-v1.json"
    manifest = _read(manifest_path)
    manifest_sha256 = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    manifest_by_repo = {item["repository"]: item for item in manifest["repositories"]}
    first_by_repo = {item["repository"]: item for item in first["repositories"]}
    repeat_by_repo = {item["repository"]: item for item in repeat["repositories"]}
    extension_by_repo = {item["repository"]: item for item in extension["repositories"]}
    reverification_by_repo = {item["repository"]: item for item in reverification["repositories"]}
    if len(manifest_by_repo) != 20 or len(first_by_repo) != 10 or len(repeat_by_repo) != 10:
        raise ValueError("Expected the twenty-repository manifest and first ten scan records")
    if len(extension_by_repo) != 10 or len(reverification_by_repo) != 10:
        raise ValueError("Expected two ten-repository extension result sets")

    rows: list[dict[str, Any]] = []
    for name, later in repeat_by_repo.items():
        earlier = first_by_repo[name]
        if later.get("semantic_match") is not True:
            raise ValueError(f"The initial repeat did not match for {name}")
        rows.append(
            {
                "repository": name,
                "commit_sha": later["commit_sha"],
                "group": manifest_by_repo[name]["group"],
                "status": "completed",
                "files_scanned": later["files_scanned"],
                "source_bytes_read": later["source_bytes_read"],
                "finding_count": later["finding_count"],
                "sarif_result_count": later["sarif_result_count"],
                "finding_keys_sha256": later["finding_keys_digest"],
                "run_1_seconds": earlier["elapsed_seconds"],
                "run_2_seconds": later["elapsed_seconds"],
                "repeat_semantic_match": True,
                "mismatched_components": [],
                "parse_analyzer_input_totals": later["parse_state_totals"],
                "parse_analyzers": later["parse_analyzers"],
                "stable_component_sha256": later["stable_digests"],
                "semantic_digest_sha256": later["semantic_digest"],
                "matlab_rule_coverage": [
                    item for item in later["parse_analyzers"] if "MAT-" in item["name"]
                ],
            }
        )

    for name, original in extension_by_repo.items():
        checked = reverification_by_repo[name]
        if original.get("repeat_semantic_match") is not True:
            raise ValueError(f"The initial extension repeat did not match for {name}")
        if checked.get("repeat_semantic_match") is not True:
            raise ValueError(f"The extension re-verification did not match for {name}")
        if [run["stable_component_sha256"] for run in original["runs"]] != [
            run["stable_component_sha256"] for run in checked["runs"]
        ]:
            raise ValueError(f"Extension digests changed during re-verification for {name}")
        earlier, repeat_record = original["runs"]
        final = checked["runs"][-1]
        rows.append(
            {
                "repository": name,
                "commit_sha": checked["commit_sha"],
                "group": manifest_by_repo[name]["group"],
                "status": "completed",
                "files_discovered": final["files_discovered"],
                "files_selected": final["files_selected"],
                "files_scanned": final["files_scanned"],
                "source_bytes_read": final["source_bytes_read"],
                "finding_count": final["finding_count"],
                "finding_rule_counts": final["finding_rule_counts"],
                "finding_severity_counts": final["finding_severity_counts"],
                "sarif_result_count": final["sarif_result_count"],
                "run_1_seconds": earlier["elapsed_seconds"],
                "run_2_seconds": repeat_record["elapsed_seconds"],
                "repeat_semantic_match": True,
                "mismatched_components": [],
                "analyzer_status_counts": final["analyzer_status_counts"],
                "parse_analyzer_input_totals": final["parse_analyzer_input_totals"],
                "parse_analyzers": final["parse_analyzers"],
                "diagnostic_count": final["diagnostic_count"],
                "partial_analyzers": [
                    {
                        "name": item["name"],
                        "summary": item["detail_summary"],
                    }
                    for item in final["analyzer_summaries"]
                    if item["status"] == "partial" and item["detail_summary"] is not None
                ],
                "stable_component_sha256": final["stable_component_sha256"],
                "additional_reverification": {
                    "passes": 2,
                    "semantic_match_original": True,
                },
            }
        )

    rows.sort(key=lambda item: item["repository"])
    if len(rows) != 20 or len({item["repository"] for item in rows}) != 20:
        raise ValueError("The combined report must contain twenty unique repositories")
    if any(
        item["commit_sha"] != manifest_by_repo[item["repository"]]["commit_sha"] for item in rows
    ):
        raise ValueError("A repository result does not match the pinned manifest SHA")

    run1 = [item["run_1_seconds"] for item in rows]
    run2 = [item["run_2_seconds"] for item in rows]
    parser_states = {key: 0 for key in STATE_KEYS}
    diagnostic_reasons: dict[str, int] = {}
    rule_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    analyzer_statuses: dict[str, int] = {}
    for item in rows:
        for key, value in item["parse_analyzer_input_totals"].items():
            if key in parser_states:
                parser_states[key] += value
        for analyzer in item.get("parse_analyzers", []):
            for reason, count in (
                analyzer.get("parse_coverage", {}).get("diagnostic_reasons_retained", {}).items()
            ):
                diagnostic_reasons[reason] = diagnostic_reasons.get(reason, 0) + count
        for rule_id, count in item.get("finding_rule_counts", {}).items():
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + count
        for severity, count in item.get("finding_severity_counts", {}).items():
            severity_counts[severity] = severity_counts.get(severity, 0) + count
        for status, count in item.get("analyzer_status_counts", {}).items():
            analyzer_statuses[status] = analyzer_statuses.get(status, 0) + count

    files_scanned = sum(item["files_scanned"] for item in rows)
    source_bytes = sum(item["source_bytes_read"] for item in rows)
    finding_count = sum(item["finding_count"] for item in rows)
    report = _read(OUTPUT_DIR / "parser-torture.json")
    report["status"] = "validated_scoped_sample"
    report["scope"] = {
        "input_source": "bounded authored fixtures, temporary in-memory repositories, and twenty pinned public source checkouts",
        "target_code_executed": False,
        "public_builds_run": False,
        "network_during_scan": False,
        "network_control": "Network isolation was supplied by the recorded campaign environment; the runner does not enforce outbound network restrictions for future runs.",
        "scan_profile": "generic",
        "per_repository_scan_timeout_seconds": 120,
        "timing_interpretation": "Two initial local runs on one Windows host. The first pass was not a controlled cold-cache benchmark. Reported times are descriptive for this exact sample only.",
        "performance_claims": "none beyond the recorded host-local measurements",
    }
    report["real_repository_validation"] = {
        "repositories_attempted": 20,
        "repositories_completed": 20,
        "repositories_failed": 0,
        "repeat_runs_per_repository": 2,
        "semantic_mismatches": 0,
        "additional_reverification": {
            "repositories": 10,
            "passes_per_repository": 2,
            "semantic_mismatches": 0,
            "result": "All six normalized semantic component digests matched the original two-run records.",
        },
        "files_scanned_total": files_scanned,
        "source_bytes_read_total": source_bytes,
        "finding_count_total": finding_count,
        "finding_count_interpretation": "Scanner signals only. Findings are not adjudicated and this is not an accuracy result.",
        "extension_reverification_rule_findings": rule_counts,
        "extension_reverification_severity_counts": severity_counts,
        "extension_reverification_analyzer_status_counts": analyzer_statuses,
        "parser_analyzer_input_state_totals": parser_states,
        "parser_state_accounting_note": "Counts are sums across parser-capable analyzer inputs; the same source file can be counted more than once when multiple analyzers process it.",
        "diagnostic_reason_totals": diagnostic_reasons,
        "initial_pair_performance": {
            "run_1": _timing(run1),
            "run_2": _timing(run2),
            "interpretation": "Run-to-run timing changed substantially on larger checkouts. These are not controlled throughput or cross-platform benchmarks.",
        },
        "partial_analyzer_cases": [
            {"repository": item["repository"], "analyzers": item["partial_analyzers"]}
            for item in rows
            if item.get("partial_analyzers")
        ],
        "repositories": rows,
        "interpretation": "All twenty pinned checkouts completed both source-only runs. No parser input was marked failed or not processed in the parser coverage records. Partial MATLAB and analyzer coverage remains visible; unsupported and unparseable inputs are not clean inputs.",
        "matlab_sample_note": "Five MATLAB-identified public repositories were analyzed for MAT-001 and MAT-002. They produced no findings in the supported parsed flows. Chebfun had approximately 11 percent partial MAT-rule inputs; MATLAB MVC and ROS were also partially parsed. SDL and RNX Kit .m files were largely Objective-C or unsupported and are not MATLAB negative controls.",
        "reproducibility": {
            "manifest": "reports/evaluation-program/0.7-ground-truth/parser-stress-manifest-v1.json",
            "manifest_sha256": manifest_sha256,
            "runner": "scripts/evaluation/run_parser_stress.py",
            "result_merger": "scripts/evaluation/merge_parser_campaign_results.py",
            "checkout_requirement": "Each source checkout must be a clean directory named after the repository component and at the exact manifest SHA.",
            "output_policy": "The runner writes hashes, counts, parser states, and safe diagnostic categories; it omits absolute paths and source excerpts.",
            "git_command_timeout_seconds": 30,
            "network_isolation_enforced_by_runner": False,
            "run_snapshots_retained": False,
            "run_snapshot_limitations": "The raw per-run JSON inputs are not retained, so the saved report's repeatability digests cannot be independently recomputed from the checked-in artifacts.",
        },
    }
    report["campaign_classification"] = (
        "repeatable_for_twenty_pinned_public_repositories; no_parser_failure_observed; partial_and_unsupported_coverage_remains"
    )

    markdown = [
        "# Parser torture campaign",
        "",
        "## Scope and method",
        "",
        "FUSE 0.6.0 source was run with the generic profile against twenty public repositories frozen at exact Git SHAs. The scan runner verifies each checkout is clean and matches the manifest before scanning. Target source was not executed. Public builds were not run. Network access was disabled by the recorded campaign environment; the runner does not enforce outbound network restrictions for future runs. The per-repository scan limit was 120 seconds.",
        "",
        "The cohort combines five parser-stress repositories, five MATLAB repositories, and ten additional Python, C/C++, Rust, Java, TypeScript, Docker, and workflow repositories. The manifest records every repository and SHA. Each received two initial scans. The ten-repository extension was then repeated twice more with matching semantic hashes.",
        "",
        "## Results",
        "",
        "- Repositories completed: 20 of 20, with 0 failed scans.",
        f"- Findings: {finding_count} scanner signals, unadjudicated and not an accuracy metric.",
        f"- Files scanned: {files_scanned:,}; source bytes read: {source_bytes:,}.",
        f"- Parser analyzer input states: {parser_states['fully_parsed_files']:,} full, {parser_states['partially_parsed_files']:,} partial, {parser_states['unparseable_files']:,} unparseable, {parser_states['unsupported_files']:,} unsupported, {parser_states['failed_files']:,} failed, {parser_states['not_processed_files']:,} not processed.",
        f"- Retained parser diagnostic reasons: {diagnostic_reasons}.",
        "- Repeat scans had zero mismatches in finding order and fingerprints, parser coverage and diagnostics, project identity, inventory, and SARIF semantics.",
        f"- Manifest SHA-256: `{manifest_sha256}`.",
        "- Analyzer partial coverage was observed in Wasmtime because selected inputs were skipped or limited. This remained partial coverage and was not reported as a parser failure.",
        "",
        "Parser state counts are summed across parser-capable analyzers. A file can contribute more than once when multiple analyzers process it. A zero finding count does not mean a repository is secure.",
        "",
        "## Per-repository records",
        "",
        "| Repository | Commit | Files | Source bytes | Findings | Run 1 s | Run 2 s |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in rows:
        markdown.append(
            f"| {item['repository']} | {item['commit_sha'][:12]} | {item['files_scanned']:,} | {item['source_bytes_read']:,} | {item['finding_count']} | {item['run_1_seconds']:.3f} | {item['run_2_seconds']:.3f} |"
        )
    first_timing = _timing(run1)
    repeat_timing = _timing(run2)
    markdown.extend(
        [
            "",
            "## Local timing summary",
            "",
            "| Initial pass | Median | p90 | p95 | Maximum |",
            "| --- | ---: | ---: | ---: | ---: |",
            f"| Run 1 | {first_timing['median_seconds']:.3f} s | {first_timing['p90_seconds']:.3f} s | {first_timing['p95_seconds']:.3f} s | {first_timing['max_seconds']:.3f} s |",
            f"| Run 2 | {repeat_timing['median_seconds']:.3f} s | {repeat_timing['p90_seconds']:.3f} s | {repeat_timing['p95_seconds']:.3f} s | {repeat_timing['max_seconds']:.3f} s |",
            "",
            "The first pass was not a controlled cold-cache run. These measurements describe one Windows host and this frozen sample only.",
            "",
            "## Reproduce",
            "",
            "Prepare clean local checkouts under one directory, using the exact SHAs in parser-stress-manifest-v1.json, with each checkout folder named after the repository component. Then run:",
            "",
            "    python scripts/evaluation/run_parser_stress.py --checkout-root PATH_TO_CHECKOUTS --output parser-stress-run.json",
            "",
            "The runner requires two passes by default, verifies Git SHA and clean working tree, bounds each Git metadata command to 30 seconds, uses the generic profile, and emits only counts, hashes, and sanitized diagnostic categories. Run it inside a network-restricted environment because the runner does not enforce outbound isolation.",
            "",
            "## Limits",
            "",
            "The four raw per-run JSON inputs used by the merger are not retained in this report directory. The report contains their derived counts and digests, but an independent reader cannot recompute run-to-run equality from the checked-in artifacts alone.",
            "",
            "This twenty-repository sample reaches the lower end of the requested 20 to 30 range. It does not establish universal parser correctness or field accuracy. Partial and unsupported inputs remain explicit coverage limits. Additional language-specific repositories and repeated samples can increase breadth.",
            "",
        ]
    )
    return report, "\n".join(markdown)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Merge parser stress runs into the versioned campaign report."
    )
    parser.add_argument("--first-pass", type=Path, required=True)
    parser.add_argument("--repeat-pass", type=Path, required=True)
    parser.add_argument("--extension-runs", type=Path, required=True)
    parser.add_argument("--extension-reverification", type=Path, required=True)
    parser.add_argument("--report", type=Path, default=OUTPUT_DIR / "parser-torture.json")
    parser.add_argument("--markdown", type=Path, default=OUTPUT_DIR / "parser-torture.md")
    arguments = parser.parse_args()
    report, markdown = _rebuild(
        arguments.first_pass,
        arguments.repeat_pass,
        arguments.extension_runs,
        arguments.extension_reverification,
        arguments.report,
        arguments.markdown,
    )
    arguments.report.parent.mkdir(parents=True, exist_ok=True)
    arguments.report.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    arguments.markdown.write_text(markdown, encoding="utf-8")
    result = report["real_repository_validation"]
    print(
        json.dumps(
            {
                "repositories": result["repositories_completed"],
                "files_scanned": result["files_scanned_total"],
                "findings": result["finding_count_total"],
                "semantic_mismatches": result["semantic_mismatches"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
