from __future__ import annotations

from copy import deepcopy

import pytest

from scripts.render_project_benchmark_readme import render_summary, update_readme


def fixture() -> tuple[dict[str, object], dict[str, object]]:
    analysis = {
        "engine": {
            "median_scope_files_per_second": 12.5,
            "median_scope_mebibytes_per_second": 1.25,
        },
        "release_comparison": {
            "aggregate": {
                "baseline_summed_median_seconds": 8.0,
                "candidate_summed_median_seconds": 10.0,
                "speedup_baseline_over_candidate": 0.8,
            }
        },
    }
    report: dict[str, object] = {
        "analysis_summary": analysis,
        "benchmark": {
            "fuse_version": "0.7.0rc2",
            "fuse_sha": "a" * 40,
            "method_version": "1.2.0",
            "corpus": {"sha256": "b" * 64},
        },
        "engine": {
            "repository_count": 1,
            "files_scanned": 20,
            "source_bytes_read": 4096,
            "scopes": [
                {
                    "repository": "fixture | repository",
                    "files_scanned": 20,
                    "wall_time_seconds": {"median": 1.6},
                    "files_per_second_at_median": 12.5,
                    "mebibytes_per_second_at_median": 1.25,
                    "process_tree_rss_bytes": {"maximum": 1048576},
                    "finding_count": 2,
                    "native_analysis_status": "partial",
                }
            ],
        },
        "controlled_coverage": {
            "case_count": 76,
            "supported_cases": 20,
            "partial_cases": 56,
            "expected_abstentions": 17,
            "unsupported_cases": 1,
            "expected_signal_matches": 58,
            "expected_signal_match_eligible": 59,
        },
        "rtl": {"selected_files": 23},
        "formal": {"status": "MEASURED", "model_incomplete_fixture": "NOT_REPRESENTED"},
        "active_validation": {
            "policy_cases_passed": 5,
            "policy_case_count": 5,
            "live_target_runs": 0,
        },
        "packaging": {"wheel": {"size_bytes": 1000}, "sdist": {"size_bytes": 2000}},
        "cross_platform": {
            platform: {
                "tests": "PASS",
                "wheel_install": "PASS",
                "core_scan": "PASS",
                "doctor": "PASS",
            }
            for platform in ("windows", "linux", "macos")
        },
        "release_comparison": {"status": "MEASURED", "comparable_scope_count": 1},
    }
    artifact = {"analysis": deepcopy(analysis)}
    return report, artifact


def test_summary_uses_canonical_metrics_and_discloses_comparison_limits() -> None:
    report, analysis = fixture()
    summary = render_summary(report, analysis)

    assert "12.500 files/s" in summary
    assert "58/59" in summary
    assert "25.0% slower" in summary
    assert "fixture \\| repository" in summary
    assert "not confirmed vulnerabilities" in summary
    assert "optional [model review benchmark]" in summary
    assert "[interactive FUSE dashboard](https://vigil-fuse.vercel.app/benchmarks/fuse/)" in summary


def test_summary_rejects_r_metrics_that_do_not_match_canonical_json() -> None:
    report, analysis = fixture()
    analysis["analysis"]["engine"]["median_scope_files_per_second"] = 999  # type: ignore[index]
    with pytest.raises(ValueError, match="does not match"):
        render_summary(report, analysis)


def test_readme_update_is_idempotent_and_preserves_model_and_language_sections() -> None:
    report, analysis = fixture()
    summary = render_summary(report, analysis)
    source = "# FUSE\n\n<!-- FUSE MODEL BENCHMARK SUMMARY:START -->\nmodel\n<!-- FUSE MODEL BENCHMARK SUMMARY:END -->\n\n## Language composition\n"

    updated = update_readme(source, summary)

    assert updated.count("FUSE PROJECT BENCHMARK SUMMARY:START") == 1
    assert "FUSE MODEL BENCHMARK SUMMARY:START" in updated
    assert "## Language composition" in updated
    assert update_readme(updated, summary) == updated
