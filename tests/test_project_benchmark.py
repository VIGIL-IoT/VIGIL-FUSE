from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
from jsonschema import Draft202012Validator

from scripts.run_project_benchmark import (
    ROOT,
    _controlled_coverage,
    _corpus_digest,
    _fuse_source_identity,
    _manifest_matches_engine,
    _package_benchmark,
    _run_r_analysis,
    _sha256_text_file,
    project_analysis_summary,
    validate_project_report,
)


def _rtl_summary(elapsed_ms: float) -> dict[str, object]:
    return {
        "files": 2,
        "omitted_files": 0,
        "coverage": {"full": 1, "partial": 1},
        "metrics": {"modules": 2},
        "elapsed_ms": elapsed_ms,
    }


def _fixture_report() -> dict[str, object]:
    scope = {
        "repository_id": "fixture-repo",
        "repository": "fixture/repo",
        "repository_commit": "1" * 40,
        "scan_id": "main",
        "scope": "controlled fixture",
        "profile": "generic",
        "include_patterns": ["src/**"],
        "files_discovered": 10,
        "files_selected": 9,
        "files_scanned": 8,
        "source_bytes_read": 4096,
        "files_skipped": 1,
        "files_skipped_by_reason": {"too_large": 1},
        "finding_count": 1,
        "discovery_complete": True,
        "native_analysis_status": "completed",
        "scan_return_code": 0,
        "warmup_count": 1,
        "warmup_seconds": [0.1],
        "repetition_count": 2,
        "process_tree_rss_bytes": {
            "samples": [1024, 2048],
            "maximum": 2048,
            "process_samples_per_run": [2, 2],
            "inaccessible_process_samples": 0,
            "sampling_complete": True,
        },
        "wall_time_seconds": {
            "samples": [2.0, 1.0],
            "median": 1.5,
            "minimum": 1.0,
            "maximum": 2.0,
            "median_absolute_deviation": 0.5,
        },
        "files_per_second_at_median": 5.333,
        "mebibytes_per_second_at_median": 0.002604,
    }
    report: dict[str, object] = {
        "schema_version": "fuse_project_benchmark_v1",
        "benchmark": {
            "id": "fuse-project-engine",
            "method_version": "1.0.0",
            "generated_at_utc": "2026-12-13T00:00:00+00:00",
            "fuse_version": "0.7.0rc1",
            "fuse_sha": "2" * 40,
            "fuse_source_tree_oid": "9" * 40,
            "fuse_source_working_tree_dirty": False,
            "harness_sha": "a" * 40,
            "harness_working_tree_dirty": False,
            "machine": {
                "operating_system": "Windows",
                "os_release": "test",
                "architecture": "x86_64",
                "processor": "test CPU",
                "logical_cpu_count": 8,
                "python_version": "3.14.0",
            },
            "method": {
                "warmups": 1,
                "measured_repetitions": 2,
                "rss_sample_interval_ms": 20,
                "timeout_seconds": 900,
                "network_enabled": False,
                "optional_external_analyzers_enabled": False,
            },
            "corpus": {
                "version": "fixture-manifest@" + "3" * 64,
                "sha256": "3" * 64,
                "repository_count": 1,
                "repositories": [
                    {"id": "fixture-repo", "name": "fixture/repo", "commit": "1" * 40}
                ],
            },
        },
        "engine": {
            "repository_count": 1,
            "scope_count": 1,
            "files_scanned": 8,
            "source_bytes_read": 4096,
            "total_mebibytes": 0.003906,
            "aggregate_files_per_second_at_median": 5.333,
            "scopes": [scope],
            "limitations": ["controlled fixture only"],
        },
        "controlled_coverage": {
            "source_artifact": "fixture.json",
            "source_sha256": "4" * 64,
            "dataset_id": "fixture",
            "dataset_sha256": "5" * 64,
            "case_count": 2,
            "supported_cases": 1,
            "partial_cases": 1,
            "expected_abstentions": 1,
            "unsupported_cases": 0,
            "passed_cases": 1,
            "failed_cases": 0,
            "expected_signal_matches": 1,
            "expected_signal_match_eligible": 1,
            "cases": [
                {
                    "case_id": "signal-match",
                    "coverage_status": "SUPPORTED",
                    "expected_signal": "finding",
                    "observed_signal": "finding",
                    "outcome": "pass",
                },
                {
                    "case_id": "expected-abstention",
                    "coverage_status": "PARTIAL",
                    "expected_signal": "unknown",
                    "observed_signal": "no_finding",
                    "outcome": "abstained",
                },
            ],
            "interpretation": "Controlled outcomes are not vulnerability accuracy.",
        },
        "rtl": {
            "corpus_version": "tests/fixtures/rtl@" + "6" * 64,
            "corpus_sha256": "6" * 64,
            "selected_files": 2,
            "summary": {"native": _rtl_summary(2.0), "antlr": _rtl_summary(3.0)},
            "files": [],
        },
        "formal": {"status": "NOT_MEASURED", "reason": "No tool evidence."},
        "active_validation": {
            "status": "NOT_RUN",
            "network_enabled": False,
            "optional_validators_invoked": [],
            "policy_note": "Active validation was not run.",
        },
        "determinism": {
            "status": "PASS",
            "scope_count": 1,
            "manifest_stable": True,
            "finding_ids_stable": True,
            "coverage_stable": True,
            "normalized_report_stable": True,
            "scopes": [],
        },
        "report_generation": {
            "same_scan_result": True,
            "finding_count": 1,
            **{
                name: {
                    "status": "PASS",
                    "elapsed_seconds": 0.01,
                    "size_bytes": 100,
                    "finding_count": 1,
                    "validation": "valid",
                }
                for name in ("json", "txt", "sarif", "pdf")
            },
        },
        "packaging": {
            "status": "PASS",
            "build_seconds": 1.0,
            "wheel": {
                "size_bytes": 100,
                "package_file_count": 5,
                "sha256": "7" * 64,
                "version": "0.7.0rc1",
            },
            "sdist": {
                "size_bytes": 120,
                "package_file_count": 8,
                "sha256": "8" * 64,
                "version": "0.7.0rc1",
            },
            "install_matrix": {
                "windows": {
                    "tests": "NOT_RUN",
                    "wheel_install": "PASS",
                    "core_scan": "PASS",
                    "doctor": "PASS",
                }
            },
        },
        "cross_platform": {
            name: {
                "tests": "NOT_TESTED",
                "wheel_install": "NOT_TESTED",
                "core_scan": "NOT_TESTED",
                "doctor": "NOT_TESTED",
            }
            for name in ("windows", "linux", "macos")
        },
        "release_comparison": {
            "status": "NOT_MEASURED",
            "reason": "No compatible 0.6.0 measurement.",
            "required_comparison": {
                "baseline_version": "0.6.0",
                "candidate_version": "0.7.0rc1",
                "same_machine_python_repository_commit_configuration": True,
                "optional_tools_disabled": True,
            },
        },
    }
    report["analysis_summary"] = project_analysis_summary(report)
    return report


def test_project_benchmark_schema_and_python_summary_validate() -> None:
    report = _fixture_report()
    schema_path = ROOT / "research" / "project-benchmark" / "project-benchmark.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)
    validate_project_report(report)


@pytest.mark.skipif(
    not (ROOT / "reports/project-benchmark/current.json").is_file(),
    reason="run the bounded project benchmark before validating current results",
)
def test_committed_project_benchmark_and_r_outputs_match_canonical_sources() -> None:
    report_path = ROOT / "reports" / "project-benchmark" / "current.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    validate_project_report(report)

    source_path = ROOT / "reports" / "security-coverage" / "current.json"
    source = json.loads(source_path.read_text(encoding="utf-8"))
    assert report["controlled_coverage"]["source_sha256"] == _sha256_text_file(source_path)
    assert report["controlled_coverage"]["case_count"] == len(source["cases"])
    assert report["controlled_coverage"]["cases"] == [
        {
            "case_id": case["case_id"],
            "coverage_status": case["coverage_status"],
            "expected_signal": case.get("expected_signal"),
            "observed_signal": case.get("observed_signal"),
            "outcome": case.get("outcome"),
        }
        for case in source["cases"]
    ]

    analysis_path = ROOT / "reports" / "project-benchmark" / "analysis-summary.json"
    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    assert analysis["analysis"] == report["analysis_summary"]
    assert analysis["r"]["packages"] == {
        "jsonlite": "2.0.0",
        "ggplot2": "4.0.3",
        "svglite": "2.3.0",
    }
    expected_charts = {
        "scan-throughput.svg",
        "scan-time-vs-size.svg",
        "memory-by-repository.svg",
        "controlled-coverage.svg",
        "rtl-parser-comparison.svg",
    }
    chart_dir = ROOT / "reports" / "project-benchmark" / "charts"
    assert {path.name for path in chart_dir.glob("*.svg")} == expected_charts
    assert all((chart_dir / name).stat().st_size > 0 for name in expected_charts)
    assert report["rtl"]["corpus_sha256"] == _corpus_digest(ROOT / "tests" / "fixtures" / "rtl")
    markdown = (ROOT / "reports" / "project-benchmark" / "current.md").read_text(encoding="utf-8")
    assert markdown.endswith("\n") and not markdown.endswith("\n\n")
    for scope in report["engine"]["scopes"]:
        assert f"| {scope['repository_id']} |" in markdown
    assert report["controlled_coverage"]["interpretation"] in markdown


def test_controlled_coverage_is_derived_from_the_frozen_artifact() -> None:
    source = json.loads((ROOT / "reports/security-coverage/current.json").read_text())
    coverage = _controlled_coverage()

    assert coverage["case_count"] == len(source["cases"])
    assert coverage["source_sha256"] == _sha256_text_file(
        ROOT / "reports/security-coverage/current.json"
    )
    assert coverage["cases"] == [
        {
            "case_id": case["case_id"],
            "coverage_status": case["coverage_status"],
            "expected_signal": case.get("expected_signal"),
            "observed_signal": case.get("observed_signal"),
            "outcome": case.get("outcome"),
        }
        for case in source["cases"]
    ]


def test_manifest_determinism_uses_normalized_line_endings(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(b'{"repositories": []}\r\n')

    assert _manifest_matches_engine(
        manifest_path, hashlib.sha256(b'{"repositories": []}\n').hexdigest()
    )


def test_text_hash_and_rtl_corpus_digest_normalize_line_endings(tmp_path: Path) -> None:
    line_feed = tmp_path / "lf.txt"
    carriage_return_line_feed = tmp_path / "crlf.txt"
    line_feed.write_bytes(b"module top;\nendmodule\n")
    carriage_return_line_feed.write_bytes(b"module top;\r\nendmodule\r\n")
    assert _sha256_text_file(line_feed) == _sha256_text_file(carriage_return_line_feed)

    lf_corpus = tmp_path / "lf-corpus"
    crlf_corpus = tmp_path / "crlf-corpus"
    lf_corpus.mkdir()
    crlf_corpus.mkdir()
    (lf_corpus / "top.sv").write_bytes(line_feed.read_bytes())
    (crlf_corpus / "top.sv").write_bytes(carriage_return_line_feed.read_bytes())
    assert _corpus_digest(lf_corpus) == _corpus_digest(crlf_corpus)


def test_fuse_and_harness_revisions_are_recorded_separately() -> None:
    identity = _fuse_source_identity()

    assert identity["fuse_source_tree_oid"]
    assert identity["fuse_source_working_tree_dirty"] is False
    assert identity["fuse_sha"]


def test_package_build_timeout_is_recorded_without_discarding_artifact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def timeout_build(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired("python -m build", timeout=900)

    monkeypatch.setattr("scripts.run_project_benchmark.subprocess.run", timeout_build)
    result = _package_benchmark()

    assert result["status"] == "FAIL"
    assert result["build_timeout_seconds"] == 900
    assert "exceeded 900-second timeout" in result["reason"]
    install_result = next(iter(result["install_matrix"].values()))
    assert install_result["wheel_install"] == "NOT_TESTED"


def test_r_analysis_matches_python_for_a_controlled_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rscript = os.environ.get("FUSE_RSCRIPT") or shutil.which("Rscript")
    if not rscript:
        pytest.skip("Rscript is not installed on PATH")
    r_project = ROOT / "research" / "R" / "project-benchmark"
    package_probe = subprocess.run(
        [
            rscript,
            "-e",
            "required <- c('jsonlite', 'ggplot2', 'svglite'); "
            "missing <- required[!vapply(required, requireNamespace, logical(1), quietly=TRUE)]; "
            "if (length(missing)) quit(status=1)",
        ],
        cwd=r_project,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if package_probe.returncode != 0 and not os.environ.get("FUSE_RSCRIPT"):
        pytest.skip("locked R packages are not restored; the project R workflow validates them")
    report = _fixture_report()
    input_path = tmp_path / "current.json"
    input_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    output_dir = tmp_path / "analysis"
    monkeypatch.chdir(tmp_path)

    completed = _run_r_analysis(
        rscript,
        r_project,
        Path("current.json"),
        Path("analysis"),
        timeout_seconds=120,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    generated = json.loads((output_dir / "analysis-summary.json").read_text(encoding="utf-8"))
    assert generated["analysis"] == report["analysis_summary"]
    assert generated["r"]["packages"] == {
        "jsonlite": "2.0.0",
        "ggplot2": "4.0.3",
        "svglite": "2.3.0",
    }
    markdown = (output_dir / "current.md").read_text(encoding="utf-8")
    assert "| fixture-repo |" in markdown
    assert "Controlled outcomes are not vulnerability accuracy." in markdown
    assert {path.name for path in (output_dir / "charts").glob("*.svg")} == {
        "scan-throughput.svg",
        "scan-time-vs-size.svg",
        "memory-by-repository.svg",
        "controlled-coverage.svg",
        "rtl-parser-comparison.svg",
    }
