from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import zipfile
from types import SimpleNamespace
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from scripts.archive_project_benchmark import (
    archive_project_benchmark,
    validate_project_benchmark_index,
)
from scripts.run_project_benchmark import (
    ROOT,
    _active_validation_policy,
    _capability_coverage,
    _controlled_coverage,
    _canonical_json,
    _corpus_digest,
    _fuse_source_identity,
    _formal_validation,
    _git_blob_sha1,
    _manifest_matches_engine,
    _package_benchmark,
    _platform_results,
    _release_artifact_provenance,
    _run_r_analysis,
    _sha256_text_file,
    ProjectBenchmarkError,
    project_analysis_summary,
    run_project_benchmark,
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
            "status": "MEASURED",
            "maximum": 2048,
            "process_samples_per_run": [2, 2],
            "inaccessible_process_samples": 0,
            "sampling_complete": True,
            "measurement_method": "psutil sampled RSS summed across the benchmark process and visible descendants",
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
        "schema_version": "fuse_project_benchmark_v2",
        "benchmark": {
            "id": "fuse-project-engine",
            "method_version": "1.2.0",
            "generated_at_utc": "2026-12-13T00:00:00+00:00",
            "fuse_version": "0.7.0rc2",
            "distribution_mode": "source_tree",
            "release_artifact": None,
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
                "physical_cpu_count": 4,
                "memory_bytes": 8 * 1024**3,
                "python_version": "3.14.0",
            },
            "method": {
                "warmups": 1,
                "measured_repetitions": 2,
                "rss_sample_interval_ms": 20,
                "timeout_seconds": 900,
                "network_enabled": False,
                "optional_external_analyzers_enabled": False,
                "distribution_mode": "source_tree",
            },
            "corpus": {
                "version": "fixture-manifest@" + "3" * 64,
                "sha256": "3" * 64,
                "repository_count": 1,
                "repositories": [
                    {
                        "id": "fixture-repo",
                        "name": "fixture/repo",
                        "commit": "1" * 40,
                        "purpose": "Controlled test fixture",
                        "license_spdx": "MIT",
                        "license_path": "LICENSE",
                    }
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
            "outcome_counts": [
                {"outcome": "abstained", "case_count": 1},
                {"outcome": "pass", "case_count": 1},
            ],
            "maturity_distribution": [
                {"level": 1, "case_count": 1},
                {"level": 2, "case_count": 1},
            ],
            "cases": [
                {
                    "case_id": "signal-match",
                    "coverage_status": "SUPPORTED",
                    "maturity_level": 2,
                    "expected_signal": "finding",
                    "observed_signal": "finding",
                    "outcome": "pass",
                },
                {
                    "case_id": "expected-abstention",
                    "coverage_status": "PARTIAL",
                    "maturity_level": 1,
                    "expected_signal": "unknown",
                    "observed_signal": "no_finding",
                    "outcome": "abstained",
                },
            ],
            "interpretation": "Controlled outcomes are not vulnerability accuracy.",
        },
        "rtl": {
            "schema_version": "fuse_project_rtl_benchmark_v2",
            "corpus_version": "tests/fixtures/rtl@" + "6" * 64,
            "corpus_sha256": "6" * 64,
            "selected_files": 2,
            "omitted_files": 0,
            "summary": {"native": _rtl_summary(2.0), "antlr": _rtl_summary(3.0)},
            "corpora": [
                {
                    "id": "maintained_fixtures",
                    "name": "Maintained parser fixtures",
                    "repository": "VIGIL-FUSE/tests/fixtures/rtl",
                    "revision": "2" * 40,
                    "source_sha256": "6" * 64,
                    "selected_files": 2,
                    "omitted_files": 0,
                    "limits": {
                        "max_file_bytes": 2 * 1024 * 1024,
                        "max_files": 200,
                        "timeout_seconds": 8.0,
                    },
                    "summary": {"native": _rtl_summary(2.0), "antlr": _rtl_summary(3.0)},
                    "sources": [],
                },
                {
                    "id": "small_real_rtl",
                    "name": "Small real RTL designs",
                    "repository": "multiple pinned RTL projects",
                    "revision": None,
                    "source_sha256": "7" * 64,
                    "selected_files": 1,
                    "omitted_files": 0,
                    "limits": {
                        "max_file_bytes": 2 * 1024 * 1024,
                        "max_files": 200,
                        "timeout_seconds": 8.0,
                    },
                    "summary": {"native": _rtl_summary(1.0), "antlr": _rtl_summary(2.0)},
                    "sources": [],
                },
                {
                    "id": "opentitan_bounded",
                    "name": "Bounded OpenTitan alert-handler source",
                    "repository": "lowRISC/opentitan",
                    "revision": "8" * 40,
                    "source_sha256": "9" * 64,
                    "selected_files": 1,
                    "omitted_files": 0,
                    "limits": {
                        "max_file_bytes": 2 * 1024 * 1024,
                        "max_files": 200,
                        "timeout_seconds": 8.0,
                    },
                    "summary": {"native": _rtl_summary(1.0), "antlr": _rtl_summary(2.0)},
                    "sources": [
                        {
                            "id": "opentitan-alert-handler",
                            "repository": "lowRISC/opentitan",
                            "revision": "8" * 40,
                            "source_path": "hw/top_earlgrey/ip_autogen/alert_handler/rtl/alert_handler.sv",
                            "snapshot": "external/opentitan_alert_handler.sv",
                            "git_blob_sha1": "a" * 40,
                            "sha256": "9" * 64,
                            "license_spdx": "Apache-2.0",
                            "license_path": "licenses/opentitan-LICENSE.txt",
                        }
                    ],
                },
            ],
            "files": [],
            "interpretation": "Parser status and structure are not equivalence or grammar-completeness claims.",
        },
        "capability_coverage": {
            "source_artifact": "fixture-support-matrix.json",
            "source_sha256": "9" * 64,
            "schema_version": "fixture-v1",
            "capability_count": 2,
            "label_counts": [
                {"label": "basic", "capability_count": 1},
                {"label": "experimental", "capability_count": 1},
            ],
            "capabilities": [
                {"id": "source.generic", "label": "basic", "execution_classes": ["NATIVE"]},
                {
                    "id": "source.rtl",
                    "label": "experimental",
                    "execution_classes": ["NATIVE", "OPTIONAL"],
                },
            ],
            "interpretation": "Fixture support matrix.",
        },
        "formal": {"status": "NOT_MEASURED", "reason": "No tool evidence."},
        "active_validation": {
            "status": "NOT_RUN",
            "network_enabled": False,
            "optional_validators_invoked": [],
            "policy_note": "Active validation was not run.",
        },
        "startup_overhead": {
            "status": "PASS",
            "reason": "Fixture startup measurements.",
            "commands": [
                {
                    "status": "PASS",
                    "command": "vigil-fuse --version",
                    "measurement": "process start to exit wall time",
                    "warmups": 1,
                    "measured_repetitions": 5,
                    "samples_seconds": [0.01, 0.011, 0.009, 0.01, 0.012],
                    "median_seconds": 0.01,
                    "minimum_seconds": 0.009,
                    "maximum_seconds": 0.012,
                    "median_absolute_deviation_seconds": 0.001,
                    "return_codes": [0, 0, 0, 0, 0, 0],
                    "output_valid": [True, True, True, True, True, True],
                }
            ],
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
        "platform_evidence": {
            "schema_version": "fuse_project_benchmark_platform_evidence_v1",
            "source_commit": None,
            "source_tree_oid": None,
            "workflow_run_url": None,
            "checked_at_utc": None,
            "checks": [],
        },
        "release_comparison": {
            "status": "NOT_MEASURED",
            "reason": "No compatible 0.6.0 measurement.",
            "required_comparison": {
                "baseline_version": "0.6.0",
                "candidate_version": "0.7.0rc2",
                "same_machine_python_repository_commit_configuration": True,
                "optional_tools_disabled": True,
                "measurement": "per-scope median wall time; candidate speedup = baseline / candidate",
            },
            "scopes": [],
            "comparable_scope_count": 0,
            "baseline_artifact": None,
            "aggregate": None,
            "limitations": ["No cross-release performance claim is available."],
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
            "maturity_level": case["maturity_level"],
            "expected_signal": case.get("expected_signal"),
            "observed_signal": case.get("observed_signal"),
            "outcome": case.get("outcome"),
        }
        for case in source["cases"]
    ]
    assert report["controlled_coverage"]["outcome_counts"] == [
        {
            "outcome": outcome,
            "case_count": sum(case.get("outcome") == outcome for case in source["cases"]),
        }
        for outcome in sorted({case.get("outcome") for case in source["cases"]})
    ]
    current_capabilities = _capability_coverage()
    assert report["capability_coverage"]["source_sha256"] == current_capabilities["source_sha256"]
    assert report["capability_coverage"]["capabilities"] == current_capabilities["capabilities"]
    assert report["capability_coverage"]["source_artifact"] in {
        "src/vigil_fuse/support-matrix.json",
        "vigil_fuse/support-matrix.json",
    }
    assert report["formal"]["fuse_sha"] == report["benchmark"]["fuse_sha"]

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
        "scan-mib-throughput.svg",
        "scan-time-vs-size.svg",
        "memory-by-repository.svg",
        "controlled-coverage.svg",
        "coverage-maturity.svg",
        "capability-labels.svg",
        "rtl-parser-comparison.svg",
        "rtl-structure-comparison.svg",
        "formal-outcomes.svg",
        "report-generation.svg",
        "platform-matrix.svg",
        "startup-overhead.svg",
        "rtl-runtime.svg",
        "release-comparison.svg",
        "release-package-size.svg",
    }
    chart_dir = ROOT / "reports" / "project-benchmark" / "charts"
    assert {path.name for path in chart_dir.glob("*.svg")} == expected_charts
    assert all((chart_dir / name).stat().st_size > 0 for name in expected_charts)
    rtl_report = report["rtl"]
    assert [cohort["id"] for cohort in rtl_report["corpora"]] == [
        "maintained_fixtures",
        "small_real_rtl",
        "opentitan_bounded",
    ]
    assert rtl_report["corpora"][0]["source_sha256"] == _corpus_digest(
        ROOT / "tests" / "fixtures" / "rtl"
    )
    rtl_manifest_path = ROOT / "tests" / "fixtures" / "formal_hardware" / "corpus.json"
    rtl_manifest = json.loads(rtl_manifest_path.read_text(encoding="utf-8"))
    rtl_source_root = rtl_manifest_path.parent
    for cohort in rtl_report["corpora"][1:]:
        for source in cohort["sources"]:
            payload = (rtl_source_root / source["snapshot"]).read_bytes()
            assert hashlib.sha256(payload).hexdigest() == source["sha256"]
            assert _git_blob_sha1(payload) == source["git_blob_sha1"]
    rtl_corpus_payload = {
        "schema_version": rtl_manifest["schema_version"],
        "external_corpus_sha256": _sha256_text_file(rtl_manifest_path),
        "corpora": [
            {
                "id": cohort["id"],
                "source_sha256": cohort["source_sha256"],
                "revision": cohort["revision"],
                "selected_files": cohort["selected_files"],
            }
            for cohort in rtl_report["corpora"]
        ],
    }
    assert (
        hashlib.sha256(_canonical_json(rtl_corpus_payload).encode("utf-8")).hexdigest()
        == rtl_report["corpus_sha256"]
    )
    markdown = (ROOT / "reports" / "project-benchmark" / "current.md").read_text(encoding="utf-8")
    assert markdown.endswith("\n") and not markdown.endswith("\n\n")
    evidence_url = (
        "https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/"
        f"{report['benchmark']['harness_sha']}/{report['formal']['evidence']}"
    )
    assert f"]({evidence_url})" in markdown
    markdown_lines = markdown.splitlines()
    platform_header = "| Platform | Tests | Wheel install | Core scan | Doctor | pip check |"
    assert platform_header in markdown_lines
    platform_header_index = markdown_lines.index(platform_header)
    assert all(
        line.count("|") == 7
        for line in markdown_lines[platform_header_index + 2 : platform_header_index + 5]
    )
    for scope in report["engine"]["scopes"]:
        assert f"| {scope['repository_id']} |" in markdown
    assert report["controlled_coverage"]["interpretation"] in markdown
    assert "![Files per second by repository](charts/scan-throughput.svg)" in markdown
    assert "![Platform and Python checks](charts/platform-matrix.svg)" in markdown


def test_project_benchmark_archive_is_versioned_and_marks_old_schema_incompatible(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "reports" / "project-benchmark"
    output_dir.mkdir(parents=True)
    (output_dir / "charts").mkdir()
    report = _fixture_report()
    (output_dir / "current.json").write_text(json.dumps(report), encoding="utf-8")
    (output_dir / "analysis-summary.json").write_text(
        json.dumps(
            {
                "analysis": report["analysis_summary"],
                "r": {"version": "R fixture", "packages": {"jsonlite": "2.0.0"}},
            }
        ),
        encoding="utf-8",
    )
    (output_dir / "current.md").write_text("# Fixture benchmark\n", encoding="utf-8")
    (output_dir / "charts" / "scan-throughput.svg").write_text("<svg/>", encoding="utf-8")
    legacy = output_dir / "snapshots" / "legacy-v1"
    (legacy / "charts").mkdir(parents=True)
    (legacy / "current.json").write_text(
        json.dumps(
            {
                "schema_version": "fuse_project_benchmark_v1",
                "benchmark": {
                    "fuse_version": "0.6.0",
                    "fuse_sha": "3" * 40,
                    "method_version": "1.0.0",
                    "generated_at_utc": "2026-01-01T00:00:00Z",
                    "corpus": {"sha256": "4" * 64},
                },
            }
        ),
        encoding="utf-8",
    )
    (legacy / "analysis-summary.json").write_text("{}\n", encoding="utf-8")
    (legacy / "current.md").write_text("# Legacy\n", encoding="utf-8")
    (legacy / "charts" / "legacy.svg").write_text("<svg/>", encoding="utf-8")

    result = archive_project_benchmark(output_dir)
    index = json.loads((output_dir / "index.json").read_text(encoding="utf-8"))
    current_entry, legacy_entry = index["snapshots"]
    archived_dir = output_dir / "snapshots" / result["snapshot_id"]

    assert result["snapshots"] == 2
    assert len(validate_project_benchmark_index(output_dir)["snapshots"]) == 2

    index = json.loads((output_dir / "index.json").read_text(encoding="utf-8"))
    for unsafe_id in ("..", "../outside"):
        malicious_entry = index["snapshots"][1]
        malicious_entry["id"] = unsafe_id
        malicious_entry["benchmark_path"] = f"snapshots/{unsafe_id}/current.json"
        malicious_entry["analysis_path"] = f"snapshots/{unsafe_id}/analysis-summary.json"
        malicious_entry["markdown_path"] = f"snapshots/{unsafe_id}/current.md"
        (output_dir / "index.json").write_text(json.dumps(index), encoding="utf-8")
        with pytest.raises(ValueError, match="unsafe.*snapshot ID"):
            validate_project_benchmark_index(output_dir)
        index = json.loads((output_dir / "index.json").read_text(encoding="utf-8"))
    assert current_entry["current"] and current_entry["compatible"]
    assert current_entry["benchmark_path"] == "current.json"
    assert not legacy_entry["compatible"]
    assert "schema" in legacy_entry["compatibility_reason"]
    assert (archived_dir / "current.json").is_file()
    assert (archived_dir / "analysis-summary.json").is_file()
    assert (archived_dir / "charts" / "scan-throughput.svg").is_file()
    with pytest.raises(FileExistsError, match="already exists"):
        archive_project_benchmark(output_dir)
    (output_dir / "current.md").write_text("# Refreshed presentation\n", encoding="utf-8")
    archive_project_benchmark(output_dir, refresh_existing=True)
    assert (archived_dir / "current.md").read_text(encoding="utf-8") == "# Refreshed presentation\n"
    assert len(validate_project_benchmark_index(output_dir)["snapshots"]) == 2


def test_project_benchmark_archive_rejects_symlinks(tmp_path: Path) -> None:
    output_dir = tmp_path / "project-benchmark"
    output_dir.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}\n", encoding="utf-8")
    link = output_dir / "linked.json"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symlink creation is unavailable: {error}")

    with pytest.raises(ValueError, match="symbolic links"):
        validate_project_benchmark_index(output_dir)
    with pytest.raises(ValueError, match="symbolic links"):
        archive_project_benchmark(output_dir)


@pytest.mark.skipif(os.name != "nt", reason="Windows directory junctions are platform-specific")
def test_project_benchmark_archive_rejects_windows_junctions(tmp_path: Path) -> None:
    output_dir = tmp_path / "project-benchmark"
    output_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    junction = output_dir / "linked-directory"
    result = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip(f"junction creation is unavailable: {result.stderr or result.stdout}")

    try:
        with pytest.raises(ValueError, match="reparse points"):
            validate_project_benchmark_index(output_dir)
    finally:
        junction.rmdir()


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
            "maturity_level": case["maturity_level"],
            "expected_signal": case.get("expected_signal"),
            "observed_signal": case.get("observed_signal"),
            "outcome": case.get("outcome"),
        }
        for case in source["cases"]
    ]
    assert coverage["maturity_distribution"] == [
        {"level": level, "case_count": sum(c["maturity_level"] == level for c in source["cases"])}
        for level in sorted({c["maturity_level"] for c in source["cases"]})
    ]


def test_capability_coverage_is_derived_from_the_current_support_matrix() -> None:
    source = json.loads((ROOT / "src/vigil_fuse/support-matrix.json").read_text(encoding="utf-8"))
    coverage = _capability_coverage()

    assert coverage["capability_count"] == len(source["capabilities"])
    assert coverage["source_sha256"] == _sha256_text_file(
        ROOT / "src/vigil_fuse/support-matrix.json"
    )
    assert coverage["capabilities"] == [
        {
            "id": item["id"],
            "label": item["label"],
            "execution_classes": item["execution_classes"],
        }
        for item in sorted(source["capabilities"], key=lambda item: item["id"])
    ]


def test_rc2_formal_evidence_is_bound_to_the_published_source_and_fixtures() -> None:
    formal = _formal_validation("fc7890eb297a7fa39d343c10c67659cbde544f97")

    assert formal["status"] == "MEASURED"
    assert formal["fuse_sha"] == "fc7890eb297a7fa39d343c10c67659cbde544f97"
    assert formal["solver_agreement"] == {
        "comparable_cases": 3,
        "agreements": 3,
        "disagreements": 0,
        "not_comparable_cases": 2,
    }
    assert formal["model_incomplete_fixture"] == "NOT_REPRESENTED"


def test_hosted_platform_evidence_is_source_bound_and_versioned(tmp_path: Path) -> None:
    source_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, check=True, text=True
    ).stdout.strip()
    source_tree_oid = subprocess.run(
        ["git", "rev-parse", f"{source_commit}:src"],
        cwd=ROOT,
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    evidence_path = tmp_path / "platform-evidence.json"
    evidence_path.write_text(
        json.dumps(
            {
                "schema_version": "fuse_project_benchmark_platform_evidence_v1",
                "source_commit": source_commit,
                "source_tree_oid": source_tree_oid,
                "workflow_run_url": "https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/12345",
                "checked_at_utc": "2026-12-13T15:00:00Z",
                "checks": [
                    {
                        "platform": "windows",
                        "python_version": "3.11",
                        "kind": "tests",
                        "status": "PASS",
                        "job_name": "Tests on windows-latest / Python 3.11",
                        "url": "https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/12345/job/1",
                    },
                    {
                        "platform": "linux",
                        "python_version": "3.12",
                        "kind": "wheel_smoke",
                        "status": "PASS",
                        "job_name": "Wheel install on ubuntu-latest / Python 3.12",
                        "url": "https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/12345/job/2",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    matrix, evidence = _platform_results(
        {}, evidence_path, measured_source_tree_oid=source_tree_oid
    )

    assert matrix["windows"]["tests"] == "PASS"
    assert matrix["windows"]["wheel_install"] == "NOT_TESTED"
    assert matrix["linux"]["wheel_install"] == "PASS"
    assert matrix["linux"]["core_scan"] == "PASS"
    assert matrix["linux"]["doctor"] == "PASS"
    assert evidence["source_commit"] == source_commit
    assert len(evidence["checks"]) == 2
    with pytest.raises(ProjectBenchmarkError, match="does not match the measured FUSE source tree"):
        _platform_results({}, evidence_path, measured_source_tree_oid="f" * 40)


def test_active_validation_policy_cases_are_local_and_authorization_bound() -> None:
    result = _active_validation_policy()

    assert result["status"] == "PASS"
    assert result["network_enabled"] is False
    assert result["live_target_runs"] == 0
    assert result["optional_validators_invoked"] == []
    assert result["policy_case_count"] == 5
    assert result["policy_cases_passed"] == 5
    assert result["policy_cases_failed"] == 0
    assert {case["case_id"] for case in result["policy_cases"]} == {
        "valid-authorization",
        "missing-authorization",
        "expired-authorization",
        "wrong-target-scope",
        "scope-digest-mismatch",
    }
    assert result["tls_lab"]["status"] == "DOCUMENTED_INCOMPLETE"
    assert result["tls_lab"]["protocol_observations"] is None
    assert result["tls_lab"]["runtime_seconds"] is None


def test_baseline_python_mismatch_fails_before_repository_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline_python = tmp_path / "baseline-python.exe"
    baseline_python.write_bytes(b"placeholder")
    monkeypatch.setattr(
        "scripts.run_project_benchmark._load_fuse_distribution",
        lambda _: SimpleNamespace(__version__="0.7.0rc2"),
    )
    monkeypatch.setattr("scripts.run_project_benchmark.platform.python_version", lambda: "3.14.7")
    monkeypatch.setattr("scripts.run_project_benchmark._python_version", lambda _: "3.14.0")
    monkeypatch.setattr(
        "scripts.run_project_benchmark.run_benchmark",
        lambda **_: pytest.fail("repository scan started before Python parity was checked"),
    )

    with pytest.raises(ProjectBenchmarkError, match="candidate 3.14.7, baseline 3.14.0"):
        run_project_benchmark(
            manifest_path=tmp_path / "missing-manifest.json",
            checkouts_root=tmp_path / "missing-checkouts",
            output_dir=tmp_path / "output",
            distribution_mode="source_tree",
            baseline_python=baseline_python,
            baseline_wheel=tmp_path / "vigil_fuse-0.6.0-py3-none-any.whl",
            baseline_artifact_source="pypi",
        )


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
    original_run = subprocess.run

    def timeout_build(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        command = args[0] if args else kwargs.get("args")
        if (
            isinstance(command, (list, tuple))
            and len(command) >= 3
            and command[1] == "-m"
            and command[2] == "build"
        ):
            raise subprocess.TimeoutExpired("python -m build", timeout=900)
        return original_run(*args, **kwargs)

    monkeypatch.setattr("scripts.run_project_benchmark.subprocess.run", timeout_build)
    result = _package_benchmark("0.7.0rc1")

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
        "scan-mib-throughput.svg",
        "scan-time-vs-size.svg",
        "memory-by-repository.svg",
        "startup-overhead.svg",
        "controlled-coverage.svg",
        "coverage-maturity.svg",
        "capability-labels.svg",
        "rtl-parser-comparison.svg",
        "rtl-structure-comparison.svg",
        "rtl-runtime.svg",
        "report-generation.svg",
        "platform-matrix.svg",
    }


def test_r_markdown_sanitizes_untrusted_metadata_and_rejects_unsafe_links(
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

    report_path = ROOT / "reports" / "project-benchmark" / "current.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    hostile = '<script>alert("x")</script>\n|![x](javascript:alert(1))'
    report["benchmark"]["fuse_version"] = hostile
    report["benchmark"]["distribution_mode"] = hostile
    for field in ("operating_system", "processor", "python_version"):
        report["benchmark"]["machine"][field] = hostile
    report["engine"]["scopes"][0]["repository_id"] = hostile
    report["benchmark"]["corpus"]["repositories"][0]["name"] = hostile
    report["formal"]["evidence"] = "../../../../[bad](https://attacker.invalid/)"
    report["formal"]["cases"][0]["backend_results"][0]["trace_produced"] = hostile
    report["active_validation"]["policy_cases"][0]["status"] = hostile
    report["platform_evidence"]["checks"][0]["job_name"] = hostile
    report["analysis_summary"] = project_analysis_summary(report)

    input_path = tmp_path / "untrusted.json"
    input_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    output_dir = tmp_path / "analysis"
    monkeypatch.chdir(tmp_path)
    completed = _run_r_analysis(
        rscript,
        r_project,
        Path("untrusted.json"),
        Path("analysis"),
        timeout_seconds=120,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    markdown = (output_dir / "current.md").read_text(encoding="utf-8")
    assert "<script>" not in markdown
    assert "![x]" not in markdown
    assert "](https://attacker.invalid/" not in markdown
    assert "Evidence link unavailable" in markdown
    assert all(
        "<script>" not in path.read_text(encoding="utf-8")
        for path in (output_dir / "charts").glob("*.svg")
    )

    report["formal"]["evidence"] = "docs/releases/0.7-formal-validation.md"
    report["benchmark"]["harness_sha"] = "invalid-revision"
    report["analysis_summary"] = project_analysis_summary(report)
    input_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    invalid_revision_dir = tmp_path / "invalid-revision"
    completed = _run_r_analysis(
        rscript,
        r_project,
        Path("untrusted.json"),
        Path("invalid-revision"),
        timeout_seconds=120,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    markdown = (invalid_revision_dir / "current.md").read_text(encoding="utf-8")
    assert "Evidence link unavailable" in markdown
    assert "blob/invalid-revision/" not in markdown


def test_release_artifact_provenance_matches_installed_wheel_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = tmp_path / "vigil_fuse-0.7.0rc2-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "vigil_fuse-0.7.0rc2.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: vigil-fuse\nVersion: 0.7.0rc2\n",
        )
    wheel_sha256 = hashlib.sha256(wheel.read_bytes()).hexdigest()
    distribution = SimpleNamespace(
        read_text=lambda name: json.dumps({"archive_info": {"hashes": {"sha256": wheel_sha256}}})
    )
    monkeypatch.setattr(
        "scripts.run_project_benchmark.importlib.metadata.distribution",
        lambda name: distribution,
    )

    provenance = _release_artifact_provenance(
        wheel, artifact_source="pypi", fuse_version="0.7.0rc2"
    )

    assert provenance == {
        "source": "pypi",
        "source_url": "https://pypi.org/project/vigil-fuse/0.7.0rc2/",
        "file_name": wheel.name,
        "size_bytes": wheel.stat().st_size,
        "sha256": wheel_sha256,
    }
    assert str(tmp_path) not in json.dumps(provenance)


def test_release_artifact_provenance_rejects_different_installed_wheel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = tmp_path / "vigil_fuse-0.7.0rc2-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "vigil_fuse-0.7.0rc2.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: vigil-fuse\nVersion: 0.7.0rc2\n",
        )
    distribution = SimpleNamespace(
        read_text=lambda name: json.dumps({"archive_info": {"hashes": {"sha256": "0" * 64}}})
    )
    monkeypatch.setattr(
        "scripts.run_project_benchmark.importlib.metadata.distribution",
        lambda name: distribution,
    )

    with pytest.raises(ProjectBenchmarkError, match="install FUSE directly"):
        _release_artifact_provenance(wheel, artifact_source="pypi", fuse_version="0.7.0rc2")


def test_installed_source_identity_resolves_matching_release_tag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release_sha = "fc7890eb297a7fa39d343c10c67659cbde544f97"
    source_tree_oid = "b42f6befa16adfdc8925cc74f63fe4bda3531e86"

    def git_output(*arguments: str) -> str:
        if arguments == ("rev-parse", "v0.7.0-rc2^{commit}"):
            return release_sha
        if arguments == ("rev-parse", f"{release_sha}:src"):
            return source_tree_oid
        if arguments == ("show", f"{release_sha}:src/vigil_fuse/__init__.py"):
            return '__version__ = "0.7.0rc2"\n'
        raise AssertionError(f"unexpected git query: {arguments}")

    monkeypatch.setattr("scripts.run_project_benchmark._git_output", git_output)

    assert _fuse_source_identity("installed", "0.7.0rc2") == {
        "fuse_sha": release_sha,
        "fuse_source_tree_oid": source_tree_oid,
        "fuse_source_working_tree_dirty": False,
    }


def test_published_package_metrics_use_artifacts_without_claiming_a_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = tmp_path / "vigil_fuse-0.7.0rc2-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "vigil_fuse-0.7.0rc2.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: vigil-fuse\nVersion: 0.7.0rc2\n",
        )
        archive.writestr("vigil_fuse/__init__.py", '__version__ = "0.7.0rc2"\n')
    sdist = tmp_path / "vigil_fuse-0.7.0rc2.tar.gz"
    pkg_info = tmp_path / "PKG-INFO"
    pkg_info.write_text(
        "Metadata-Version: 2.1\nName: vigil-fuse\nVersion: 0.7.0rc2\n", encoding="utf-8"
    )
    with tarfile.open(sdist, "w:gz") as archive:
        archive.add(pkg_info, arcname="vigil_fuse-0.7.0rc2/PKG-INFO")
    monkeypatch.setattr(
        "scripts.run_project_benchmark._installed_smoke",
        lambda _: {
            "status": "PASS",
            "wheel_install": "PASS",
            "core_scan": "PASS",
            "doctor": "PASS",
            "pip_check": "PASS",
        },
    )

    result = _package_benchmark(
        "0.7.0rc2", artifact_file=wheel, sdist_file=sdist, artifact_source="pypi"
    )

    assert result["status"] == "PASS"
    assert result["build_status"] == "NOT_MEASURED"
    assert result["build_seconds"] is None
    assert result["wheel"]["size_bytes"] == wheel.stat().st_size
    assert result["sdist"]["size_bytes"] == sdist.stat().st_size
