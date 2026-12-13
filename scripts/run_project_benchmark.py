"""Collect one reproducible, bounded benchmark of the FUSE project itself."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import importlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.benchmark_repository_cohort import (  # noqa: E402
    DEFAULT_CHECKOUTS as DEFAULT_REPOSITORY_CHECKOUTS,
    RepositoryBenchmarkError,
    _manifest_sha256,
    run_benchmark,
)


SCHEMA_PATH = ROOT / "research" / "project-benchmark" / "project-benchmark.schema.json"
CORPUS_SCHEMA_PATH = ROOT / "research" / "project-benchmark" / "corpus.schema.json"
DEFAULT_MANIFEST = ROOT / "research" / "project-benchmark" / "corpus.json"
DEFAULT_CHECKOUTS = DEFAULT_REPOSITORY_CHECKOUTS
COVERAGE_PATH = ROOT / "reports" / "security-coverage" / "current.json"
SUPPORT_MATRIX_PATH = ROOT / "src" / "vigil_fuse" / "support-matrix.json"
FORMAL_EVIDENCE_PATH = ROOT / "reports" / "project-benchmark" / "formal-evidence-rc2.json"
RTL_CORPUS = ROOT / "tests" / "fixtures" / "rtl"
RTL_SOURCE_MANIFEST = ROOT / "tests" / "fixtures" / "formal_hardware" / "corpus.json"
RTL_SOURCE_ROOT = RTL_SOURCE_MANIFEST.parent
DEFAULT_OUTPUT = ROOT / "reports" / "project-benchmark"
METHOD_VERSION = "1.2.0"
BENCHMARK_ID = "fuse-project-engine"
VOLATILE_REPORT_KEYS = {"started_at", "completed_at"}


class ProjectBenchmarkError(RuntimeError):
    """Raised when a project benchmark cannot produce a valid evidence artifact."""


def _load_fuse_distribution(distribution_mode: str) -> Any:
    source_root = (ROOT / "src").resolve()
    if distribution_mode not in {"source_tree", "installed"}:
        raise ProjectBenchmarkError("distribution mode must be source_tree or installed")

    def is_source_root(entry: str | None) -> bool:
        if entry is None or entry == "":
            return False
        return Path(entry).resolve() == source_root

    if distribution_mode == "source_tree":
        sys.path[:] = [entry for entry in sys.path if not is_source_root(entry)]
        sys.path.insert(0, str(source_root))
    else:
        sys.path[:] = [entry for entry in sys.path if not is_source_root(entry)]

    importlib.invalidate_caches()
    try:
        package = importlib.import_module("vigil_fuse")
    except ImportError as error:
        raise ProjectBenchmarkError(
            "the selected Python cannot import the requested FUSE distribution"
        ) from error

    package_file = package.__file__
    if not isinstance(package_file, str):
        raise ProjectBenchmarkError("the selected FUSE distribution has no package file")
    package_path = Path(package_file).resolve()
    loaded_from_source = package_path.is_relative_to(source_root)
    if distribution_mode == "source_tree" and not loaded_from_source:
        raise ProjectBenchmarkError("source_tree mode resolved FUSE outside this checkout")
    if distribution_mode == "installed" and loaded_from_source:
        raise ProjectBenchmarkError("installed mode resolved FUSE from the source checkout")
    return package


def _release_artifact_provenance(
    artifact_file: Path,
    *,
    artifact_source: str,
    fuse_version: str,
) -> dict[str, Any]:
    artifact_file = artifact_file.resolve()
    if not artifact_file.is_file() or artifact_file.suffix != ".whl":
        raise ProjectBenchmarkError("release artifact must be an existing wheel file")
    try:
        with zipfile.ZipFile(artifact_file) as archive:
            metadata_name = next(
                name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
            )
            metadata = archive.read(metadata_name).decode("utf-8")
    except (OSError, StopIteration, zipfile.BadZipFile, UnicodeDecodeError) as error:
        raise ProjectBenchmarkError("release wheel has invalid package metadata") from error

    fields = {
        line.partition(":")[0].strip().casefold(): line.partition(":")[2].strip()
        for line in metadata.splitlines()
        if ":" in line
    }
    normalized_name = fields.get("name", "").replace("-", "_").casefold()
    if normalized_name != "vigil_fuse" or fields.get("version") != fuse_version:
        raise ProjectBenchmarkError("release wheel metadata does not match installed FUSE")

    try:
        distribution = importlib.metadata.distribution("vigil-fuse")
        direct_url_payload = distribution.read_text("direct_url.json")
        if direct_url_payload is None:
            raise ProjectBenchmarkError("installed wheel provenance could not be verified")
        direct_url = json.loads(direct_url_payload)
    except (importlib.metadata.PackageNotFoundError, json.JSONDecodeError) as error:
        raise ProjectBenchmarkError("installed wheel provenance could not be verified") from error
    archive_info = direct_url.get("archive_info", {}) if isinstance(direct_url, dict) else {}
    recorded_hashes = archive_info.get("hashes", {})
    recorded_sha256 = recorded_hashes.get("sha256") if isinstance(recorded_hashes, dict) else None
    legacy_hash = archive_info.get("hash")
    if not recorded_sha256 and isinstance(legacy_hash, str) and legacy_hash.startswith("sha256="):
        recorded_sha256 = legacy_hash.partition("=")[2]
    artifact_sha256 = _sha256_file(artifact_file)
    if recorded_sha256 != artifact_sha256:
        raise ProjectBenchmarkError(
            "install FUSE directly from the supplied wheel so its installed provenance can be checked"
        )

    if artifact_source == "pypi":
        source_url = f"https://pypi.org/project/vigil-fuse/{quote(fuse_version, safe='')}/"
    elif artifact_source == "github":
        source_url = "https://github.com/VIGIL-IoT/VIGIL-FUSE/releases"
    else:
        raise ProjectBenchmarkError("artifact source must be pypi or github")
    return {
        "source": artifact_source,
        "source_url": source_url,
        "file_name": artifact_file.name,
        "size_bytes": artifact_file.stat().st_size,
        "sha256": artifact_sha256,
    }


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _sha256_text_file(path: Path) -> str:
    """Hash text content after normalizing checkout CRLF endings to LF."""
    return _sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def _git_output(*arguments: str) -> str:
    return subprocess.run(
        ["git", *arguments],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout.strip()


def _git_file_sha256(commit: str, relative_path: str) -> str:
    path = Path(relative_path)
    if path.is_absolute() or ".." in path.parts:
        raise ProjectBenchmarkError("formal evidence path must stay inside the repository")
    try:
        result = subprocess.run(
            ["git", "show", f"{commit}:{path.as_posix()}"],
            cwd=ROOT,
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise ProjectBenchmarkError(
            f"formal source {relative_path} is missing from FUSE commit {commit}"
        ) from error
    return _sha256_bytes(result.stdout)


def _fuse_source_identity(
    distribution_mode: str = "source_tree", fuse_version: str | None = None
) -> dict[str, Any]:
    if distribution_mode == "installed":
        if not fuse_version:
            raise ProjectBenchmarkError("installed FUSE source identity requires its version")
        release = re.fullmatch(r"(\d+\.\d+\.\d+)(?:(a|b|rc)(\d+))?", fuse_version)
        if release is None:
            raise ProjectBenchmarkError(
                f"installed FUSE version {fuse_version!r} has no supported release tag format"
            )
        release_suffix = (
            f"-{release.group(2)}{release.group(3)}" if release.group(2) is not None else ""
        )
        tag = f"v{release.group(1)}{release_suffix}"
        try:
            release_commit = _git_output("rev-parse", f"{tag}^{{commit}}")
            release_tree_oid = _git_output("rev-parse", f"{release_commit}:src")
            version_source = _git_output("show", f"{release_commit}:src/vigil_fuse/__init__.py")
        except (OSError, subprocess.CalledProcessError) as error:
            raise ProjectBenchmarkError(
                f"could not resolve installed FUSE {fuse_version} to release tag {tag}"
            ) from error
        version_match = re.search(r"(?m)^__version__\s*=\s*['\"]([^'\"]+)['\"]", version_source)
        if version_match is None or version_match.group(1) != fuse_version:
            raise ProjectBenchmarkError(
                f"release tag {tag} does not declare installed FUSE version {fuse_version}"
            )
        return {
            "fuse_sha": release_commit,
            "fuse_source_tree_oid": release_tree_oid,
            "fuse_source_working_tree_dirty": False,
        }
    if distribution_mode != "source_tree":
        raise ProjectBenchmarkError("distribution mode must be source_tree or installed")
    try:
        source_dirty = bool(
            _git_output("status", "--porcelain", "--untracked-files=all", "--", "src")
        )
        source_tree_oid = _git_output("rev-parse", "HEAD:src")
        source_commit: str | None = None
        if not source_dirty:
            candidate = _git_output("log", "-1", "--no-merges", "--format=%H", "HEAD", "--", "src")
            if candidate and _git_output("rev-parse", f"{candidate}:src") == source_tree_oid:
                source_commit = candidate
        return {
            "fuse_sha": source_commit,
            "fuse_source_tree_oid": source_tree_oid,
            "fuse_source_working_tree_dirty": source_dirty,
        }
    except (OSError, subprocess.CalledProcessError):
        return {
            "fuse_sha": None,
            "fuse_source_tree_oid": None,
            "fuse_source_working_tree_dirty": None,
        }


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProjectBenchmarkError(f"could not read {label}") from error
    if not isinstance(value, dict):
        raise ProjectBenchmarkError(f"{label} must be a JSON object")
    return value


def project_analysis_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Derive the stable numeric summary that the R report must reproduce."""
    benchmark_payload = dict(report)
    benchmark_payload.pop("analysis_summary", None)
    engine = report["engine"]
    scopes = engine["scopes"]
    total_files = sum(item["files_scanned"] for item in scopes)
    total_bytes = sum(item["source_bytes_read"] for item in scopes)
    median_seconds = sum(item["wall_time_seconds"]["median"] for item in scopes)
    scope_file_rates = [item.get("files_per_second_at_median") for item in scopes]
    scope_mib_rates = [item.get("mebibytes_per_second_at_median") for item in scopes]
    coverage = report["controlled_coverage"]
    capabilities = report["capability_coverage"]
    rtl = report["rtl"]
    formal = report["formal"]
    formal_cases = formal.get("cases", [])
    formal_regression = formal.get("regression", {})
    return {
        "schema_version": "fuse_project_benchmark_analysis_v2",
        "benchmark_sha256": _sha256_bytes(_canonical_json(benchmark_payload).encode("utf-8")),
        "release_artifact_size_bytes": (
            report["benchmark"]["release_artifact"]["size_bytes"]
            if report["benchmark"]["release_artifact"] is not None
            else None
        ),
        "engine": {
            "repository_count": len({item["repository_id"] for item in scopes}),
            "scope_count": len(scopes),
            "total_files": total_files,
            "total_bytes": total_bytes,
            "aggregate_median_seconds": round(median_seconds, 6),
            "aggregate_files_per_second": (
                round(total_files / median_seconds, 3) if median_seconds > 0 else None
            ),
            "aggregate_mebibytes_per_second": (
                round(total_bytes / (1024 * 1024) / median_seconds, 6)
                if median_seconds > 0
                else None
            ),
            "median_scope_files_per_second": (
                round(statistics.median(scope_file_rates), 3)
                if all(isinstance(value, (int, float)) for value in scope_file_rates)
                else None
            ),
            "median_scope_mebibytes_per_second": (
                round(statistics.median(scope_mib_rates), 6)
                if all(isinstance(value, (int, float)) for value in scope_mib_rates)
                else None
            ),
        },
        "controlled_coverage": {
            "case_count": coverage["case_count"],
            "supported_cases": coverage["supported_cases"],
            "partial_cases": coverage["partial_cases"],
            "expected_abstentions": coverage["expected_abstentions"],
            "unsupported_cases": coverage["unsupported_cases"],
            "outcome_counts": coverage["outcome_counts"],
            "expected_signal_matches": coverage["expected_signal_matches"],
            "expected_signal_match_eligible": coverage["expected_signal_match_eligible"],
            "maturity_distribution": coverage["maturity_distribution"],
        },
        "capability_coverage": {
            "capability_count": capabilities["capability_count"],
            "label_counts": capabilities["label_counts"],
        },
        "rtl": {
            "selected_files": rtl["selected_files"],
            "corpus_count": len(rtl["corpora"]),
            "native_elapsed_ms": rtl["summary"]["native"]["elapsed_ms"],
            "antlr_elapsed_ms": rtl["summary"]["antlr"]["elapsed_ms"],
            "corpora": [
                {
                    "id": item["id"],
                    "selected_files": item["selected_files"],
                    "native_elapsed_ms": item["summary"]["native"]["elapsed_ms"],
                    "antlr_elapsed_ms": item["summary"]["antlr"]["elapsed_ms"],
                }
                for item in rtl["corpora"]
            ],
        },
        "startup_overhead": {
            "status": report["startup_overhead"]["status"],
            "commands": [
                {
                    "command": item["command"],
                    "status": item["status"],
                    "median_seconds": item.get("median_seconds"),
                }
                for item in report["startup_overhead"]["commands"]
            ],
        },
        "formal": {
            "case_count": len(formal_cases) if formal["status"] == "MEASURED" else None,
            "comparable_cases": formal.get("solver_agreement", {}).get("comparable_cases"),
            "agreements": formal.get("solver_agreement", {}).get("agreements"),
            "disagreements": formal.get("solver_agreement", {}).get("disagreements"),
            "not_comparable_cases": formal.get("solver_agreement", {}).get("not_comparable_cases"),
            "regression_passed": formal_regression.get("passed"),
            "regression_failed": formal_regression.get("failed"),
            "regression_skipped": formal_regression.get("skipped"),
            "regression_elapsed_seconds": formal_regression.get("elapsed_seconds"),
        },
        "formal_status": formal["status"],
        "cross_platform": report["cross_platform"],
        "platform_evidence_count": len(report["platform_evidence"]["checks"]),
        "release_comparison_status": report["release_comparison"]["status"],
        "release_comparison": {
            "comparable_scope_count": report["release_comparison"]["comparable_scope_count"],
            "aggregate": report["release_comparison"]["aggregate"],
        },
    }


def validate_project_report(report: dict[str, Any]) -> None:
    try:
        from jsonschema import Draft202012Validator, FormatChecker  # type: ignore[import-untyped]
    except ImportError as error:
        raise ProjectBenchmarkError(
            "jsonschema is required to validate benchmark output"
        ) from error
    schema = _load_json(SCHEMA_PATH, "project benchmark schema")
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(report)
    expected = project_analysis_summary(report)
    recorded = report.get("analysis_summary")
    if recorded != expected:
        raise ProjectBenchmarkError("Python analysis summary does not match canonical metrics")


def _validate_project_corpus(manifest: dict[str, Any]) -> None:
    if manifest.get("schema_version") != "fuse_project_benchmark_corpus_v1":
        return
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as error:
        raise ProjectBenchmarkError(
            "jsonschema is required to validate the project corpus"
        ) from error
    schema = _load_json(CORPUS_SCHEMA_PATH, "project benchmark corpus schema")
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(manifest)


def _normalize_report(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _normalize_report(item)
            for key, item in value.items()
            if key not in VOLATILE_REPORT_KEYS
        }
    if isinstance(value, list):
        return [_normalize_report(item) for item in value]
    return value


def _retained_scan_runs(
    retained_root: Path, manifest: dict[str, Any], *, warmups: int, repetitions: int
) -> dict[str, Any]:
    scopes: list[dict[str, Any]] = []
    for repository in manifest["repositories"]:
        for scan in repository["scans"]:
            reports: list[dict[str, Any]] = []
            for run_index in range(warmups, warmups + repetitions):
                report_path = (
                    retained_root
                    / repository["id"]
                    / scan["id"]
                    / f"run-{run_index:02d}"
                    / "findings.json"
                )
                reports.append(_load_json(report_path, "retained scan report"))
            normalized_hashes = [
                _sha256_bytes(_canonical_json(_normalize_report(item)).encode("utf-8"))
                for item in reports
            ]
            coverage_hashes = [
                _sha256_bytes(_canonical_json(item.get("coverage")).encode("utf-8"))
                for item in reports
            ]
            finding_ids = [
                sorted(
                    finding["id"]
                    for finding in item.get("findings", [])
                    if isinstance(finding, dict) and isinstance(finding.get("id"), str)
                )
                for item in reports
            ]
            finding_hashes = [
                _sha256_bytes(_canonical_json(ids).encode("utf-8")) for ids in finding_ids
            ]
            scopes.append(
                {
                    "repository_id": repository["id"],
                    "scan_id": scan["id"],
                    "repetitions_compared": len(reports),
                    "manifest_sha256_stable": True,
                    "finding_ids_stable": len(set(finding_hashes)) == 1,
                    "coverage_stable": len(set(coverage_hashes)) == 1,
                    "normalized_report_stable": len(set(normalized_hashes)) == 1,
                    "finding_ids_sha256": finding_hashes[0],
                    "normalized_report_sha256": normalized_hashes[0],
                }
            )
    booleans = [
        item[key]
        for item in scopes
        for key in (
            "manifest_sha256_stable",
            "finding_ids_stable",
            "coverage_stable",
            "normalized_report_stable",
        )
    ]
    return {
        "status": "PASS" if all(booleans) else "FAIL",
        "scope_count": len(scopes),
        "scopes": scopes,
    }


def _controlled_coverage() -> dict[str, Any]:
    source = _load_json(COVERAGE_PATH, "controlled security coverage artifact")
    raw_cases = source.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ProjectBenchmarkError("controlled security coverage has no cases")
    statuses = Counter(item["coverage_status"] for item in raw_cases if isinstance(item, dict))
    outcomes = Counter(item["outcome"] for item in raw_cases if isinstance(item, dict))
    maturity = Counter(item["maturity_level"] for item in raw_cases if isinstance(item, dict))
    eligible = [
        item for item in raw_cases if item.get("expected_signal") in {"finding", "no_finding"}
    ]
    matches = sum(item.get("expected_signal") == item.get("observed_signal") for item in eligible)
    cases = [
        {
            "case_id": item["case_id"],
            "coverage_status": item["coverage_status"],
            "maturity_level": item["maturity_level"],
            "expected_signal": item.get("expected_signal"),
            "observed_signal": item.get("observed_signal"),
            "outcome": item.get("outcome"),
        }
        for item in raw_cases
        if isinstance(item, dict)
    ]
    if len(cases) != len(raw_cases):
        raise ProjectBenchmarkError("controlled security coverage contains an invalid case")
    return {
        "source_artifact": "reports/security-coverage/current.json",
        "source_sha256": _sha256_text_file(COVERAGE_PATH),
        "dataset_id": source.get("dataset_id"),
        "dataset_sha256": source.get("dataset_sha256"),
        "case_count": len(cases),
        "supported_cases": statuses.get("SUPPORTED", 0),
        "partial_cases": statuses.get("PARTIAL", 0),
        "expected_abstentions": outcomes.get("abstained", 0),
        "unsupported_cases": outcomes.get("unsupported", 0),
        "passed_cases": outcomes.get("pass", 0),
        "failed_cases": outcomes.get("fail", 0),
        "outcome_counts": [
            {"outcome": outcome, "case_count": outcomes[outcome]} for outcome in sorted(outcomes)
        ],
        "expected_signal_matches": matches,
        "expected_signal_match_eligible": len(eligible),
        "maturity_distribution": [
            {"level": level, "case_count": maturity[level]} for level in sorted(maturity)
        ],
        "cases": cases,
        "interpretation": (
            "Controlled deterministic fixture outcomes describe exercised signals and abstentions; "
            "they are not vulnerability accuracy or field precision. Maturity levels 0-5 describe "
            "evidence and validation depth, not probability or accuracy."
        ),
    }


def _capability_coverage(support_matrix_path: Path = SUPPORT_MATRIX_PATH) -> dict[str, Any]:
    support_matrix_path = support_matrix_path.resolve()
    source = _load_json(support_matrix_path, "FUSE support matrix")
    capabilities = source.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities:
        raise ProjectBenchmarkError("FUSE support matrix has no capabilities")
    if any(
        not isinstance(item, dict)
        or not isinstance(item.get("id"), str)
        or not isinstance(item.get("label"), str)
        or not isinstance(item.get("execution_classes"), list)
        for item in capabilities
    ):
        raise ProjectBenchmarkError("FUSE support matrix contains an invalid capability")
    counts = Counter(item["label"] for item in capabilities)
    try:
        source_artifact = support_matrix_path.relative_to(ROOT).as_posix()
    except ValueError:
        source_artifact = "vigil_fuse/support-matrix.json"
    return {
        "source_artifact": source_artifact,
        "source_sha256": _sha256_text_file(support_matrix_path),
        "schema_version": source.get("schema_version"),
        "capability_count": len(capabilities),
        "label_counts": [
            {"label": label, "capability_count": counts[label]} for label in sorted(counts)
        ],
        "capabilities": [
            {
                "id": item["id"],
                "label": item["label"],
                "execution_classes": item["execution_classes"],
            }
            for item in sorted(capabilities, key=lambda value: value["id"])
        ],
        "interpretation": (
            "Declared capability labels describe scope and execution class. They are not a "
            "measured language-support rate or security score."
        ),
    }


def _formal_validation(source_sha: str | None) -> dict[str, Any]:
    if not FORMAL_EVIDENCE_PATH.is_file():
        return {
            "status": "NOT_MEASURED",
            "reason": "No exact-source formal validation evidence is available.",
        }
    evidence = _load_json(FORMAL_EVIDENCE_PATH, "RC2 formal evidence")
    source_document = ROOT / str(evidence["source_document"])
    if _sha256_text_file(source_document) != evidence["source_document_sha256"]:
        raise ProjectBenchmarkError("RC2 formal evidence document hash does not match")
    if not isinstance(source_sha, str) or source_sha != evidence["fuse_sha"]:
        return {
            "status": "NOT_MEASURED",
            "reason": (
                f"Available formal evidence applies to FUSE SHA {evidence['fuse_sha']}, "
                f"not the measured source {source_sha or 'unknown'}."
            ),
            "historical_evidence": evidence["source_document"],
        }
    for case in evidence["cases"]:
        source_hash = _git_file_sha256(source_sha, case["fixture"])
        if source_hash != case["source_git_blob_sha256"]:
            raise ProjectBenchmarkError(
                f"formal fixture Git blob hash changed for {case['fixture']}"
            )
    agreement_cases = [
        item for item in evidence["cases"] if item["outcome"].startswith("AGREEMENT_")
    ]
    inconclusive_cases = [item for item in evidence["cases"] if item["outcome"] == "INCONCLUSIVE"]
    return {
        "status": "MEASURED",
        "reason": (
            "Results are projected from the exact-source RC2 release validation record; "
            "per-case solver runtimes were not reported. Original run-input hashes reflect "
            "the recorded Windows checkout bytes; Git blob hashes bind the source files "
            "independently of checkout line endings."
        ),
        "evidence": evidence["source_document"],
        "evidence_sha256": evidence["source_document_sha256"],
        "evidence_artifact": "reports/project-benchmark/formal-evidence-rc2.json",
        "evidence_artifact_sha256": _sha256_text_file(FORMAL_EVIDENCE_PATH),
        "fuse_sha": evidence["fuse_sha"],
        "bound_transitions": evidence["bound_transitions"],
        "regression": evidence["regression"],
        "tool_versions": evidence["tool_versions"],
        "cases": evidence["cases"],
        "solver_agreement": {
            "comparable_cases": len(agreement_cases),
            "agreements": len(agreement_cases),
            "disagreements": 0,
            "not_comparable_cases": len(inconclusive_cases),
        },
        "model_incomplete_fixture": evidence["model_incomplete_fixture"],
        "limitation": evidence["limitation"],
    }


def _active_validation_policy() -> dict[str, Any]:
    """Exercise authorization invariants without contacting a target or invoking Docker."""
    active_validation = importlib.import_module("vigil_fuse.active_validation")
    scanner_contracts = importlib.import_module("vigil_fuse.scanner_contracts")
    target_url = "https://fuse-benchmark.invalid"
    scope = scanner_contracts.TargetScope.from_url(target_url)
    other_scope = scanner_contracts.TargetScope.from_url("https://other-benchmark.invalid")
    fixed_now = datetime(2030, 1, 1, tzinfo=timezone.utc)
    authorization = active_validation.create_authorization_document(
        target_url,
        "FUSE benchmark fixture",
        authorization_id="fuse-benchmark-valid",
        expires_at="2030-01-01T01:00:00Z",
        now=fixed_now,
    )
    parsed_authorization = active_validation.parse_authorization_document(
        authorization, expected_scope=scope, now=fixed_now
    )
    cases = [
        {
            "case_id": "valid-authorization",
            "expected": "ACCEPTED_FOR_EXACT_SCOPE",
            "observed": (
                "ACCEPTED_FOR_EXACT_SCOPE"
                if parsed_authorization.target_scope_sha256 == scope.digest
                and parsed_authorization.operations == ("network", "tls_endpoint_validation")
                else "INVALID_GRANT"
            ),
        }
    ]

    def rejection_case(case_id: str, expected: str, action: Callable[[], object]) -> dict[str, str]:
        try:
            action()
        except ValueError as error:
            observed = f"REJECTED: {error}"
            status = "PASS"
        else:
            observed = "ACCEPTED_UNEXPECTEDLY"
            status = "FAIL"
        return {
            "case_id": case_id,
            "expected": expected,
            "observed": observed,
            "status": status,
        }

    cases[0]["status"] = "PASS" if cases[0]["observed"] == cases[0]["expected"] else "FAIL"
    cases.extend(
        [
            rejection_case(
                "missing-authorization",
                "REJECTED",
                lambda: active_validation.parse_authorization_document(
                    None, expected_scope=scope, now=fixed_now
                ),
            ),
            rejection_case(
                "expired-authorization",
                "REJECTED",
                lambda: active_validation.parse_authorization_document(
                    active_validation.create_authorization_document(
                        target_url,
                        "FUSE benchmark fixture",
                        authorization_id="fuse-benchmark-expired",
                        expires_at="2030-01-01T01:00:00Z",
                        now=fixed_now,
                    ),
                    expected_scope=scope,
                    now=fixed_now + timedelta(hours=2),
                ),
            ),
            rejection_case(
                "wrong-target-scope",
                "REJECTED",
                lambda: active_validation.parse_authorization_document(
                    authorization, expected_scope=other_scope, now=fixed_now
                ),
            ),
            rejection_case(
                "scope-digest-mismatch",
                "REJECTED",
                lambda: active_validation.parse_authorization_document(
                    {
                        **authorization,
                        "target_scope": {
                            **authorization["target_scope"],
                            "sha256": "0" * 64,
                        },
                    },
                    expected_scope=scope,
                    now=fixed_now,
                ),
            ),
        ]
    )
    passed = sum(case["status"] == "PASS" for case in cases)
    documentation_path = ROOT / "docs" / "active-validation.md"
    historical_lab = {
        "status": "DOCUMENTED_INCOMPLETE",
        "run_date": "2026-12-13",
        "target_class": "private Docker-bridge TLS fixture",
        "authorization_state": "documented as authorized",
        "image_digest_verification": "documented as verified",
        "image_digest": "1cda563b57148b73d16d2e3ca30cc966be91fe5b9430215747096b6d3f555d19",
        "protocol_observations": None,
        "runtime_seconds": None,
        "source_document": "docs/active-validation.md",
        "source_document_sha256": (
            _sha256_text_file(documentation_path) if documentation_path.is_file() else None
        ),
        "reason": (
            "The repository documents a completed private fixture run but does not retain a "
            "machine-readable run artifact with protocol observations or runtime."
        ),
    }
    return {
        "status": "PASS" if passed == len(cases) else "FAIL",
        "network_enabled": False,
        "live_target_runs": 0,
        "optional_validators_invoked": [],
        "policy_case_count": len(cases),
        "policy_cases_passed": passed,
        "policy_cases_failed": len(cases) - passed,
        "policy_cases": cases,
        "tls_lab": historical_lab,
        "policy_note": (
            "Five deterministic authorization invariants ran locally against synthetic .invalid "
            "origins. They exercise policy parsing only and do not make a network connection, "
            "invoke Docker, or measure attack detection."
        ),
    }


def _corpus_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(bytes.fromhex(_sha256_text_file(path)))
    return digest.hexdigest()


def _git_blob_sha1(payload: bytes) -> str:
    header = f"blob {len(payload)}\0".encode("ascii")
    return hashlib.sha1(header + payload).hexdigest()


def _rtl_summary(rows: list[dict[str, Any]], parser_key: str, omitted_files: int) -> dict[str, Any]:
    statuses: Counter[str] = Counter()
    metrics: Counter[str] = Counter()
    elapsed_ms = 0.0
    for row in rows:
        parser = row[parser_key]
        statuses[parser["status"]] += 1
        elapsed_ms += parser["elapsed_ms"]
        metrics.update(parser["metrics"])
    return {
        "files": len(rows),
        "omitted_files": omitted_files,
        "coverage": dict(sorted(statuses.items())),
        "metrics": dict(sorted(metrics.items())),
        "elapsed_ms": round(elapsed_ms, 3),
    }


def _rtl_benchmark(source_sha: str | None) -> dict[str, Any]:
    if not RTL_CORPUS.is_dir():
        raise ProjectBenchmarkError("maintained RTL parser corpus is missing")
    from scripts.compare_rtl_parsers import compare_corpus

    fixture_result = compare_corpus(
        RTL_CORPUS, repository="VIGIL-FUSE/tests/fixtures/rtl", revision=source_sha
    )
    fixture_sha256 = _corpus_digest(RTL_CORPUS)
    fixture_rows = [{"corpus_id": "maintained_fixtures", **row} for row in fixture_result["files"]]
    fixture_group = {
        "id": "maintained_fixtures",
        "name": "Maintained parser fixtures",
        "repository": "VIGIL-FUSE/tests/fixtures/rtl",
        "revision": source_sha,
        "source_sha256": fixture_sha256,
        "selected_files": fixture_result["selected_files"],
        "omitted_files": fixture_result["omitted_files"],
        "limits": fixture_result["limits"],
        "summary": fixture_result["summary"],
        "sources": [],
    }

    source_manifest = _load_json(RTL_SOURCE_MANIFEST, "pinned RTL source manifest")
    source_cases = source_manifest.get("cases")
    if not isinstance(source_cases, list) or not source_cases:
        raise ProjectBenchmarkError("pinned RTL source manifest has no cases")
    groups: dict[str, list[dict[str, Any]]] = {
        "small_real_rtl": [],
        "opentitan_bounded": [],
    }
    for case in source_cases:
        if not isinstance(case, dict):
            raise ProjectBenchmarkError("pinned RTL source manifest contains an invalid case")
        snapshot = Path(str(case.get("snapshot", "")))
        if snapshot.is_absolute() or ".." in snapshot.parts:
            raise ProjectBenchmarkError("pinned RTL snapshot path escapes its fixture root")
        path = RTL_SOURCE_ROOT / snapshot
        if path.is_symlink() or not path.is_file():
            raise ProjectBenchmarkError(f"pinned RTL snapshot is missing: {snapshot.as_posix()}")
        payload = path.read_bytes()
        git_blob_sha1 = _git_blob_sha1(payload)
        if git_blob_sha1 != case.get("git_blob_sha1"):
            raise ProjectBenchmarkError(
                f"pinned RTL snapshot Git blob does not match: {snapshot.as_posix()}"
            )
        source = {
            "id": case["id"],
            "repository": case["repository"],
            "revision": case["revision"],
            "source_path": case["source_path"],
            "snapshot": snapshot.as_posix(),
            "git_blob_sha1": git_blob_sha1,
            "sha256": _sha256_bytes(payload),
            "license_spdx": case["license_spdx"],
            "license_path": case["license_path"],
        }
        group_id = (
            "opentitan_bounded" if case["id"] == "opentitan-alert-handler" else "small_real_rtl"
        )
        groups[group_id].append({"source": source, "path": path})

    real_sources: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="fuse-rtl-small-real-") as temporary:
        root = Path(temporary)
        for item in groups["small_real_rtl"]:
            source = item["source"]
            shutil.copyfile(item["path"], root / Path(source["snapshot"]).name)
            real_sources.append(source)
        if not real_sources:
            raise ProjectBenchmarkError("pinned small real RTL corpus is empty")
        real_result = compare_corpus(
            root,
            repository="multiple pinned RTL projects",
        )

    real_rows = [{"corpus_id": "small_real_rtl", **row} for row in real_result["files"]]
    real_source_sha = _sha256_bytes(_canonical_json(real_sources).encode("utf-8"))
    real_group = {
        "id": "small_real_rtl",
        "name": "Small real RTL designs",
        "repository": "multiple pinned RTL projects",
        "revision": None,
        "source_sha256": real_source_sha,
        "selected_files": real_result["selected_files"],
        "omitted_files": real_result["omitted_files"],
        "limits": real_result["limits"],
        "summary": real_result["summary"],
        "sources": real_sources,
    }

    opentitan = groups["opentitan_bounded"]
    if len(opentitan) != 1:
        raise ProjectBenchmarkError("bounded OpenTitan RTL cohort must contain exactly one source")
    opentitan_source = opentitan[0]["source"]
    opentitan_result = compare_corpus(
        opentitan[0]["path"],
        repository=opentitan_source["repository"],
        revision=opentitan_source["revision"],
    )
    opentitan_rows = [
        {"corpus_id": "opentitan_bounded", **row} for row in opentitan_result["files"]
    ]
    opentitan_source_sha = _sha256_bytes(_canonical_json(opentitan_source).encode("utf-8"))
    opentitan_group = {
        "id": "opentitan_bounded",
        "name": "Bounded OpenTitan alert-handler source",
        "repository": opentitan_source["repository"],
        "revision": opentitan_source["revision"],
        "source_sha256": opentitan_source_sha,
        "selected_files": opentitan_result["selected_files"],
        "omitted_files": opentitan_result["omitted_files"],
        "limits": opentitan_result["limits"],
        "summary": opentitan_result["summary"],
        "sources": [opentitan_source],
    }

    rows = fixture_rows + real_rows + opentitan_rows
    omitted_files = (
        fixture_result["omitted_files"]
        + real_result["omitted_files"]
        + opentitan_result["omitted_files"]
    )
    summary = {parser: _rtl_summary(rows, parser, omitted_files) for parser in ("native", "antlr")}
    corpus_payload = {
        "schema_version": source_manifest["schema_version"],
        "external_corpus_sha256": _sha256_text_file(RTL_SOURCE_MANIFEST),
        "corpora": [
            {
                "id": item["id"],
                "source_sha256": item["source_sha256"],
                "revision": item["revision"],
                "selected_files": item["selected_files"],
            }
            for item in (fixture_group, real_group, opentitan_group)
        ],
    }
    corpus_sha256 = _sha256_bytes(_canonical_json(corpus_payload).encode("utf-8"))
    return {
        "schema_version": "fuse_project_rtl_benchmark_v2",
        "corpus_version": f"project-rtl-v2@{corpus_sha256}",
        "corpus_sha256": corpus_sha256,
        "selected_files": len(rows),
        "omitted_files": omitted_files,
        "summary": summary,
        "corpora": [fixture_group, real_group, opentitan_group],
        "files": rows,
        "interpretation": (
            "Native and ANTLR metrics are extracted with the same FUSE intermediate representation. "
            "The comparison records structural differences and parser status; it does not claim "
            "parser equivalence or complete SystemVerilog grammar support."
        ),
    }


def _report_generation(repository: dict[str, Any], scan: dict[str, Any]) -> dict[str, Any]:
    from vigil_fuse.scanner import scan as scan_project
    from vigil_fuse.report_pdf import write_pdf_report
    from vigil_fuse.reporting import to_json, to_text
    from vigil_fuse.sarif import to_sarif

    result = scan_project(
        repository["checkout"],
        profile=repository["profile"],
        include=tuple(scan.get("includes", [])),
        target_label=scan.get("target_label", repository["name"]),
    )
    finding_count = len(result.findings)
    measurements: dict[str, Any] = {"same_scan_result": True, "finding_count": finding_count}
    with tempfile.TemporaryDirectory(prefix="fuse-report-generation-") as temporary:
        root = Path(temporary)
        renderers: dict[str, Callable[[], str]] = {
            "json": lambda: to_json(result),
            "txt": lambda: to_text(result),
            "sarif": lambda: to_sarif(result),
        }
        for name, render in renderers.items():
            started = time.perf_counter()
            rendered = render()
            destination = root / f"findings.{name}"
            destination.write_text(rendered, encoding="utf-8")
            elapsed = time.perf_counter() - started
            data = destination.read_bytes()
            if name == "json":
                parsed = json.loads(data)
                valid = parsed.get("summary", {}).get("finding_count") == finding_count
            elif name == "sarif":
                parsed = json.loads(data)
                run_results = parsed.get("runs", [{}])[0].get("results", [])
                valid = parsed.get("version") == "2.1.0" and len(run_results) == finding_count
            else:
                valid = len(data) > 0
            measurements[name] = {
                "status": "PASS" if valid else "FAIL",
                "elapsed_seconds": round(elapsed, 6),
                "size_bytes": len(data),
                "finding_count": finding_count,
                "validation": "valid" if valid else "invalid",
            }

        pdf_root = root / "pdf"
        started = time.perf_counter()
        pdf_path, note = write_pdf_report(result, pdf_root)
        elapsed = time.perf_counter() - started
        tex_path = pdf_root / "fuse-report.tex"
        if pdf_path is not None and pdf_path.is_file():
            pdf_data = pdf_path.read_bytes()
            pdf_valid = pdf_data.startswith(b"%PDF-")
            measurements["pdf"] = {
                "status": "PASS" if pdf_valid else "FAIL",
                "elapsed_seconds": round(elapsed, 6),
                "size_bytes": len(pdf_data),
                "source_size_bytes": tex_path.stat().st_size if tex_path.exists() else None,
                "finding_count": finding_count,
                "validation": "pdf signature valid" if pdf_valid else "invalid PDF signature",
            }
        else:
            no_engine = bool(note and "were not found" in note)
            measurements["pdf"] = {
                "status": "NOT_AVAILABLE" if no_engine else "FAIL",
                "elapsed_seconds": round(elapsed, 6),
                "size_bytes": None,
                "source_size_bytes": tex_path.stat().st_size if tex_path.exists() else None,
                "finding_count": finding_count,
                "validation": note or "PDF compiler did not return an output file",
            }
    return measurements


def _distribution_contents(wheel: Path, source_dist: Path) -> dict[str, Any]:
    with zipfile.ZipFile(wheel) as archive:
        names = [name for name in archive.namelist() if not name.endswith("/")]
        metadata_name = next(name for name in names if name.endswith(".dist-info/METADATA"))
        metadata = archive.read(metadata_name).decode("utf-8")
    built_version = next(
        (
            line.partition(":")[2].strip()
            for line in metadata.splitlines()
            if line.startswith("Version:")
        ),
        None,
    )
    with tarfile.open(source_dist, "r:gz") as archive:
        source_members = archive.getmembers()
        metadata_member = next(
            member
            for member in source_members
            if member.name.endswith("/PKG-INFO") or member.name == "PKG-INFO"
        )
        metadata_file = archive.extractfile(metadata_member)
        if metadata_file is None:
            raise ProjectBenchmarkError("source distribution has no PKG-INFO metadata")
        source_metadata = metadata_file.read().decode("utf-8")
    sdist_version = next(
        (
            line.partition(":")[2].strip()
            for line in source_metadata.splitlines()
            if line.startswith("Version:")
        ),
        None,
    )
    return {
        "wheel_version": built_version,
        "sdist_version": sdist_version,
        "wheel_size_bytes": wheel.stat().st_size,
        "wheel_file_count": len(names),
        "wheel_sha256": _sha256_file(wheel),
        "sdist_size_bytes": source_dist.stat().st_size,
        "sdist_file_count": sum(member.isfile() for member in source_members),
        "sdist_sha256": _sha256_file(source_dist),
    }


def _venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _run_r_analysis(
    rscript: str | Path,
    r_project: Path,
    input_path: Path,
    output_dir: Path,
    *,
    timeout_seconds: int = 600,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            os.fspath(rscript),
            str((r_project / "analyze.R").resolve()),
            "--input",
            str(input_path.resolve()),
            "--output-dir",
            str(output_dir.resolve()),
        ],
        cwd=r_project.resolve(),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )


def _manifest_matches_engine(manifest_path: Path, engine_digest: str) -> bool:
    return _manifest_sha256(manifest_path.read_bytes()) == engine_digest


def _installed_smoke(wheel: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="fuse-project-install-") as temporary:
        root = Path(temporary)
        venv = root / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=120)
        python = _venv_python(venv)
        install = subprocess.run(
            [str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if install.returncode != 0:
            return {"status": "FAIL", "step": "wheel_install"}
        checks: dict[str, Any] = {}
        for name, arguments in (
            ("pip_check", ["-m", "pip", "check"]),
            ("version", ["-m", "vigil_fuse", "--version"]),
            ("help", ["-m", "vigil_fuse", "--help"]),
            ("doctor", ["-m", "vigil_fuse", "doctor"]),
        ):
            result = subprocess.run(
                [str(python), *arguments],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            checks[name] = "PASS" if result.returncode == 0 else "FAIL"
        source = root / "fixture"
        source_path = source / "src"
        source_path.mkdir(parents=True)
        (source_path / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
        output = root / "scan-output"
        from scripts.benchmark_repository_cohort import _scan_command

        command = _scan_command(
            source,
            "generic",
            {"id": "installed-smoke", "includes": ["**/*"]},
            output,
            python_executable=str(python),
        )
        scan_result = subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        report_path = output / "findings.json"
        scan_passed = scan_result.returncode == 0 and report_path.is_file()
        if scan_passed:
            report = _load_json(report_path, "installed-package core scan")
            scan_passed = report.get("summary", {}).get("analysis_performed") is True
        checks["core_scan"] = "PASS" if scan_passed else "FAIL"
        checks["status"] = "PASS" if all(value == "PASS" for value in checks.values()) else "FAIL"
        return checks


def _package_benchmark(
    fuse_version: str,
    *,
    artifact_file: Path | None = None,
    sdist_file: Path | None = None,
    artifact_source: str | None = None,
) -> dict[str, Any]:
    if artifact_file is not None or sdist_file is not None or artifact_source is not None:
        if artifact_file is None or sdist_file is None or artifact_source not in {"pypi", "github"}:
            raise ProjectBenchmarkError(
                "published packaging requires a wheel, source distribution, and artifact source"
            )
        contents = _distribution_contents(artifact_file, sdist_file)
        version_match = (
            contents["wheel_version"] == fuse_version and contents["sdist_version"] == fuse_version
        )
        install = _installed_smoke(artifact_file)
        host_platform = {"darwin": "macos"}.get(
            platform.system().casefold(), platform.system().casefold()
        )
        return {
            "status": "PASS" if install.get("status") == "PASS" and version_match else "FAIL",
            "version_match": version_match,
            "artifact_source": artifact_source,
            "build_status": "NOT_MEASURED",
            "build_seconds": None,
            "build_reason": "Published artifacts were measured directly; no source build was run.",
            "wheel": {
                "size_bytes": contents["wheel_size_bytes"],
                "package_file_count": contents["wheel_file_count"],
                "sha256": contents["wheel_sha256"],
                "version": contents["wheel_version"],
            },
            "sdist": {
                "size_bytes": contents["sdist_size_bytes"],
                "package_file_count": contents["sdist_file_count"],
                "sha256": contents["sdist_sha256"],
                "version": contents["sdist_version"],
            },
            "install_matrix": {
                host_platform: {
                    "tests": "NOT_RUN",
                    "wheel_install": install.get(
                        "wheel_install", install.get("status", "NOT_TESTED")
                    ),
                    "core_scan": install.get("core_scan", "NOT_TESTED"),
                    "doctor": install.get("doctor", "NOT_TESTED"),
                    "pip_check": install.get("pip_check", "NOT_TESTED"),
                }
            },
            "install_checks": install,
        }

    with tempfile.TemporaryDirectory(prefix="fuse-project-build-") as temporary:
        root = Path(temporary)
        output = root / "dist"
        output.mkdir()
        started = time.perf_counter()
        build_timeout_seconds = 900
        try:
            result = subprocess.run(
                [sys.executable, "-m", "build", "--outdir", str(output)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=build_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            host_platform = {"darwin": "macos"}.get(
                platform.system().casefold(), platform.system().casefold()
            )
            return {
                "status": "FAIL",
                "build_seconds": round(time.perf_counter() - started, 6),
                "reason": f"isolated package build exceeded {build_timeout_seconds}-second timeout",
                "build_timeout_seconds": build_timeout_seconds,
                "install_matrix": {
                    host_platform: {
                        "tests": "NOT_RUN",
                        "wheel_install": "NOT_TESTED",
                        "core_scan": "NOT_TESTED",
                        "doctor": "NOT_TESTED",
                    }
                },
            }
        elapsed = time.perf_counter() - started
        wheels = sorted(output.glob("*.whl"))
        sdists = sorted(output.glob("*.tar.gz"))
        if result.returncode != 0 or len(wheels) != 1 or len(sdists) != 1:
            host_platform = {"darwin": "macos"}.get(
                platform.system().casefold(), platform.system().casefold()
            )
            return {
                "status": "FAIL",
                "build_seconds": round(elapsed, 6),
                "reason": "wheel and source distribution build did not produce one of each",
                "install_matrix": {
                    host_platform: {
                        "tests": "NOT_RUN",
                        "wheel_install": "NOT_TESTED",
                        "core_scan": "NOT_TESTED",
                        "doctor": "NOT_TESTED",
                    }
                },
            }
        contents = _distribution_contents(wheels[0], sdists[0])
        install = _installed_smoke(wheels[0])
        version_match = (
            contents["wheel_version"] == fuse_version and contents["sdist_version"] == fuse_version
        )
        return {
            "status": "PASS" if install.get("status") == "PASS" and version_match else "FAIL",
            "version_match": version_match,
            "build_seconds": round(elapsed, 6),
            "wheel": {
                "size_bytes": contents["wheel_size_bytes"],
                "package_file_count": contents["wheel_file_count"],
                "sha256": contents["wheel_sha256"],
                "version": contents["wheel_version"],
            },
            "sdist": {
                "size_bytes": contents["sdist_size_bytes"],
                "package_file_count": contents["sdist_file_count"],
                "sha256": contents["sdist_sha256"],
                "version": contents["sdist_version"],
            },
            "install_matrix": {
                {"darwin": "macos"}.get(
                    platform.system().casefold(), platform.system().casefold()
                ): {
                    "tests": "NOT_RUN",
                    "wheel_install": install.get("status", "NOT_TESTED"),
                    "core_scan": install.get("core_scan", "NOT_TESTED"),
                    "doctor": install.get("doctor", "NOT_TESTED"),
                    "pip_check": install.get("pip_check", "NOT_TESTED"),
                }
            },
            "install_checks": install,
        }


def _baseline_artifact_provenance(
    python_executable: Path,
    artifact_file: Path,
    *,
    expected_version: str,
    artifact_source: str,
) -> dict[str, Any]:
    artifact_file = artifact_file.resolve()
    if not artifact_file.is_file() or artifact_file.suffix != ".whl":
        raise ProjectBenchmarkError("baseline release artifact must be an existing wheel")
    try:
        with zipfile.ZipFile(artifact_file) as archive:
            metadata_name = next(
                name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
            )
            metadata = archive.read(metadata_name).decode("utf-8")
    except (OSError, StopIteration, zipfile.BadZipFile, UnicodeDecodeError) as error:
        raise ProjectBenchmarkError("baseline wheel has invalid package metadata") from error
    fields = {
        line.partition(":")[0].strip().casefold(): line.partition(":")[2].strip()
        for line in metadata.splitlines()
        if ":" in line
    }
    if (
        fields.get("name", "").replace("-", "_").casefold() != "vigil_fuse"
        or fields.get("version") != expected_version
    ):
        raise ProjectBenchmarkError("baseline wheel metadata does not match the requested version")
    script = (
        "import importlib.metadata as m,json; "
        "d=m.distribution('vigil-fuse'); "
        "print(json.dumps({'version':d.version,'direct_url':d.read_text('direct_url.json')}))"
    )
    try:
        completed = subprocess.run(
            [str(python_executable), "-c", script],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=True,
        )
        installed = json.loads(completed.stdout)
        direct_url = json.loads(installed["direct_url"])
    except (
        OSError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        KeyError,
        json.JSONDecodeError,
    ) as error:
        raise ProjectBenchmarkError(
            "baseline installed wheel provenance could not be verified"
        ) from error
    archive_info = direct_url.get("archive_info", {})
    hashes = archive_info.get("hashes", {})
    installed_sha256 = hashes.get("sha256") if isinstance(hashes, dict) else None
    if installed_sha256 is None:
        legacy_hash = archive_info.get("hash")
        installed_sha256 = (
            legacy_hash.partition("=")[2]
            if isinstance(legacy_hash, str) and legacy_hash.startswith("sha256=")
            else None
        )
    artifact_sha256 = _sha256_file(artifact_file)
    if installed.get("version") != expected_version or installed_sha256 != artifact_sha256:
        raise ProjectBenchmarkError(
            "baseline interpreter is not running the supplied exact release wheel"
        )
    if artifact_source not in {"pypi", "github"}:
        raise ProjectBenchmarkError("baseline artifact source must be pypi or github")
    source_url = (
        f"https://pypi.org/project/vigil-fuse/{quote(expected_version, safe='')}/"
        if artifact_source == "pypi"
        else "https://github.com/VIGIL-IoT/VIGIL-FUSE/releases"
    )
    return {
        "version": expected_version,
        "source": artifact_source,
        "source_url": source_url,
        "file_name": artifact_file.name,
        "size_bytes": artifact_file.stat().st_size,
        "sha256": artifact_sha256,
    }


def _release_comparison(
    candidate_engine: dict[str, Any],
    baseline_engine: dict[str, Any] | None,
    baseline_artifact: dict[str, Any] | None,
) -> dict[str, Any]:
    candidate_version = candidate_engine["tool"]["version"]
    required = {
        "baseline_version": "0.6.0",
        "candidate_version": candidate_version,
        "same_machine_python_repository_commit_configuration": True,
        "optional_tools_disabled": True,
        "measurement": "per-scope median wall time; candidate speedup = baseline / candidate",
    }
    if baseline_engine is None or baseline_artifact is None:
        return {
            "status": "NOT_MEASURED",
            "reason": "No exact 0.6.0 wheel run was supplied for the pinned corpus.",
            "required_comparison": required,
            "scopes": [],
            "comparable_scope_count": 0,
            "baseline_artifact": baseline_artifact,
            "aggregate": None,
            "limitations": ["No cross-release performance claim is available."],
        }

    if (
        candidate_engine["environment"]["python_version"]
        != baseline_engine["environment"]["python_version"]
    ):
        raise ProjectBenchmarkError("release comparison Python versions do not match exactly")
    if (
        candidate_engine["environment"]["operating_system"]
        != baseline_engine["environment"]["operating_system"]
    ):
        raise ProjectBenchmarkError("release comparison operating systems do not match")
    baseline_by_key = {
        (item["repository_id"], item["scan_id"]): item for item in baseline_engine["scopes"]
    }
    comparisons: list[dict[str, Any]] = []
    candidate_time_total = 0.0
    baseline_time_total = 0.0
    speedups: list[float] = []
    for candidate in candidate_engine["scopes"]:
        key = (candidate["repository_id"], candidate["scan_id"])
        baseline = baseline_by_key.get(key)
        if baseline is None:
            raise ProjectBenchmarkError("release comparison scope sets do not match")
        input_parity = all(
            candidate[field] == baseline[field]
            for field in (
                "repository_commit",
                "files_scanned",
                "source_bytes_read",
                "files_skipped",
                "files_skipped_by_reason",
            )
        )
        candidate_seconds = candidate["wall_time_seconds"]["median"]
        baseline_seconds = baseline["wall_time_seconds"]["median"]
        comparable = input_parity
        ratio = (
            baseline_seconds / candidate_seconds if comparable and candidate_seconds > 0 else None
        )
        comparisons.append(
            {
                "repository_id": key[0],
                "scan_id": key[1],
                "comparable": comparable,
                "candidate_median_seconds": candidate_seconds,
                "baseline_median_seconds": baseline_seconds,
                "candidate_files_scanned": candidate["files_scanned"],
                "baseline_files_scanned": baseline["files_scanned"],
                "candidate_source_bytes_read": candidate["source_bytes_read"],
                "baseline_source_bytes_read": baseline["source_bytes_read"],
                "candidate_coverage_status": candidate["native_analysis_status"],
                "baseline_coverage_status": baseline["native_analysis_status"],
                "speedup_baseline_over_candidate": round(ratio, 6) if ratio is not None else None,
                "candidate_samples_seconds": candidate["wall_time_seconds"]["samples"],
                "baseline_samples_seconds": baseline["wall_time_seconds"]["samples"],
            }
        )
        if ratio is not None:
            candidate_time_total += candidate_seconds
            baseline_time_total += baseline_seconds
            speedups.append(ratio)

    count = len(speedups)
    aggregate = None
    if count:
        aggregate = {
            "comparable_scopes": count,
            "candidate_summed_median_seconds": round(candidate_time_total, 6),
            "baseline_summed_median_seconds": round(baseline_time_total, 6),
            "speedup_baseline_over_candidate": round(baseline_time_total / candidate_time_total, 6),
            "median_per_scope_speedup": round(statistics.median(speedups), 6),
            "minimum_per_scope_speedup": round(min(speedups), 6),
            "maximum_per_scope_speedup": round(max(speedups), 6),
        }
    return {
        "status": "MEASURED" if count else "NOT_MEASURED",
        "reason": (
            "Both installed wheels ran on the same host, Python version, pinned source commits, "
            "scan patterns, and offline core-only configuration. Only scopes with identical "
            "selected file counts, byte counts, and skip counts are compared."
            if count
            else "No scope had identical measured input coverage across both releases."
        ),
        "required_comparison": required,
        "baseline_artifact": baseline_artifact,
        "comparable_scope_count": count,
        "scopes": comparisons,
        "aggregate": aggregate,
        "limitations": [
            "A single Windows host and one Python build do not establish cross-platform performance.",
            "The purposive repository cohort does not represent all FUSE workloads.",
            "Timing ratios describe engine runtime only and do not compare security quality.",
        ],
    }


def _python_version(python_executable: Path) -> str:
    try:
        completed = subprocess.run(
            [str(python_executable), "-c", "import platform; print(platform.python_version())"],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise ProjectBenchmarkError("could not read the baseline Python version") from error
    version = completed.stdout.strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ProjectBenchmarkError("baseline Python returned an invalid version")
    return version


def _machine_metadata() -> dict[str, Any]:
    try:
        import psutil

        physical_cpu_count = psutil.cpu_count(logical=False)
        memory_bytes = psutil.virtual_memory().total
    except (ImportError, OSError):
        physical_cpu_count = None
        memory_bytes = None
    return {
        "operating_system": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "processor": platform.processor() or "unreported",
        "logical_cpu_count": os.cpu_count(),
        "physical_cpu_count": physical_cpu_count,
        "memory_bytes": memory_bytes,
        "python_version": platform.python_version(),
    }


def _installed_cli_script() -> Path | None:
    candidates = (
        Path(sys.prefix) / "Scripts" / "vigil-fuse.exe",
        Path(sys.prefix) / "Scripts" / "vigil-fuse-script.py",
        Path(sys.prefix) / "bin" / "vigil-fuse",
    )
    return next((path for path in candidates if path.is_file()), None)


def _measure_cli_startup(
    script: Path, arguments: tuple[str, ...], fuse_version: str
) -> dict[str, Any]:
    command = [str(script), *arguments]
    warmups = 1
    repetitions = 5
    samples: list[float] = []
    return_codes: list[int] = []
    output_valid: list[bool] = []
    for index in range(warmups + repetitions):
        started = time.perf_counter()
        try:
            completed = subprocess.run(
                command,
                cwd=tempfile.gettempdir(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {
                "status": "FAIL",
                "command": "vigil-fuse " + " ".join(arguments),
                "measurement": "process start to exit wall time",
                "warmups": warmups,
                "measured_repetitions": repetitions,
                "samples_seconds": samples,
                "reason": "The installed CLI did not finish every bounded startup probe.",
            }
        elapsed = time.perf_counter() - started
        transcript = completed.stdout + completed.stderr
        valid = (
            f"FUSE {fuse_version}" in transcript
            if arguments == ("--version",)
            else "usage:" in transcript.casefold()
        )
        return_codes.append(completed.returncode)
        output_valid.append(valid)
        if index >= warmups:
            samples.append(round(elapsed, 6))

    median = statistics.median(samples)
    return {
        "status": "PASS"
        if all(code == 0 for code in return_codes) and all(output_valid)
        else "FAIL",
        "command": "vigil-fuse " + " ".join(arguments),
        "measurement": "process start to exit wall time",
        "warmups": warmups,
        "measured_repetitions": repetitions,
        "samples_seconds": samples,
        "median_seconds": round(median, 6),
        "minimum_seconds": min(samples),
        "maximum_seconds": max(samples),
        "median_absolute_deviation_seconds": round(
            statistics.median(abs(sample - median) for sample in samples), 6
        ),
        "return_codes": return_codes,
        "output_valid": output_valid,
    }


def _startup_overhead(fuse_version: str) -> dict[str, Any]:
    script = _installed_cli_script()
    if script is None:
        return {
            "status": "NOT_TESTED",
            "reason": "The installed wheel has no discoverable vigil-fuse console script.",
            "commands": [],
        }
    commands = [
        _measure_cli_startup(script, arguments, fuse_version)
        for arguments in (("--version",), ("--help",))
    ]
    return {
        "status": "PASS" if all(item["status"] == "PASS" for item in commands) else "FAIL",
        "reason": (
            "One warmup and five measured direct console-script launches per command. "
            "Wall time includes process creation, import, and output handling."
        ),
        "commands": commands,
    }


def _combine_check_status(current: str, observed: str) -> str:
    if "FAIL" in {current, observed}:
        return "FAIL"
    if "PASS" in {current, observed}:
        return "PASS"
    return "NOT_TESTED"


def _platform_results(
    local_install_matrix: dict[str, Any],
    evidence_path: Path | None,
    *,
    measured_source_tree_oid: str | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    platforms = ("windows", "linux", "macos")
    fields = ("tests", "wheel_install", "core_scan", "doctor", "pip_check")
    rows = {name: {field: "NOT_TESTED" for field in fields} for name in platforms}
    aliases = {"darwin": "macos"}
    for raw_name, local_row in local_install_matrix.items():
        name = aliases.get(raw_name.casefold(), raw_name.casefold())
        if name not in rows:
            continue
        for field in fields:
            rows[name][field] = _combine_check_status(
                rows[name][field], local_row.get(field, "NOT_TESTED")
            )

    hosted: dict[str, Any] = {
        "schema_version": "fuse_project_benchmark_platform_evidence_v1",
        "source_commit": None,
        "source_tree_oid": None,
        "workflow_run_url": None,
        "checked_at_utc": None,
        "checks": [],
    }
    if evidence_path is None:
        return rows, hosted

    source = _load_json(evidence_path, "hosted platform evidence")
    if source.get("schema_version") != hosted["schema_version"]:
        raise ProjectBenchmarkError("hosted platform evidence schema version is invalid")
    source_commit = source.get("source_commit")
    source_tree_oid = source.get("source_tree_oid")
    run_url = source.get("workflow_run_url")
    checked_at = source.get("checked_at_utc")
    checks = source.get("checks")
    if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ProjectBenchmarkError("hosted platform evidence has no full source commit")
    if not isinstance(source_tree_oid, str) or not re.fullmatch(r"[0-9a-f]{40}", source_tree_oid):
        raise ProjectBenchmarkError("hosted platform evidence has no source tree ID")
    if measured_source_tree_oid is None or source_tree_oid != measured_source_tree_oid:
        raise ProjectBenchmarkError(
            "hosted platform evidence does not match the measured FUSE source tree"
        )
    try:
        commit_tree_oid = _git_output("rev-parse", f"{source_commit}:src")
    except (OSError, subprocess.CalledProcessError) as error:
        raise ProjectBenchmarkError(
            "hosted platform source commit is unavailable locally"
        ) from error
    if commit_tree_oid != source_tree_oid:
        raise ProjectBenchmarkError(
            "hosted platform source commit has a different FUSE source tree"
        )
    run_match = re.fullmatch(
        r"https://github\.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/(\d+)",
        run_url if isinstance(run_url, str) else "",
    )
    if run_match is None:
        raise ProjectBenchmarkError("hosted platform evidence run URL is invalid")
    try:
        checked_datetime = datetime.fromisoformat(str(checked_at).replace("Z", "+00:00"))
    except ValueError as error:
        raise ProjectBenchmarkError("hosted platform evidence timestamp is invalid") from error
    if checked_datetime.tzinfo is None:
        raise ProjectBenchmarkError("hosted platform evidence timestamp must include a timezone")
    if not isinstance(checks, list) or not checks:
        raise ProjectBenchmarkError("hosted platform evidence has no completed checks")

    normalized_checks: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    os_names = {"windows": "windows-latest", "linux": "ubuntu-latest", "macos": "macos-latest"}
    for item in checks:
        if not isinstance(item, dict):
            raise ProjectBenchmarkError("hosted platform evidence contains an invalid check")
        check_platform = item.get("platform")
        version = item.get("python_version")
        kind = item.get("kind")
        status = item.get("status")
        job_name = item.get("job_name")
        check_url = item.get("url")
        if (
            not isinstance(check_platform, str)
            or check_platform not in platforms
            or not isinstance(version, str)
            or version not in {"3.11", "3.12", "3.13", "3.14"}
        ):
            raise ProjectBenchmarkError(
                "hosted platform evidence has an unsupported OS or Python version"
            )
        if kind not in {"tests", "wheel_smoke"} or status not in {"PASS", "FAIL"}:
            raise ProjectBenchmarkError("hosted platform evidence check kind or status is invalid")
        if (
            not isinstance(job_name, str)
            or os_names[check_platform] not in job_name
            or f"Python {version}" not in job_name
        ):
            raise ProjectBenchmarkError(
                "hosted platform evidence job name does not match its matrix row"
            )
        expected_prefix = "Tests on " if kind == "tests" else "Wheel install on "
        if not job_name.startswith(expected_prefix):
            raise ProjectBenchmarkError(
                "hosted platform evidence job name does not match its check kind"
            )
        if not isinstance(check_url, str):
            raise ProjectBenchmarkError("hosted platform check URL is invalid")
        job_match = re.fullmatch(
            r"https://github\.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/(\d+)/job/\d+",
            check_url,
        )
        if job_match is None or job_match.group(1) != run_match.group(1):
            raise ProjectBenchmarkError(
                "hosted platform check URL is outside its recorded workflow run"
            )
        key = (check_platform, version, kind)
        if key in seen:
            raise ProjectBenchmarkError("hosted platform evidence repeats a matrix check")
        seen.add(key)
        normalized_checks.append(
            {
                "platform": check_platform,
                "python_version": version,
                "kind": kind,
                "status": status,
                "job_name": job_name,
                "url": check_url,
            }
        )
        covered_fields = ("tests",) if kind == "tests" else fields
        for field in covered_fields:
            rows[check_platform][field] = _combine_check_status(rows[check_platform][field], status)

    normalized_checks.sort(
        key=lambda item: (item["platform"], item["python_version"], item["kind"])
    )
    hosted.update(
        {
            "source_commit": source_commit,
            "source_tree_oid": source_tree_oid,
            "workflow_run_url": run_url,
            "checked_at_utc": checked_datetime.astimezone(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "checks": normalized_checks,
        }
    )
    return rows, hosted


def run_project_benchmark(
    *,
    manifest_path: Path = DEFAULT_MANIFEST,
    checkouts_root: Path = DEFAULT_CHECKOUTS,
    output_dir: Path = DEFAULT_OUTPUT,
    warmups: int = 1,
    repetitions: int = 3,
    timeout_seconds: int = 900,
    sample_interval_ms: int = 20,
    rscript: str | Path | None = None,
    distribution_mode: str = "source_tree",
    artifact_file: Path | None = None,
    sdist_file: Path | None = None,
    artifact_source: str | None = None,
    hosted_platform_evidence: Path | None = None,
    baseline_python: Path | None = None,
    baseline_wheel: Path | None = None,
    baseline_artifact_source: str | None = None,
) -> dict[str, Any]:
    package = _load_fuse_distribution(distribution_mode)
    fuse_version = str(package.__version__)
    if distribution_mode == "installed":
        if artifact_file is None or sdist_file is None or artifact_source is None:
            raise ProjectBenchmarkError(
                "installed mode requires --artifact-file, --sdist-file, and --artifact-source"
            )
        release_artifact = _release_artifact_provenance(
            artifact_file,
            artifact_source=artifact_source,
            fuse_version=fuse_version,
        )
    else:
        if artifact_file is not None or sdist_file is not None or artifact_source is not None:
            raise ProjectBenchmarkError(
                "release artifact arguments are only valid with installed mode"
            )
        release_artifact = None

    baseline_engine: dict[str, Any] | None = None
    baseline_artifact: dict[str, Any] | None = None
    baseline_arguments = (baseline_python, baseline_wheel, baseline_artifact_source)
    if any(item is not None for item in baseline_arguments):
        if baseline_python is None or baseline_wheel is None or baseline_artifact_source is None:
            raise ProjectBenchmarkError(
                "release comparison requires --baseline-python, --baseline-wheel, and --baseline-artifact-source"
            )
        baseline_python = baseline_python.resolve()
        if not baseline_python.is_file():
            raise ProjectBenchmarkError("baseline Python executable does not exist")
        baseline_python_version = _python_version(baseline_python)
        candidate_python_version = platform.python_version()
        if baseline_python_version != candidate_python_version:
            raise ProjectBenchmarkError(
                "release comparison Python versions do not match exactly "
                f"(candidate {candidate_python_version}, baseline {baseline_python_version})"
            )
        baseline_artifact = _baseline_artifact_provenance(
            baseline_python,
            baseline_wheel,
            expected_version="0.6.0",
            artifact_source=baseline_artifact_source,
        )

    manifest_path = manifest_path.resolve()
    checkouts_root = checkouts_root.resolve()
    from vigil_fuse.path_safety import assert_no_path_aliases

    assert_no_path_aliases(output_dir, allow_missing=True)
    output_dir = output_dir.resolve()
    manifest = _load_json(manifest_path, "pinned repository manifest")
    _validate_project_corpus(manifest)
    repositories = manifest.get("repositories")
    if not isinstance(repositories, list) or not repositories:
        raise ProjectBenchmarkError("pinned repository manifest is empty")
    original_repositories = [dict(item) for item in repositories]
    with tempfile.TemporaryDirectory(prefix="fuse-project-reports-") as temporary:
        retained_root = Path(temporary) / "retained"
        engine = run_benchmark(
            manifest_path=manifest_path,
            checkouts_root=checkouts_root,
            warmups=warmups,
            repetitions=repetitions,
            timeout_seconds=timeout_seconds,
            sample_interval_ms=sample_interval_ms,
            report_root=retained_root,
            python_executable=sys.executable,
            use_installed_package=distribution_mode == "installed",
        )
        if (
            engine["tool"]["version"] != fuse_version
            or engine["tool"]["distribution_mode"] != distribution_mode
        ):
            raise ProjectBenchmarkError(
                "scan subprocess did not use the selected FUSE distribution"
            )
        determinism = _retained_scan_runs(
            retained_root, manifest, warmups=warmups, repetitions=repetitions
        )
        determinism["manifest_stable"] = _manifest_matches_engine(
            manifest_path, engine["cohort"]["manifest_sha256"]
        )
        determinism["finding_ids_stable"] = all(
            item["finding_ids_stable"] for item in determinism["scopes"]
        )
        determinism["coverage_stable"] = all(
            item["coverage_stable"] for item in determinism["scopes"]
        )
        determinism["normalized_report_stable"] = all(
            item["normalized_report_stable"] for item in determinism["scopes"]
        )
        determinism["status"] = (
            "PASS"
            if determinism["manifest_stable"]
            and determinism["finding_ids_stable"]
            and determinism["coverage_stable"]
            and determinism["normalized_report_stable"]
            else "FAIL"
        )

    if baseline_python is not None:
        baseline_engine = run_benchmark(
            manifest_path=manifest_path,
            checkouts_root=checkouts_root,
            warmups=warmups,
            repetitions=repetitions,
            timeout_seconds=timeout_seconds,
            sample_interval_ms=sample_interval_ms,
            python_executable=baseline_python,
            use_installed_package=True,
        )
        if (
            baseline_engine["tool"]["version"] != "0.6.0"
            or baseline_engine["tool"]["distribution_mode"] != "installed"
        ):
            raise ProjectBenchmarkError("baseline scan subprocess did not use installed FUSE 0.6.0")

    coverage = _controlled_coverage()
    package_path = Path(package.__file__).resolve()
    capability_coverage = _capability_coverage(package_path.parent / "support-matrix.json")
    source_identity = _fuse_source_identity(distribution_mode, fuse_version)
    source_sha = source_identity["fuse_sha"]
    formal = _formal_validation(source_sha)
    harness_revision = engine["source_revision"]
    rtl = _rtl_benchmark(source_sha)
    by_id = {item["id"]: item for item in original_repositories}
    for item in by_id.values():
        item["checkout"] = checkouts_root / item["id"]
    first_scope = engine["scopes"][0]
    repository = by_id[first_scope["repository_id"]]
    scan = next(item for item in repository["scans"] if item["id"] == first_scope["scan_id"])
    report_generation = _report_generation(repository, scan)
    packaging = (
        _package_benchmark(
            fuse_version,
            artifact_file=artifact_file,
            sdist_file=sdist_file,
            artifact_source=artifact_source,
        )
        if distribution_mode == "installed"
        else _package_benchmark(fuse_version)
    )
    active_validation = _active_validation_policy()
    startup_overhead = _startup_overhead(fuse_version)
    cross_platform, platform_evidence = _platform_results(
        packaging.get("install_matrix", {}),
        hosted_platform_evidence,
        measured_source_tree_oid=source_identity.get("fuse_source_tree_oid"),
    )
    cross_platform = {
        name: {
            key: value
            for key, value in row.items()
            if key in {"tests", "wheel_install", "core_scan", "doctor", "pip_check"}
        }
        for name, row in cross_platform.items()
    }

    scope_totals = {
        "repository_count": len({item["repository_id"] for item in engine["scopes"]}),
        "scope_count": len(engine["scopes"]),
        "files_scanned": sum(item["files_scanned"] for item in engine["scopes"]),
        "source_bytes_read": sum(item["source_bytes_read"] for item in engine["scopes"]),
    }
    report = {
        "schema_version": "fuse_project_benchmark_v2",
        "benchmark": {
            "id": BENCHMARK_ID,
            "method_version": METHOD_VERSION,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "fuse_version": fuse_version,
            "distribution_mode": distribution_mode,
            "release_artifact": release_artifact,
            **source_identity,
            "harness_sha": harness_revision.get("commit"),
            "harness_working_tree_dirty": harness_revision.get("working_tree_dirty"),
            "machine": _machine_metadata(),
            "method": {
                "warmups": warmups,
                "measured_repetitions": repetitions,
                "rss_sample_interval_ms": sample_interval_ms,
                "timeout_seconds": timeout_seconds,
                "network_enabled": False,
                "optional_external_analyzers_enabled": False,
                "distribution_mode": distribution_mode,
            },
            "corpus": {
                "schema_version": manifest.get("schema_version", "pinned_repository_manifest_v1"),
                "version": f"{manifest_path.name}@{engine['cohort']['manifest_sha256']}",
                "corpus_version": manifest.get("version"),
                "sha256": engine["cohort"]["manifest_sha256"],
                "selected_at_utc": manifest.get("selected_at_utc"),
                "selection_protocol": manifest.get("selection_protocol"),
                "repository_count": len(original_repositories),
                "repositories": [
                    {
                        "id": item["id"],
                        "name": item["name"],
                        "commit": item["commit"],
                        "purpose": "; ".join(item["checkout_scope"]),
                        "license_spdx": item["license_spdx"],
                        "license_path": item["license_path"],
                    }
                    for item in original_repositories
                ],
            },
        },
        "engine": {
            **scope_totals,
            "total_mebibytes": round(scope_totals["source_bytes_read"] / (1024 * 1024), 6),
            "aggregate_files_per_second_at_median": round(
                scope_totals["files_scanned"]
                / sum(item["wall_time_seconds"]["median"] for item in engine["scopes"]),
                3,
            ),
            "scopes": engine["scopes"],
            "limitations": engine["scope_limitations"],
        },
        "controlled_coverage": coverage,
        "capability_coverage": capability_coverage,
        "rtl": rtl,
        "formal": formal,
        "active_validation": active_validation,
        "startup_overhead": startup_overhead,
        "determinism": determinism,
        "report_generation": report_generation,
        "packaging": packaging,
        "cross_platform": cross_platform,
        "platform_evidence": platform_evidence,
        "release_comparison": _release_comparison(engine, baseline_engine, baseline_artifact),
    }
    report["analysis_summary"] = project_analysis_summary(report)
    validate_project_report(report)
    assert_no_path_aliases(output_dir, allow_missing=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "current.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    source_copy = output_dir / "controlled-coverage.json"
    shutil.copyfile(COVERAGE_PATH, source_copy)
    rscript_path: str | None = os.fspath(rscript) if rscript else shutil.which("Rscript")
    if rscript_path:
        r_project = ROOT / "research" / "R" / "project-benchmark"
        completed = _run_r_analysis(
            rscript_path,
            r_project,
            output_dir / "current.json",
            output_dir,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip()[-1200:]
            raise ProjectBenchmarkError(f"R analysis failed: {detail}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--checkouts", type=Path, default=DEFAULT_CHECKOUTS)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--timeout-seconds", type=int, default=900)
    parser.add_argument("--sample-interval-ms", type=int, default=20)
    parser.add_argument("--rscript", help="Rscript executable; auto-detected on PATH by default")
    parser.add_argument(
        "--distribution-mode",
        choices=("source_tree", "installed"),
        default="source_tree",
        help="measure this checkout's source tree or the current interpreter's installed FUSE",
    )
    parser.add_argument(
        "--artifact-file",
        type=Path,
        help="wheel installed into the current interpreter (required for installed mode)",
    )
    parser.add_argument(
        "--sdist-file",
        type=Path,
        help="published source distribution (required for complete installed-mode package metrics)",
    )
    parser.add_argument(
        "--artifact-source",
        choices=("pypi", "github"),
        help="where the installed release wheel was obtained",
    )
    parser.add_argument(
        "--hosted-platform-evidence",
        type=Path,
        help="completed GitHub Actions matrix evidence for the exact measured FUSE source tree",
    )
    parser.add_argument(
        "--baseline-python",
        type=Path,
        help="Python executable with the exact installed FUSE 0.6.0 wheel for a paired baseline",
    )
    parser.add_argument(
        "--baseline-wheel",
        type=Path,
        help="FUSE 0.6.0 wheel installed in --baseline-python",
    )
    parser.add_argument(
        "--baseline-artifact-source",
        choices=("pypi", "github"),
        help="source used for the installed 0.6.0 baseline wheel",
    )
    args = parser.parse_args(argv)
    try:
        report = run_project_benchmark(
            manifest_path=args.manifest,
            checkouts_root=args.checkouts,
            output_dir=args.output_dir,
            warmups=args.warmups,
            repetitions=args.repetitions,
            timeout_seconds=args.timeout_seconds,
            sample_interval_ms=args.sample_interval_ms,
            rscript=args.rscript,
            distribution_mode=args.distribution_mode,
            artifact_file=args.artifact_file,
            sdist_file=args.sdist_file,
            artifact_source=args.artifact_source,
            hosted_platform_evidence=args.hosted_platform_evidence,
            baseline_python=args.baseline_python,
            baseline_wheel=args.baseline_wheel,
            baseline_artifact_source=args.baseline_artifact_source,
        )
    except (
        OSError,
        ValueError,
        KeyError,
        ProjectBenchmarkError,
        RepositoryBenchmarkError,
    ) as error:
        print(f"project benchmark failed: {error}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "report": str(args.output_dir / "current.json"),
                "fuse_version": report["benchmark"]["fuse_version"],
                "fuse_sha": report["benchmark"]["fuse_sha"],
                "repositories": report["engine"]["repository_count"],
                "files": report["engine"]["files_scanned"],
                "bytes": report["engine"]["source_bytes_read"],
                "determinism": report["determinism"]["status"],
                "formal": report["formal"]["status"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
