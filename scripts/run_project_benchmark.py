"""Collect one reproducible, bounded benchmark of the FUSE project itself."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from vigil_fuse import __version__  # noqa: E402
from vigil_fuse.report_pdf import write_pdf_report  # noqa: E402
from vigil_fuse.reporting import to_json, to_text  # noqa: E402
from vigil_fuse.sarif import to_sarif  # noqa: E402

from scripts.benchmark_repository_cohort import (  # noqa: E402
    DEFAULT_CHECKOUTS,
    DEFAULT_MANIFEST,
    RepositoryBenchmarkError,
    _manifest_sha256,
    run_benchmark,
)
from scripts.compare_rtl_parsers import compare_corpus  # noqa: E402


SCHEMA_PATH = ROOT / "research" / "project-benchmark" / "project-benchmark.schema.json"
COVERAGE_PATH = ROOT / "reports" / "security-coverage" / "current.json"
RTL_CORPUS = ROOT / "tests" / "fixtures" / "rtl"
DEFAULT_OUTPUT = ROOT / "reports" / "project-benchmark"
METHOD_VERSION = "1.0.0"
BENCHMARK_ID = "fuse-project-engine"
VOLATILE_REPORT_KEYS = {"started_at", "completed_at"}


class ProjectBenchmarkError(RuntimeError):
    """Raised when a project benchmark cannot produce a valid evidence artifact."""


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


def _fuse_source_identity() -> dict[str, Any]:
    try:
        source_dirty = bool(
            _git_output("status", "--porcelain", "--untracked-files=all", "--", "src")
        )
        source_tree_oid = _git_output("rev-parse", "HEAD:src")
        source_commit = None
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
    coverage = report["controlled_coverage"]
    rtl = report["rtl"]
    return {
        "schema_version": "fuse_project_benchmark_analysis_v1",
        "benchmark_sha256": _sha256_bytes(_canonical_json(benchmark_payload).encode("utf-8")),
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
        },
        "controlled_coverage": {
            "case_count": coverage["case_count"],
            "supported_cases": coverage["supported_cases"],
            "partial_cases": coverage["partial_cases"],
            "expected_abstentions": coverage["expected_abstentions"],
            "unsupported_cases": coverage["unsupported_cases"],
            "expected_signal_matches": coverage["expected_signal_matches"],
            "expected_signal_match_eligible": coverage["expected_signal_match_eligible"],
        },
        "rtl": {
            "selected_files": rtl["selected_files"],
            "native_elapsed_ms": rtl["summary"]["native"]["elapsed_ms"],
            "antlr_elapsed_ms": rtl["summary"]["antlr"]["elapsed_ms"],
        },
        "formal_status": report["formal"]["status"],
        "release_comparison_status": report["release_comparison"]["status"],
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
    eligible = [
        item for item in raw_cases if item.get("expected_signal") in {"finding", "no_finding"}
    ]
    matches = sum(item.get("expected_signal") == item.get("observed_signal") for item in eligible)
    cases = [
        {
            "case_id": item["case_id"],
            "coverage_status": item["coverage_status"],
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
        "expected_signal_matches": matches,
        "expected_signal_match_eligible": len(eligible),
        "cases": cases,
        "interpretation": (
            "Controlled deterministic fixture outcomes describe exercised signals and abstentions; "
            "they are not vulnerability accuracy or field precision."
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


def _rtl_benchmark(source_sha: str | None) -> dict[str, Any]:
    if not RTL_CORPUS.is_dir():
        raise ProjectBenchmarkError("maintained RTL parser corpus is missing")
    result = compare_corpus(
        RTL_CORPUS, repository="VIGIL-FUSE/tests/fixtures/rtl", revision=source_sha
    )
    corpus_sha256 = _corpus_digest(RTL_CORPUS)
    return {
        **result,
        "corpus_version": f"tests/fixtures/rtl@{corpus_sha256}",
        "corpus_sha256": corpus_sha256,
    }


def _report_generation(repository: dict[str, Any], scan: dict[str, Any]) -> dict[str, Any]:
    from vigil_fuse.scanner import scan as scan_project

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
        names = archive.namelist()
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
        source_names = archive.getnames()
        metadata_member = next(
            name for name in source_names if name.endswith("/PKG-INFO") or name == "PKG-INFO"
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
        "sdist_file_count": len(source_names),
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


def _package_benchmark() -> dict[str, Any]:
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
            contents["wheel_version"] == __version__ and contents["sdist_version"] == __version__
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
                platform.system().casefold(): {
                    "tests": "NOT_RUN",
                    "wheel_install": install.get("status", "NOT_TESTED"),
                    "core_scan": install.get("core_scan", "NOT_TESTED"),
                    "doctor": install.get("doctor", "NOT_TESTED"),
                    "pip_check": install.get("pip_check", "NOT_TESTED"),
                }
            },
            "install_checks": install,
        }


def _machine_metadata() -> dict[str, Any]:
    return {
        "operating_system": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "processor": platform.processor() or "unreported",
        "logical_cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
    }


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
) -> dict[str, Any]:
    manifest_path = manifest_path.resolve()
    checkouts_root = checkouts_root.resolve()
    from vigil_fuse.path_safety import assert_no_path_aliases

    assert_no_path_aliases(output_dir, allow_missing=True)
    output_dir = output_dir.resolve()
    manifest = _load_json(manifest_path, "pinned repository manifest")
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
            use_installed_package=False,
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

    coverage = _controlled_coverage()
    source_identity = _fuse_source_identity()
    source_sha = source_identity["fuse_sha"]
    harness_revision = engine["source_revision"]
    rtl = _rtl_benchmark(source_sha)
    by_id = {item["id"]: item for item in original_repositories}
    for item in by_id.values():
        item["checkout"] = checkouts_root / item["id"]
    first_scope = engine["scopes"][0]
    repository = by_id[first_scope["repository_id"]]
    scan = next(item for item in repository["scans"] if item["id"] == first_scope["scan_id"])
    report_generation = _report_generation(repository, scan)
    packaging = _package_benchmark()
    not_tested_platform = {
        "tests": "NOT_TESTED",
        "wheel_install": "NOT_TESTED",
        "core_scan": "NOT_TESTED",
        "doctor": "NOT_TESTED",
    }
    host_platform = {"darwin": "macos"}.get(
        platform.system().casefold(), platform.system().casefold()
    )
    install_matrix = packaging.get("install_matrix", {})
    cross_platform = {
        name: dict(
            install_matrix.get(name, not_tested_platform)
            if name == host_platform
            else not_tested_platform
        )
        for name in ("windows", "linux", "macos")
    }

    scope_totals = {
        "repository_count": len({item["repository_id"] for item in engine["scopes"]}),
        "scope_count": len(engine["scopes"]),
        "files_scanned": sum(item["files_scanned"] for item in engine["scopes"]),
        "source_bytes_read": sum(item["source_bytes_read"] for item in engine["scopes"]),
    }
    report = {
        "schema_version": "fuse_project_benchmark_v1",
        "benchmark": {
            "id": BENCHMARK_ID,
            "method_version": METHOD_VERSION,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "fuse_version": engine["tool"]["version"],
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
            },
            "corpus": {
                "version": f"{manifest_path.name}@{engine['cohort']['manifest_sha256']}",
                "sha256": engine["cohort"]["manifest_sha256"],
                "repository_count": len(original_repositories),
                "repositories": [
                    {
                        "id": item["id"],
                        "name": item["name"],
                        "commit": item["commit"],
                    }
                    for item in original_repositories
                ],
            },
        },
        "engine": {
            **scope_totals,
            "total_mebibytes": round(scope_totals["source_bytes_read"] / (1024 * 1024), 6),
            "aggregate_files_per_second_at_median": project_analysis_summary(
                {
                    "engine": engine,
                    "controlled_coverage": coverage,
                    "rtl": rtl,
                    "formal": {"status": "NOT_MEASURED"},
                    "release_comparison": {"status": "NOT_MEASURED"},
                }
            )["engine"]["aggregate_files_per_second"],
            "scopes": engine["scopes"],
            "limitations": engine["scope_limitations"],
        },
        "controlled_coverage": coverage,
        "rtl": rtl,
        "formal": {
            "status": "NOT_MEASURED",
            "reason": "No tool-backed formal validation artifact was supplied to this benchmark run.",
        },
        "active_validation": {
            "status": "NOT_RUN",
            "network_enabled": False,
            "optional_validators_invoked": [],
            "policy_note": (
                "The repository benchmark used the existing no-network configuration and "
                "disabled optional external analyzers. Active validation behavior was not exercised."
            ),
        },
        "determinism": determinism,
        "report_generation": report_generation,
        "packaging": packaging,
        "cross_platform": cross_platform,
        "release_comparison": {
            "status": "NOT_MEASURED",
            "reason": (
                "No compatible 0.6.0 package run was included. Do not infer a cross-release result "
                "from measurements with different package or configuration states."
            ),
            "required_comparison": {
                "baseline_version": "0.6.0",
                "candidate_version": engine["tool"]["version"],
                "same_machine_python_repository_commit_configuration": True,
                "optional_tools_disabled": True,
            },
        },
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
    rscript_path = os.fspath(rscript) if rscript else shutil.which("Rscript")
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
