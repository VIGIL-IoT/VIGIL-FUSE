#!/usr/bin/env python3
"""Evaluate pinned RTL snapshots without downloading or executing project build scripts."""

from __future__ import annotations

import argparse
import contextlib
from functools import lru_cache
import hashlib
import io
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from vigil_fuse.analyzer_runtime import (
    AnalyzerOutputLimitError,
    resolve_host_executable,
    run_bounded_host_tool,
)
from vigil_fuse.cli import main as fuse_main
from vigil_fuse.formal_toolchain import formal_tool_environment
from vigil_fuse.formal_validation import (
    MAX_SOLVER_OUTPUT_BYTES,
    SMTProblem,
    SolverExecution,
    TransitionSystem,
    run_formal_solver,
    serialize_bounded_query,
)
from vigil_fuse.parsers.antlr.systemverilog.adapter import parse_systemverilog
from vigil_fuse.rtl_formal import lower_rtl_transition

CORPUS_ROOT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "formal_hardware"
REPOSITORY_ROOT = CORPUS_ROOT.parents[2]
MAX_MANIFEST_BYTES = 64 * 1024
MAX_FIXTURE_BYTES = 2 * 1024 * 1024
MAX_LICENSE_BYTES = 128 * 1024
FORMAL_BOUND = 4
FORMAL_TIMEOUT_SECONDS = 5
CORPUS_PARSE_TIMEOUT_SECONDS = 30
_NONDETERMINISTIC_FIELDS = frozenset(
    {
        "elapsed_seconds",
        "runtime_ms",
        "runtime_seconds",
        "model_generation_seconds",
        "parse_seconds",
        "rtl_parse_seconds",
        "version_probe_seconds",
        "started_at",
        "finished_at",
    }
)
_COMMENTS_AND_STRINGS = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*.*?\*/', re.DOTALL)
_STATUS_LINE = re.compile(r"^(sat|unsat|unknown)$", re.IGNORECASE)


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _stable_projection(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _stable_projection(item)
            for key, item in value.items()
            if key not in _NONDETERMINISTIC_FIELDS and key != "stable_digest"
        }
    if isinstance(value, list):
        return [_stable_projection(item) for item in value]
    return value


def stable_digest(report: dict[str, Any]) -> str:
    """Fingerprint all report fields except explicitly volatile runtime metadata."""
    return hashlib.sha256(_canonical_json(_stable_projection(report))).hexdigest()


def _git_blob_sha1(data: bytes) -> str:
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {len(data)}\0".encode("ascii"))
    digest.update(data)
    return digest.hexdigest()


def _safe_file(root: Path, relative: str, *, maximum_bytes: int) -> tuple[Path, bytes]:
    if not isinstance(relative, str) or not relative or "\x00" in relative:
        raise ValueError("Corpus path is invalid")
    candidate = root / relative
    if candidate.is_symlink():
        raise ValueError(f"Corpus path must not be a symlink: {relative}")
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(root.resolve(strict=True))
    except ValueError as error:
        raise ValueError(f"Corpus path escapes its root: {relative}") from error
    if not resolved.is_file():
        raise ValueError(f"Corpus path is not a regular file: {relative}")
    with resolved.open("rb") as source:
        data = source.read(maximum_bytes + 1)
    if len(data) > maximum_bytes:
        raise ValueError(f"Corpus file exceeds the {maximum_bytes}-byte limit: {relative}")
    return resolved, data


def _load_manifest() -> dict[str, Any]:
    _, data = _safe_file(
        REPOSITORY_ROOT,
        str(CORPUS_ROOT.relative_to(REPOSITORY_ROOT) / "corpus.json"),
        maximum_bytes=MAX_MANIFEST_BYTES,
    )
    value = json.loads(data.decode("utf-8", errors="strict"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("Formal hardware corpus manifest has an unsupported schema")
    if not isinstance(value.get("cases"), list) or not isinstance(
        value.get("formal_fixtures"), list
    ):
        raise ValueError("Formal hardware corpus manifest is incomplete")
    if len(value["cases"]) > 32 or len(value["formal_fixtures"]) > 32:
        raise ValueError("Formal hardware corpus manifest exceeds its row limit")
    return value


def _assertion_inventory(source: str) -> dict[str, int | str]:
    code = _COMMENTS_AND_STRINGS.sub(" ", source)
    return {
        "method": "lexical keyword and macro counts after comment/string removal",
        "assert_keywords": len(re.findall(r"(?<!`)\bassert\b", code, re.IGNORECASE)),
        "assume_keywords": len(re.findall(r"(?<!`)\bassume\b", code, re.IGNORECASE)),
        "cover_keywords": len(re.findall(r"(?<!`)\bcover\b", code, re.IGNORECASE)),
        "assert_macros": len(re.findall(r"`ASSERT(?:_[A-Za-z0-9_]+)?\b", code)),
        "assume_macros": len(re.findall(r"`ASSUME(?:_[A-Za-z0-9_]+)?\b", code)),
        "cover_macros": len(re.findall(r"`COVER(?:_[A-Za-z0-9_]+)?\b", code)),
    }


@lru_cache(maxsize=1)
def _warm_systemverilog_parser() -> None:
    """Load the generated ANTLR runtime before timing the pinned source files."""
    warmup_source = "module fuse_formal_corpus_warmup; endmodule\n"
    for attempt in range(2):
        result = parse_systemverilog(
            warmup_source,
            "fuse_formal_corpus_warmup.sv",
            deadline=time.monotonic() + 8,
        )
        if result.status == "full" and result.value is not None:
            return
        if attempt == 0 and any(item.reason == "resource-limit" for item in result.diagnostics):
            continue
        raise RuntimeError("ANTLR parser warm-up did not complete")


def _parse_row(case: dict[str, Any]) -> dict[str, Any]:
    _warm_systemverilog_parser()
    source_path, source_bytes = _safe_file(
        CORPUS_ROOT, case["snapshot"], maximum_bytes=MAX_FIXTURE_BYTES
    )
    license_path, license_bytes = _safe_file(
        CORPUS_ROOT, case["license_path"], maximum_bytes=MAX_LICENSE_BYTES
    )
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    blob_sha1 = _git_blob_sha1(source_bytes)
    if blob_sha1 != case["git_blob_sha1"]:
        raise ValueError(f"Pinned source blob changed for {case['id']}")
    source = source_bytes.decode("utf-8", errors="strict")
    started = time.perf_counter()
    try:
        parsed = parse_systemverilog(
            source,
            case["source_path"],
            deadline=time.monotonic() + CORPUS_PARSE_TIMEOUT_SECONDS,
            per_file_timeout_seconds=CORPUS_PARSE_TIMEOUT_SECONDS,
        )
        parse_result: dict[str, Any] = {
            "status": parsed.status,
            "parser": parsed.parser,
            "unit_count": len(parsed.value.units) if parsed.value is not None else 0,
            "unit_names": (
                [unit.name for unit in parsed.value.units[:32]] if parsed.value is not None else []
            ),
            "directive_count": (len(parsed.value.directives) if parsed.value is not None else 0),
            "diagnostics": [
                {"reason": item.reason, "message": item.message[:240]}
                for item in parsed.diagnostics[:8]
            ],
        }
    except (OSError, RuntimeError, ValueError, UnicodeError) as error:
        parse_result = {
            "status": "ERROR",
            "parser": "antlr-systemverilog-4.13.2",
            "unit_count": 0,
            "unit_names": [],
            "directive_count": 0,
            "diagnostics": [{"reason": "parser-error", "message": str(error)[:240]}],
        }
    return {
        "id": case["id"],
        "category": case["category"],
        "repository": case["repository"],
        "revision": case["revision"],
        "source_path": case["source_path"],
        "snapshot": case["snapshot"],
        "source_bytes": len(source_bytes),
        "source_sha256": source_sha256,
        "git_blob_sha1": blob_sha1,
        "license_spdx": case["license_spdx"],
        "license_snapshot": str(license_path.relative_to(CORPUS_ROOT)),
        "license_sha256": hashlib.sha256(license_bytes).hexdigest(),
        "assertion_inventory": _assertion_inventory(source),
        "parse": parse_result,
        "formal_validation": {
            "status": "NOT_RUN",
            "reason": "A successful parse does not imply a bound or security property was proven.",
        },
        "scope": case["expected_formal_scope"],
        "parse_seconds": round(time.perf_counter() - started, 6),
    }


def _solver_run_summary(value: dict[str, Any]) -> dict[str, Any]:
    keys = ("backend", "status", "version", "problem_sha256", "diagnostic_code")
    return {key: value.get(key) for key in keys}


def _sby_run_summaries(report: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for artifact in report.get("symbiyosys", []):
        if not isinstance(artifact, dict):
            continue
        for run in artifact.get("backend_runs", []):
            if isinstance(run, dict):
                rows.append(
                    {
                        "backend": run.get("backend"),
                        "backend_version": run.get("backend_version"),
                        "solver": run.get("solver"),
                        "yosys_version": run.get("yosys_version"),
                        "bound": run.get("bound"),
                        "model_fingerprint": run.get("model_fingerprint"),
                        "native_status": run.get("native_status"),
                        "outcome": run.get("outcome"),
                        "diagnostic_code": run.get("diagnostic_code"),
                        "elapsed_seconds": (
                            float(run["runtime_ms"]) / 1000
                            if isinstance(run.get("runtime_ms"), (int, float))
                            else None
                        ),
                    }
                )
    return rows


def _run_formal_fixture(case: dict[str, Any], toolchain_root: Path) -> dict[str, Any]:
    source = (REPOSITORY_ROOT / case["path"]).resolve(strict=True)
    try:
        source.relative_to(REPOSITORY_ROOT.resolve(strict=True))
    except ValueError as error:
        raise ValueError(f"Formal fixture path escapes repository: {case['path']}") from error
    with tempfile.TemporaryDirectory(prefix="fuse-formal-corpus-") as temporary:
        output_path = Path(temporary) / "formal-report.json"
        argv = [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--request",
            "debug_req",
            "--bound",
            str(FORMAL_BOUND),
            "--timeout",
            str(FORMAL_TIMEOUT_SECONDS),
            "--backend",
            "both",
            "--solver",
            "both",
            "--toolchain-root",
            str(toolchain_root),
            "--output",
            str(output_path),
        ]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = fuse_main(argv, _show_banner=False)
        if not output_path.is_file():
            return {
                "id": case["id"],
                "path": case["path"],
                "exit_code": exit_code,
                "status": "ERROR",
                "comparison": "INCONCLUSIVE",
                "expected_custom_status": case["expected_custom_status"],
                "expected_comparison": case["expected_comparison"],
                "expectation_match": False,
                "diagnostic": "formal CLI did not write a validation report",
            }
        report = json.loads(output_path.read_text(encoding="utf-8"))
    custom = report.get("custom_smt", {})
    if not isinstance(custom, dict):
        custom = {}
    custom_runs = custom.get("solver_runs", [])
    if not isinstance(custom_runs, list):
        custom_runs = []
    source = custom.get("source", {})
    if not isinstance(source, dict):
        source = {}
    row = {
        "id": case["id"],
        "path": case["path"],
        "source_sha256": source.get("sha256"),
        "exit_code": exit_code,
        "status": report.get("status", "INCONCLUSIVE"),
        "comparison": report.get("comparison", "INCONCLUSIVE"),
        "custom_smt": {
            "status": custom.get("status", "UNSUPPORTED"),
            "diagnostic_code": custom.get("diagnostic_code"),
            "problem_sha256": custom.get("problem_sha256"),
            "assumptions": custom.get("assumptions", []),
            "solver_runs": [
                _solver_run_summary(run) for run in custom_runs if isinstance(run, dict)
            ],
        },
        "symbiyosys": _sby_run_summaries(report),
        "expected_custom_status": case["expected_custom_status"],
        "expected_comparison": case["expected_comparison"],
        "expectation_match": (
            custom.get("status") == case["expected_custom_status"]
            and report.get("comparison") == case["expected_comparison"]
        ),
    }
    return row


def _build_problem(
    source_path: Path,
    *,
    target: str = "debug_enable",
    guard: str = "auth_ok",
    timings: dict[str, float] | None = None,
) -> tuple[TransitionSystem, SMTProblem]:
    source = source_path.read_text(encoding="utf-8")
    parse_started = time.perf_counter()
    parsed = parse_systemverilog(
        source,
        source_path.name,
        deadline=time.monotonic() + 8,
    )
    parse_seconds = time.perf_counter() - parse_started
    if parsed.status != "full" or parsed.value is None or parsed.value.directives:
        raise ValueError(f"RTL parse is incomplete for differential instance: {source_path.name}")
    modules = [unit for unit in parsed.value.units if unit.kind == "module"]
    if len(modules) != 1:
        raise ValueError(f"Differential fixture must contain one module: {source_path.name}")
    generation_started = time.perf_counter()
    model = lower_rtl_transition(modules[0], target_signal=target, guard_signal=guard)
    problem = serialize_bounded_query(model, bound=FORMAL_BOUND)
    if timings is not None:
        timings["parse_seconds"] = parse_seconds
        timings["model_generation_seconds"] = time.perf_counter() - generation_started
    return model, problem


def _status_from_output(stdout: str, return_code: int) -> str:
    if return_code != 0:
        return "ERROR"
    statuses = [
        match.group(1).upper()
        for line in stdout.splitlines()
        if (match := _STATUS_LINE.fullmatch(line.strip())) is not None
    ]
    return statuses[0] if len(statuses) == 1 else "ERROR"


def _run_bitwuzla(
    problem: SMTProblem, *, toolchain_root: Path, target: Path, timeout_seconds: int = 5
) -> dict[str, Any]:
    search_path = str(toolchain_root.expanduser().resolve(strict=True) / "bin")
    executable = resolve_host_executable("bitwuzla", search_path=search_path, target=target)
    if executable is None:
        return {"backend": "bitwuzla", "status": "UNSUPPORTED", "version": None}
    environment = formal_tool_environment(
        (executable,), toolchain_root=toolchain_root, target=target
    )
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="fuse-bitwuzla-corpus-") as temporary:
        query_path = Path(temporary) / "problem.smt2"
        query_path.write_text(problem.smt2, encoding="utf-8", newline="\n")
        try:
            completed = run_bounded_host_tool(
                [executable, str(query_path)],
                timeout=timeout_seconds,
                output_limit_bytes=MAX_SOLVER_OUTPUT_BYTES,
                environment_overrides=environment,
            )
            solver_elapsed_seconds = time.perf_counter() - started
            version_started = time.perf_counter()
            version_process = run_bounded_host_tool(
                [executable, "--version"],
                timeout=timeout_seconds,
                output_limit_bytes=2048,
                environment_overrides=environment,
            )
        except (
            OSError,
            RuntimeError,
            subprocess.TimeoutExpired,
            AnalyzerOutputLimitError,
        ) as error:
            return {
                "backend": "bitwuzla",
                "status": "TIMEOUT" if isinstance(error, subprocess.TimeoutExpired) else "ERROR",
                "version": None,
                "elapsed_seconds": round(time.perf_counter() - started, 6),
                "problem_sha256": problem.fingerprint,
                "diagnostic_code": "bitwuzla-execution-failed",
            }
    version_line = (version_process.stdout or version_process.stderr).strip().splitlines()
    return {
        "backend": "bitwuzla",
        "status": _status_from_output(completed.stdout, completed.returncode),
        "version": version_line[0][:120]
        if version_process.returncode == 0 and version_line
        else None,
        "elapsed_seconds": round(solver_elapsed_seconds, 6),
        "version_probe_seconds": round(time.perf_counter() - version_started, 6),
        "problem_sha256": problem.fingerprint,
    }


def _differential_rows(
    formal_rows: list[dict[str, Any]], *, toolchain_root: Path
) -> list[dict[str, Any]]:
    by_id = {row["id"]: row for row in formal_rows}
    cases = {
        "debug-auth-safe": "safe",
        "debug-auth-guard-removed": "mutated",
    }
    output: list[dict[str, Any]] = []
    for case_id, mutation_kind in cases.items():
        row = by_id.get(case_id)
        if row is None:
            continue
        source_path = (REPOSITORY_ROOT / row["path"]).resolve(strict=True)
        try:
            _, problem = _build_problem(source_path)
        except (OSError, RuntimeError, ValueError, UnicodeError) as error:
            output.append(
                {
                    "fixture": case_id,
                    "status": "INCONCLUSIVE",
                    "diagnostic": str(error)[:240],
                }
            )
            continue
        custom = row["custom_smt"]
        assumptions = custom.get("assumptions", [])
        assumptions_sha256 = hashlib.sha256(_canonical_json(assumptions)).hexdigest()
        solver_results = [
            {
                **run,
                "model_fingerprint": run.get("problem_sha256"),
                "bound_transitions": FORMAL_BOUND,
                "assumptions_sha256": assumptions_sha256,
                "same_problem_fingerprint": run.get("problem_sha256") == problem.fingerprint,
                "same_assumptions": True,
            }
            for run in custom.get("solver_runs", [])
            if isinstance(run, dict)
        ]
        if custom.get("problem_sha256") == problem.fingerprint:
            bitwuzla = _run_bitwuzla(problem, toolchain_root=toolchain_root, target=source_path)
            bitwuzla.update(
                {
                    "model_fingerprint": bitwuzla.get("problem_sha256"),
                    "bound_transitions": FORMAL_BOUND,
                    "assumptions_sha256": assumptions_sha256,
                    "same_problem_fingerprint": bitwuzla.get("problem_sha256")
                    == problem.fingerprint,
                    "same_assumptions": True,
                }
            )
            solver_results.append(bitwuzla)
        comparable = [
            result
            for result in solver_results
            if result.get("same_problem_fingerprint") is True
            and result.get("same_assumptions") is True
            and result.get("status") in {"SAT", "UNSAT", "UNKNOWN"}
        ]
        statuses = {result["status"] for result in comparable}
        if len(comparable) != len(solver_results) or len(comparable) < 2:
            comparison = "INCOMPLETE"
        elif len(statuses) > 1:
            comparison = "CONFLICT"
        else:
            comparison = "AGREEMENT"
        output.append(
            {
                "fixture": case_id,
                "mutation": mutation_kind,
                "property_id": "FUSE-PROP-RTL-DEBUG-AUTH@1",
                "bound_transitions": FORMAL_BOUND,
                "assumptions_sha256": assumptions_sha256,
                "model_fingerprint": problem.fingerprint,
                "solver_results": solver_results,
                "comparison": comparison,
                "conflicts_preserved": comparison == "CONFLICT",
            }
        )
    return output


def _width_query(width: int) -> SMTProblem:
    smt2 = (
        "(set-logic QF_BV)\n"
        f"(declare-fun x () (_ BitVec {width}))\n"
        f"(assert (= (bvadd x (_ bv1 {width})) x))\n"
        "(check-sat)\n"
        "(exit)\n"
    )
    fingerprint = hashlib.sha256(smt2.encode("utf-8")).hexdigest()
    return SMTProblem(smt2=smt2, fingerprint=fingerprint, symbol_map=(("x", "x"),))


def _benchmark(toolchain_root: Path, formal_rows: list[dict[str, Any]]) -> dict[str, Any]:
    search_path = str(toolchain_root.expanduser().resolve(strict=True) / "bin")
    vector_rows: list[dict[str, Any]] = []
    for width in (8, 32, 64):
        started = time.perf_counter()
        problem = _width_query(width)
        generation_seconds = time.perf_counter() - started
        solver_results: list[dict[str, Any]] = []
        for backend in ("z3", "cvc5"):
            execution: SolverExecution = run_formal_solver(
                problem,
                backend=backend,
                timeout_seconds=FORMAL_TIMEOUT_SECONDS,
                search_path=search_path,
                toolchain_root=toolchain_root,
            )
            solver_results.append(
                {
                    "backend": backend,
                    "status": execution.status,
                    "version": execution.version,
                    "elapsed_seconds": round(execution.elapsed_seconds, 6),
                    "diagnostic_code": execution.diagnostic_code,
                    "problem_sha256": execution.problem_fingerprint,
                }
            )
        bitwuzla = _run_bitwuzla(
            problem,
            toolchain_root=toolchain_root,
            target=(
                REPOSITORY_ROOT / "tests" / "fixtures" / "formal_hardware" / "debug_control.sv"
            ),
            timeout_seconds=FORMAL_TIMEOUT_SECONDS,
        )
        solver_results.append(bitwuzla)
        vector_rows.append(
            {
                "width_bits": width,
                "query_kind": "unsatisfiable modular increment fixed point",
                "model_generation_seconds": round(generation_seconds, 6),
                "problem_sha256": problem.fingerprint,
                "solver_results": solver_results,
            }
        )

    transition_path = REPOSITORY_ROOT / "tests" / "fixtures" / "formal" / "guard_clearing.sv"
    timings: dict[str, float] = {}
    _, transition_problem = _build_problem(transition_path, timings=timings)
    transition_results: list[dict[str, Any]] = []
    for backend in ("z3", "cvc5"):
        execution = run_formal_solver(
            transition_problem,
            backend=backend,
            timeout_seconds=FORMAL_TIMEOUT_SECONDS,
            target=transition_path,
            search_path=search_path,
            toolchain_root=toolchain_root,
        )
        transition_results.append(
            {
                "backend": backend,
                "status": execution.status,
                "version": execution.version,
                "elapsed_seconds": round(execution.elapsed_seconds, 6),
                "diagnostic_code": execution.diagnostic_code,
                "problem_sha256": execution.problem_fingerprint,
            }
        )
    transition_results.append(
        _run_bitwuzla(
            transition_problem,
            toolchain_root=toolchain_root,
            target=transition_path,
            timeout_seconds=FORMAL_TIMEOUT_SECONDS,
        )
    )
    safe_fixture = next((row for row in formal_rows if row.get("id") == "debug-auth-safe"), {})
    return {
        "solver_microbenchmarks": vector_rows,
        "state_transition": {
            "width_bits": 1,
            "bound_transitions": FORMAL_BOUND,
            "rtl_parse_seconds": round(timings.get("parse_seconds", 0.0), 6),
            "model_generation_seconds": round(timings.get("model_generation_seconds", 0.0), 6),
            "problem_sha256": transition_problem.fingerprint,
            "solver_results": transition_results,
            "symbiyosys_runs": safe_fixture.get("symbiyosys", []),
            "fuse_model_support": "one-bit Boolean transition subset",
        },
        "setup_friction": {
            "toolchain_root_explicit": True,
            "normal_scan_downloads": False,
            "windows_dll_search_path": "suite/bin and suite/lib are both required for cvc5",
            "global_path_mutation": False,
        },
        "interpretation": (
            "The 8/32/64-bit cases measure identical direct SMT solver queries. They are not claims of "
            "FUSE RTL-model or security-property coverage at those widths."
        ),
    }


def evaluate_corpus(*, toolchain_root: Path | None = None) -> dict[str, Any]:
    manifest = _load_manifest()
    corpus_rows = [_parse_row(case) for case in manifest["cases"]]
    formal_rows: list[dict[str, Any]] = []
    differential_rows: list[dict[str, Any]] = []
    benchmarks: dict[str, Any] = {"status": "NOT_RUN"}
    resolved_toolchain_root: Path | None = None
    if toolchain_root is not None:
        resolved_toolchain_root = toolchain_root.expanduser().resolve(strict=True)
        for case in manifest["formal_fixtures"]:
            formal_rows.append(_run_formal_fixture(case, resolved_toolchain_root))
        differential_rows = _differential_rows(formal_rows, toolchain_root=resolved_toolchain_root)
        benchmarks = _benchmark(resolved_toolchain_root, formal_rows)
        benchmarks["status"] = "COMPLETED"
    else:
        formal_rows = [
            {
                "id": case["id"],
                "path": case["path"],
                "status": "NOT_RUN",
                "comparison": "NOT_RUN",
                "reason": "Pass --toolchain-root to run bounded formal checks.",
                "expected_custom_status": case["expected_custom_status"],
                "expected_comparison": case["expected_comparison"],
            }
            for case in manifest["formal_fixtures"]
        ]
    expectation_failures = [
        row["id"] for row in formal_rows if row.get("expectation_match") is False
    ]
    report: dict[str, Any] = {
        "schema_version": 1,
        "campaign": "formal-hardware-assurance-2026-12-11",
        "offline_mode": True,
        "parser_initialization": {
            "warmed_before_corpus_rows": True,
            "warmup_source": "FUSE-owned empty module; no external source",
            "warmup_timeout_seconds": 8,
            "per_file_timeout_seconds": CORPUS_PARSE_TIMEOUT_SECONDS,
            "timeout_scope": "corpus evaluator only; regular parser calls retain the 8-second default",
        },
        "toolchain_root_configured": resolved_toolchain_root is not None,
        "pinned_corpus": corpus_rows,
        "formal_fixtures": formal_rows,
        "differential_validation": differential_rows,
        "benchmarks": benchmarks,
        "summary": {
            "pinned_rows": len(corpus_rows),
            "parser_full": sum(row["parse"]["status"] == "full" for row in corpus_rows),
            "parser_partial": sum(row["parse"]["status"] == "partial" for row in corpus_rows),
            "parser_other": sum(
                row["parse"]["status"] not in {"full", "partial"} for row in corpus_rows
            ),
            "external_formal_claims": 0,
            "formal_fixture_runs": sum(
                row.get("expectation_match") is not None for row in formal_rows
            ),
            "assert_keyword_occurrences": sum(
                row["assertion_inventory"]["assert_keywords"] for row in corpus_rows
            ),
            "assume_keyword_occurrences": sum(
                row["assertion_inventory"]["assume_keywords"] for row in corpus_rows
            ),
            "cover_keyword_occurrences": sum(
                row["assertion_inventory"]["cover_keywords"] for row in corpus_rows
            ),
            "assert_macro_occurrences": sum(
                row["assertion_inventory"]["assert_macros"] for row in corpus_rows
            ),
            "assume_macro_occurrences": sum(
                row["assertion_inventory"]["assume_macros"] for row in corpus_rows
            ),
            "cover_macro_occurrences": sum(
                row["assertion_inventory"]["cover_macros"] for row in corpus_rows
            ),
            "expectation_failures": expectation_failures,
        },
        "stable_digest_excludes": sorted(_NONDETERMINISTIC_FIELDS),
    }
    report["stable_digest"] = stable_digest(report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--toolchain-root",
        type=Path,
        help="local OSS CAD Suite root; enables bounded formal checks and solver benchmarks",
    )
    parser.add_argument(
        "--output", type=Path, help="write the machine-readable report to this path"
    )
    args = parser.parse_args()
    report = evaluate_corpus(toolchain_root=args.toolchain_root)
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is None:
        print(encoded, end="")
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8", newline="\n")
        print(f"Formal hardware corpus report: {args.output}")
        print(f"Stable digest: {report['stable_digest']}")
    return 1 if report["summary"]["expectation_failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
