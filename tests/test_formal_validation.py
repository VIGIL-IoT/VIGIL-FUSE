from __future__ import annotations

from dataclasses import replace
import inspect
import importlib.metadata
import os
from pathlib import Path
import re
import subprocess
from unittest.mock import patch

import pytest

import vigil_fuse.formal_validation as formal_validation
from vigil_fuse.formal_validation import (
    BooleanExpression,
    GuardedAssignment,
    SolverExecution,
    TransitionSystem,
    build_formal_artifact,
    derive_formal_status,
    inspect_formal_readiness,
    run_formal_solver,
    select_formal_backend,
    serialize_bounded_query,
)


def _latch_on_auth_model() -> TransitionSystem:
    reset = BooleanExpression.signal("rst_n")
    authenticated = BooleanExpression.signal("auth_ok")
    return TransitionSystem(
        target_signal="debug_enable",
        guard_signal="auth_ok",
        input_signals=("rst_n", "auth_ok", "debug_req"),
        assignments=(
            GuardedAssignment(
                target_signal="debug_enable",
                condition=BooleanExpression.negate(reset),
                value=BooleanExpression.constant(False),
                line=5,
            ),
            GuardedAssignment(
                target_signal="debug_enable",
                condition=BooleanExpression.conjunction(reset, authenticated),
                value=BooleanExpression.signal("debug_req"),
                line=7,
            ),
        ),
        initial_value=False,
        initial_inputs=(("rst_n", False),),
    )


def test_bounded_query_is_deterministic_and_uses_one_bit_vectors() -> None:
    first = serialize_bounded_query(_latch_on_auth_model(), bound=2)
    second = serialize_bounded_query(_latch_on_auth_model(), bound=2)

    assert first.smt2 == second.smt2
    assert first.fingerprint == second.fingerprint
    assert "(set-logic QF_BV)" in first.smt2
    assert "(_ BitVec 1)" in first.smt2
    assert "#b0" in first.smt2
    assert "(check-sat)" in first.smt2
    assert "debug_enable" not in first.smt2
    assert "auth_ok" not in first.smt2
    assert first.symbol_map


def test_expression_metadata_stops_when_the_node_limit_is_exceeded(monkeypatch) -> None:
    monkeypatch.setattr(formal_validation, "MAX_FORMAL_EXPRESSION_NODES", 4)

    class ExpandingExpression:
        op = "or"
        signal_name = None

        def __init__(self) -> None:
            self.accesses = 0

        @property
        def operands(self):
            self.accesses += 1
            if self.accesses > 4:
                raise RuntimeError("expression traversal exceeded its bound")
            return (self, self)

    with pytest.raises(ValueError, match="expression node limit"):
        formal_validation._expression_metadata(ExpandingExpression())


def test_bounded_query_checks_reset_state_and_all_transitions() -> None:
    problem = serialize_bounded_query(_latch_on_auth_model(), bound=2)

    assert "(assert (= i2_0 #b0))" in problem.smt2
    assert "(assert (= q0_0 #b0))" in problem.smt2
    assert "(assert (= q0_1" in problem.smt2
    assert "(assert (= q0_2" in problem.smt2
    assert "(assert (or" in problem.smt2
    assert "(and (= q0_0 #b1) (= i0_0 #b0))" in problem.smt2
    assert "(and (= q0_1 #b1) (= i0_0 #b0))" in problem.smt2
    assert "(and (= q0_2 #b1) (= i0_1 #b0))" in problem.smt2


@pytest.mark.parametrize("bound", [0, -1, 11, True])
def test_bounded_query_rejects_invalid_transition_bound(bound: int) -> None:
    with pytest.raises(ValueError, match="bound"):
        serialize_bounded_query(_latch_on_auth_model(), bound=bound)


def test_transition_system_rejects_unmodeled_signal_references() -> None:
    model = _latch_on_auth_model()
    bad = TransitionSystem(
        target_signal=model.target_signal,
        guard_signal=model.guard_signal,
        input_signals=model.input_signals,
        assignments=(
            GuardedAssignment(
                target_signal=model.target_signal,
                condition=BooleanExpression.signal("internal_state"),
                value=BooleanExpression.signal("debug_req"),
                line=9,
            ),
        ),
        initial_value=False,
        initial_inputs=model.initial_inputs,
    )

    with pytest.raises(ValueError, match="input or target"):
        serialize_bounded_query(bad, bound=1)


def test_bounded_query_rejects_too_many_input_variables() -> None:
    inputs = tuple(f"input_{index}" for index in range(128))
    model = TransitionSystem(
        target_signal="target",
        guard_signal="input_0",
        input_signals=inputs,
        assignments=(
            GuardedAssignment(
                target_signal="target",
                condition=BooleanExpression.signal("input_0"),
                value=BooleanExpression.constant(True),
                line=1,
            ),
        ),
        initial_value=False,
    )

    with pytest.raises(ValueError, match="variable limit"):
        serialize_bounded_query(model, bound=1)


def test_bounded_query_rejects_formula_that_exceeds_byte_limit() -> None:
    model = _latch_on_auth_model()
    assignment = GuardedAssignment(
        target_signal=model.target_signal,
        condition=BooleanExpression.conjunction(
            BooleanExpression.signal("auth_ok"),
            BooleanExpression.signal("debug_req"),
        ),
        value=BooleanExpression.disjunction(
            BooleanExpression.signal("debug_req"),
            BooleanExpression.signal("rst_n"),
        ),
        line=1,
    )
    oversized = replace(model, assignments=(assignment,) * 128)

    with pytest.raises(ValueError, match="64 KiB"):
        serialize_bounded_query(oversized, bound=10)


def _solver_output(command: list[str], status: str = "sat") -> subprocess.CompletedProcess[str]:
    query_path = Path(command[-1])
    query = query_path.read_text(encoding="utf-8")
    declared = re.findall(r"^\(declare-fun ([A-Za-z0-9_]+) \(\) \(_ BitVec 1\)\)$", query, re.M)
    values = " ".join(f"({symbol} #b0)" for symbol in declared)
    return subprocess.CompletedProcess(command, 0, f"{status}\n({values})\n", "")


@pytest.mark.parametrize("backend,expected_flag", [("z3", "-smt2"), ("cvc5", "--lang=smt2")])
def test_solver_adapter_uses_fixed_backend_arguments_and_returns_values(
    backend: str, expected_flag: str
) -> None:
    problem = serialize_bounded_query(_latch_on_auth_model(), bound=1)
    with (
        patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value="solver.exe"),
        patch("vigil_fuse.analyzer_runtime.inspect_tool_version", return_value="solver 1.0"),
        patch(
            "vigil_fuse.analyzer_runtime.run_bounded_host_tool",
            side_effect=lambda command, **_: _solver_output(command),
        ) as run,
    ):
        result = run_formal_solver(problem, backend=backend, timeout_seconds=2)

    command = run.call_args.args[0]
    assert command[:2] == ["solver.exe", expected_flag]
    assert result.status == "SAT"
    assert result.version == "solver 1.0"
    assert result.problem_fingerprint == problem.fingerprint
    assert result.values


def test_solver_toolchain_root_adds_companion_library_directory_to_child_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parameters = inspect.signature(run_formal_solver).parameters
    assert "toolchain_root" in parameters, "custom solver must accept its configured toolchain root"
    if "toolchain_root" not in parameters:
        return

    root = tmp_path / "oss-cad-suite"
    binary_directory = root / "bin"
    library_directory = root / "lib"
    binary_directory.mkdir(parents=True)
    library_directory.mkdir()
    executable = binary_directory / "cvc5.exe"
    executable.write_bytes(b"fixture executable marker")
    observed: dict[str, object] = {}

    def run_tool(command, **kwargs):
        observed["environment_overrides"] = kwargs.get("environment_overrides")
        return subprocess.CompletedProcess(command, 0, "unsat\n", "")

    monkeypatch.setattr(
        "vigil_fuse.analyzer_runtime.resolve_host_executable",
        lambda *_args, **_kwargs: str(executable),
    )
    monkeypatch.setattr(
        "vigil_fuse.analyzer_runtime.inspect_tool_version",
        lambda _path, **_kwargs: "cvc5",
    )
    monkeypatch.setattr("vigil_fuse.analyzer_runtime.run_bounded_host_tool", run_tool)

    result = run_formal_solver(
        serialize_bounded_query(_latch_on_auth_model(), bound=1),
        backend="cvc5",
        search_path=str(binary_directory),
        toolchain_root=root,
    )

    assert result.status == "UNSAT"
    environment = observed["environment_overrides"]
    assert isinstance(environment, dict)
    path_entries = environment["PATH"].split(os.pathsep)
    assert str(binary_directory.resolve()) in path_entries
    assert str(library_directory.resolve()) in path_entries


@pytest.mark.parametrize(
    "output,expected",
    [("unsat\n", "UNSAT"), ("unknown\n", "UNKNOWN"), ("garbage\n", "ERROR")],
)
def test_solver_adapter_parses_results_conservatively(output: str, expected: str) -> None:
    problem = serialize_bounded_query(_latch_on_auth_model(), bound=1)
    completed = subprocess.CompletedProcess(["solver.exe"], 0, output, "")
    with (
        patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value="solver.exe"),
        patch("vigil_fuse.analyzer_runtime.inspect_tool_version", return_value=None),
        patch("vigil_fuse.analyzer_runtime.run_bounded_host_tool", return_value=completed),
    ):
        result = run_formal_solver(problem, backend="z3", timeout_seconds=2)

    assert result.status == expected


def test_solver_adapter_rejects_nonzero_exit_even_with_sat_text() -> None:
    problem = serialize_bounded_query(_latch_on_auth_model(), bound=1)
    failed = subprocess.CompletedProcess(["solver.exe"], 2, "sat\n", "solver failed")
    with (
        patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value="solver.exe"),
        patch("vigil_fuse.analyzer_runtime.inspect_tool_version", return_value="solver 1.0"),
        patch("vigil_fuse.analyzer_runtime.run_bounded_host_tool", return_value=failed),
    ):
        result = run_formal_solver(problem, backend="z3", timeout_seconds=2)

    assert result.status == "ERROR"
    assert result.diagnostic_code == "invalid-solver-response"


def test_sat_remains_definitive_when_counterexample_extraction_fails() -> None:
    problem = serialize_bounded_query(_latch_on_auth_model(), bound=2)
    calls = 0

    def respond(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return _solver_output(command)
        return subprocess.CompletedProcess(command, 0, "sat\n()\n", "")

    with (
        patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value="solver.exe"),
        patch("vigil_fuse.analyzer_runtime.inspect_tool_version", return_value="solver 1.0"),
        patch("vigil_fuse.analyzer_runtime.run_bounded_host_tool", side_effect=respond),
    ):
        result = run_formal_solver(problem, backend="z3", timeout_seconds=5)

    assert result.status == "SAT"
    assert result.diagnostic_code == "counterexample-values-incomplete"
    assert not result.values


def test_solver_adapter_reports_missing_binary_timeout_and_output_limit() -> None:
    problem = serialize_bounded_query(_latch_on_auth_model(), bound=1)
    with patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value=None):
        missing = run_formal_solver(problem, backend="z3", timeout_seconds=2)
    assert missing.status == "UNSUPPORTED"

    with (
        patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value="z3.exe"),
        patch("vigil_fuse.analyzer_runtime.inspect_tool_version", return_value=None),
        patch(
            "vigil_fuse.analyzer_runtime.run_bounded_host_tool",
            side_effect=subprocess.TimeoutExpired(cmd="z3", timeout=2),
        ),
    ):
        timed_out = run_formal_solver(problem, backend="z3", timeout_seconds=2)
    assert timed_out.status == "TIMEOUT"

    from vigil_fuse.analyzer_runtime import AnalyzerOutputLimitError

    with (
        patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value="z3.exe"),
        patch("vigil_fuse.analyzer_runtime.inspect_tool_version", return_value=None),
        patch(
            "vigil_fuse.analyzer_runtime.run_bounded_host_tool",
            side_effect=AnalyzerOutputLimitError("limit"),
        ),
    ):
        limited = run_formal_solver(problem, backend="z3", timeout_seconds=2)
    assert limited.status == "ERROR"


def test_solver_disagreement_is_not_resolved_by_preference() -> None:
    first = SolverExecution("z3", "SAT", "z3 1", "a" * 64, 1, 5)
    second = SolverExecution("cvc5", "UNSAT", "cvc5 1", "a" * 64, 1, 5)

    assert derive_formal_status((first, second)) == "SOLVER_DISAGREEMENT"


def test_formal_artifact_records_provenance_without_source_expressions() -> None:
    model = _latch_on_auth_model()
    problem = serialize_bounded_query(model, bound=2)
    execution = SolverExecution("z3", "SAT", "z3 1", problem.fingerprint, 0.125, 5)

    artifact = build_formal_artifact(
        status="SAT",
        source_sha256="a" * 64,
        source_path="rtl/candidate.sv",
        source_line=5,
        target_signal=model.target_signal,
        guard_signal=model.guard_signal,
        bound=2,
        candidate_id="FUSE001-candidate-7",
        problem=problem,
        executions=(execution,),
        model=model,
    )
    encoded = str(artifact)

    assert artifact["candidate_id"] == "FUSE001-candidate-7"
    assert artifact["problem_sha256"] == problem.fingerprint
    assert artifact["initial_constraints"] == {
        "target_value": False,
        "input_values": {"rst_n": False},
    }
    assert "input or target signals" not in encoded
    assert "rst_n" in encoded
    assert "debug_req" in encoded
    assert "source_text" not in encoded
    assert artifact["status"] == "SAT"


def test_formal_artifact_rejects_absolute_source_path() -> None:
    with pytest.raises(ValueError, match="root-relative"):
        build_formal_artifact(
            status="UNSUPPORTED",
            source_sha256="a" * 64,
            source_path="C:/private/candidate.sv",
            source_line=None,
            target_signal="target",
            guard_signal="guard",
            bound=1,
            candidate_id=None,
            problem=None,
            executions=(),
        )


@pytest.mark.parametrize("source_path", ["rtl/candidate.sv\nextra", "rtl/candidate.sv\x00extra"])
def test_formal_artifact_rejects_control_characters_in_source_path(source_path: str) -> None:
    with pytest.raises(ValueError, match="root-relative"):
        build_formal_artifact(
            status="UNSUPPORTED",
            source_sha256=None,
            source_path=source_path,
            source_line=None,
            target_signal="target",
            guard_signal="guard",
            bound=1,
            candidate_id=None,
            problem=None,
            executions=(),
        )


def test_formal_doctor_reports_binary_adapter_and_live_validation_separately() -> None:
    with (
        patch("vigil_fuse.analyzer_runtime.resolve_host_executable", return_value=None),
        patch("vigil_fuse.formal_validation.importlib.util.find_spec", return_value=None),
        patch(
            "vigil_fuse.formal_validation.importlib.metadata.version",
            side_effect=importlib.metadata.PackageNotFoundError,
        ),
    ):
        readiness = inspect_formal_readiness()

    assert readiness["readiness_summary"] == "OPTIONAL"
    assert readiness["solvers"]["z3"]["binary"]["status"] == "MISSING"
    assert readiness["solvers"]["z3"]["adapter"]["status"] == "AVAILABLE"
    assert readiness["solvers"]["z3"]["live_validation"]["status"] == "NOT_RUN"
    assert readiness["symbiyosys"]["adapter"]["status"] == "AVAILABLE"
    assert readiness["symbiyosys"]["live_validation"]["status"] == "NOT_RUN"
    assert readiness["symbiyosys"]["summary_status"] == "OPTIONAL"
    assert readiness["symbiyosys"]["toolchain_root"]["status"] == "PATH"


@pytest.mark.parametrize(
    ("custom_model", "custom_tools", "sby_model", "sby_tools", "expected"),
    [
        (True, True, True, True, "custom-smt"),
        (False, True, True, True, "symbiyosys"),
        (True, False, True, True, "symbiyosys"),
        (True, False, True, False, "unsupported"),
        (False, False, False, False, "unsupported"),
    ],
)
def test_auto_formal_backend_uses_capability_and_tool_readiness(
    custom_model: bool,
    custom_tools: bool,
    sby_model: bool,
    sby_tools: bool,
    expected: str,
) -> None:
    assert (
        select_formal_backend(
            "auto",
            custom_model_supported=custom_model,
            custom_tools_ready=custom_tools,
            sby_model_supported=sby_model,
            sby_tools_ready=sby_tools,
        )
        == expected
    )


def test_formal_doctor_reports_yosys_sby_solver_and_live_stages_independently() -> None:
    stage_status = {
        "z3": {"status": "AVAILABLE", "version": "Z3 test"},
        "cvc5": {"status": "MISSING", "version": None},
        "yosys": {"status": "AVAILABLE", "version": "Yosys test"},
        "sby": {"status": "MISSING", "version": None},
    }

    with patch.object(
        formal_validation,
        "_formal_binary_stage",
        side_effect=lambda name, **_kwargs: stage_status.get(
            name, {"status": "MISSING", "version": None}
        ),
    ):
        readiness = inspect_formal_readiness()

    sby = readiness["symbiyosys"]
    assert sby["yosys"]["status"] == "AVAILABLE"
    assert sby["sby"]["status"] == "MISSING"
    assert sby["solvers"]["z3"]["status"] == "AVAILABLE"
    assert sby["solvers"]["cvc5"]["status"] == "MISSING"
    assert sby["adapter"]["status"] == "AVAILABLE"
    assert sby["live_validation"]["status"] == "NOT_RUN"
    assert sby["summary_status"] == "PARTIAL"


def test_formal_doctor_marks_an_invalid_configured_toolchain_root_partial(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(
        formal_validation,
        "_formal_binary_stage",
        lambda *_args, **_kwargs: {"status": "AVAILABLE", "version": "test"},
    )

    readiness = inspect_formal_readiness(toolchain_root=tmp_path / "missing-toolchain")

    assert readiness["symbiyosys"]["toolchain_root"] == {
        "status": "INVALID",
        "configured": True,
    }
    assert readiness["symbiyosys"]["yosys"]["status"] == "AVAILABLE"
    assert readiness["symbiyosys"]["summary_status"] == "PARTIAL"
