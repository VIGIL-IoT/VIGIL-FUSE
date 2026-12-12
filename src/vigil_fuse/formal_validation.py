"""FUSE-owned bounded transition models and deterministic SMT-LIB output."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.metadata
import importlib.util
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Literal

MAX_FORMAL_BOUND = 10
DEFAULT_FORMAL_BOUND = 4
MAX_FORMAL_VARIABLES = 128
MAX_FORMAL_ASSIGNMENTS = 128
MAX_FORMAL_EXPRESSION_NODES = 1024
MAX_FORMAL_EXPRESSION_DEPTH = 64
MAX_SMT2_BYTES = 64 * 1024
MAX_FORMAL_SOURCE_BYTES = 2 * 1024 * 1024
DEFAULT_SOLVER_TIMEOUT_SECONDS = 5
MAX_SOLVER_TIMEOUT_SECONDS = 30
MAX_SOLVER_OUTPUT_BYTES = 64 * 1024
_RTL_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,127}\Z")
_DECLARED_SYMBOL = re.compile(
    r"^\(declare-fun ([A-Za-z][A-Za-z0-9_]*) \(\) \(_ BitVec 1\)\)$", re.MULTILINE
)
_MODEL_VALUE = re.compile(r"\(([A-Za-z][A-Za-z0-9_]*)\s+#b([01])\)")

SolverStatus = Literal[
    "SAT",
    "UNSAT",
    "UNKNOWN",
    "TIMEOUT",
    "ERROR",
    "UNSUPPORTED",
    "SOLVER_DISAGREEMENT",
]

FormalBackendSelection = Literal["custom-smt", "symbiyosys", "both", "auto"]
ResolvedFormalBackend = Literal["custom-smt", "symbiyosys", "both", "unsupported"]


def select_formal_backend(
    requested: FormalBackendSelection,
    *,
    custom_model_supported: bool,
    custom_tools_ready: bool,
    sby_model_supported: bool,
    sby_tools_ready: bool,
) -> ResolvedFormalBackend:
    """Resolve ``auto`` once from model capability and tool readiness.

    Runtime errors do not trigger fallback. Explicit selections are preserved so
    their caller can report unsupported models or unavailable tools directly.
    """
    if requested not in {"custom-smt", "symbiyosys", "both", "auto"}:
        raise ValueError("Formal backend selection is unsupported")
    if any(
        type(value) is not bool
        for value in (
            custom_model_supported,
            custom_tools_ready,
            sby_model_supported,
            sby_tools_ready,
        )
    ):
        raise ValueError("Formal backend capability and readiness values must be Boolean")
    if requested != "auto":
        return requested
    if custom_model_supported and custom_tools_ready:
        return "custom-smt"
    if sby_model_supported and sby_tools_ready:
        return "symbiyosys"
    return "unsupported"


@dataclass(frozen=True)
class BooleanExpression:
    """A small, parser-neutral Boolean expression used in bounded models."""

    op: Literal["signal", "constant", "not", "and", "or"]
    signal_name: str | None = None
    constant_value: bool | None = None
    operands: tuple[BooleanExpression, ...] = ()

    def __post_init__(self) -> None:
        if self.op == "signal":
            if (
                not isinstance(self.signal_name, str)
                or _RTL_IDENTIFIER.fullmatch(self.signal_name) is None
                or self.constant_value is not None
                or self.operands
            ):
                raise ValueError("Formal signal expression is invalid")
        elif self.op == "constant":
            if (
                type(self.constant_value) is not bool
                or self.signal_name is not None
                or self.operands
            ):
                raise ValueError("Formal Boolean constant is invalid")
        elif self.op == "not":
            if (
                len(self.operands) != 1
                or self.signal_name is not None
                or self.constant_value is not None
            ):
                raise ValueError("Formal negation expression is invalid")
        elif self.op in {"and", "or"}:
            if (
                len(self.operands) < 2
                or self.signal_name is not None
                or self.constant_value is not None
            ):
                raise ValueError("Formal Boolean combination is invalid")
        else:
            raise ValueError("Formal expression operator is unsupported")
        if any(not isinstance(operand, BooleanExpression) for operand in self.operands):
            raise ValueError("Formal expression operands must be Boolean expressions")

    @classmethod
    def signal(cls, name: str) -> BooleanExpression:
        return cls("signal", signal_name=name)

    @classmethod
    def constant(cls, value: bool) -> BooleanExpression:
        return cls("constant", constant_value=value)

    @classmethod
    def negate(cls, operand: BooleanExpression) -> BooleanExpression:
        return cls("not", operands=(operand,))

    @classmethod
    def conjunction(cls, *operands: BooleanExpression) -> BooleanExpression:
        return cls("and", operands=tuple(operands))

    @classmethod
    def disjunction(cls, *operands: BooleanExpression) -> BooleanExpression:
        return cls("or", operands=tuple(operands))


@dataclass(frozen=True)
class GuardedAssignment:
    """One ordered one-bit assignment within the supported transition model."""

    target_signal: str
    condition: BooleanExpression
    value: BooleanExpression
    line: int

    def __post_init__(self) -> None:
        if _RTL_IDENTIFIER.fullmatch(self.target_signal) is None:
            raise ValueError("Formal assignment target is invalid")
        if not isinstance(self.condition, BooleanExpression) or not isinstance(
            self.value, BooleanExpression
        ):
            raise ValueError("Formal assignment condition and value are required")
        if type(self.line) is not int or self.line < 1:
            raise ValueError("Formal assignment line must be positive")


@dataclass(frozen=True)
class TransitionSystem:
    """Single-target synchronous transition model with one-bit input ports."""

    target_signal: str
    guard_signal: str
    input_signals: tuple[str, ...]
    assignments: tuple[GuardedAssignment, ...]
    initial_value: bool
    initial_inputs: tuple[tuple[str, bool], ...] = ()


@dataclass(frozen=True)
class SMTProblem:
    """Deterministic bounded SMT-LIB plus its non-source symbol index."""

    smt2: str
    fingerprint: str
    symbol_map: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class SolverExecution:
    """One bounded local solver run and its provenance."""

    backend: Literal["z3", "cvc5"]
    status: Literal["SAT", "UNSAT", "UNKNOWN", "TIMEOUT", "ERROR", "UNSUPPORTED"]
    version: str | None
    problem_fingerprint: str
    elapsed_seconds: float
    timeout_seconds: int
    values: tuple[tuple[str, bool], ...] = ()
    diagnostic_code: str | None = None


def _expression_metadata(expression: BooleanExpression) -> tuple[set[str], int, int]:
    names: set[str] = set()
    nodes = 0
    maximum_depth = 0
    stack = [(expression, 1)]
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_FORMAL_EXPRESSION_NODES:
            raise ValueError("Formal expression node limit exceeded")
        if depth > MAX_FORMAL_EXPRESSION_DEPTH:
            raise ValueError("Formal expression nesting limit exceeded")
        maximum_depth = max(maximum_depth, depth)
        if current.op == "signal" and current.signal_name is not None:
            names.add(current.signal_name)
        stack.extend((operand, depth + 1) for operand in current.operands)
    return names, nodes, maximum_depth


def _validate_model(model: TransitionSystem) -> tuple[str, ...]:
    if not isinstance(model, TransitionSystem):
        raise ValueError("A bounded transition system is required")
    if (
        _RTL_IDENTIFIER.fullmatch(model.target_signal) is None
        or _RTL_IDENTIFIER.fullmatch(model.guard_signal) is None
    ):
        raise ValueError("Formal target and guard identifiers are invalid")
    if type(model.initial_value) is not bool:
        raise ValueError("Formal initial value must be Boolean")
    if not isinstance(model.input_signals, tuple) or any(
        not isinstance(name, str) or _RTL_IDENTIFIER.fullmatch(name) is None
        for name in model.input_signals
    ):
        raise ValueError("Formal input ports are invalid")
    if len(set(model.input_signals)) != len(model.input_signals):
        raise ValueError("Formal input ports must be unique")
    if model.target_signal in model.input_signals:
        raise ValueError("Formal target cannot also be an input port")
    if model.guard_signal not in model.input_signals:
        raise ValueError("Formal guard must be a declared input port")
    if not model.assignments or len(model.assignments) > MAX_FORMAL_ASSIGNMENTS:
        raise ValueError("Formal assignment count is missing or exceeds its limit")
    if any(
        not isinstance(assignment, GuardedAssignment)
        or assignment.target_signal != model.target_signal
        for assignment in model.assignments
    ):
        raise ValueError("Formal assignments must write only the target signal")
    if not isinstance(model.initial_inputs, tuple):
        raise ValueError("Formal initial inputs are invalid")
    seen_initials: set[str] = set()
    for item in model.initial_inputs:
        if (
            not isinstance(item, tuple)
            or len(item) != 2
            or item[0] not in model.input_signals
            or type(item[1]) is not bool
            or item[0] in seen_initials
        ):
            raise ValueError("Formal initial input assignments are invalid")
        seen_initials.add(item[0])

    allowed_signals = {*model.input_signals, model.target_signal}
    referenced_signals: set[str] = set()
    expression_nodes = 0
    for assignment in model.assignments:
        for expression in (assignment.condition, assignment.value):
            names, nodes, _ = _expression_metadata(expression)
            referenced_signals.update(names)
            expression_nodes += nodes
    if expression_nodes > MAX_FORMAL_EXPRESSION_NODES:
        raise ValueError("Formal expression node limit exceeded")
    unknown = referenced_signals - allowed_signals
    if unknown:
        raise ValueError("Formal expressions may reference only input or target signals")
    ordered_inputs = tuple(sorted(model.input_signals))
    if len(ordered_inputs) + 1 > MAX_FORMAL_VARIABLES:
        raise ValueError("Formal variable limit exceeded")
    return ordered_inputs


def _smt_symbol(symbol: str, step: int) -> str:
    return f"{symbol}_{step}"


def _to_smt_bool(
    expression: BooleanExpression,
    *,
    step: int,
    symbol_by_name: dict[str, str],
    target_signal: str,
) -> str:
    if expression.op == "constant":
        return "true" if expression.constant_value else "false"
    if expression.op == "signal":
        assert expression.signal_name is not None
        symbol = (
            "q0"
            if expression.signal_name == target_signal
            else symbol_by_name[expression.signal_name]
        )
        return f"(= {_smt_symbol(symbol, step)} #b1)"
    if expression.op == "not":
        return (
            "(not "
            + _to_smt_bool(
                expression.operands[0],
                step=step,
                symbol_by_name=symbol_by_name,
                target_signal=target_signal,
            )
            + ")"
        )
    operator = "and" if expression.op == "and" else "or"
    arguments = " ".join(
        _to_smt_bool(
            operand,
            step=step,
            symbol_by_name=symbol_by_name,
            target_signal=target_signal,
        )
        for operand in expression.operands
    )
    return f"({operator} {arguments})"


def _to_smt_bv1(
    expression: BooleanExpression,
    *,
    step: int,
    symbol_by_name: dict[str, str],
    target_signal: str,
) -> str:
    if expression.op == "constant":
        return "#b1" if expression.constant_value else "#b0"
    if expression.op == "signal":
        assert expression.signal_name is not None
        symbol = (
            "q0"
            if expression.signal_name == target_signal
            else symbol_by_name[expression.signal_name]
        )
        return _smt_symbol(symbol, step)
    condition = _to_smt_bool(
        expression,
        step=step,
        symbol_by_name=symbol_by_name,
        target_signal=target_signal,
    )
    return f"(ite {condition} #b1 #b0)"


def serialize_bounded_query(model: TransitionSystem, *, bound: int) -> SMTProblem:
    """Build a bounded counterexample query for ``target && !guard``."""
    if type(bound) is not int or not 1 <= bound <= MAX_FORMAL_BOUND:
        raise ValueError(f"Formal bound must be an integer from 1 to {MAX_FORMAL_BOUND}")
    input_names = _validate_model(model)
    symbol_by_name = {name: f"i{index}" for index, name in enumerate(input_names)}
    symbol_map = tuple((name, symbol_by_name[name]) for name in input_names) + (
        (model.target_signal, "q0"),
    )
    lines = ["(set-logic QF_BV)"]
    for step in range(bound):
        for name in input_names:
            lines.append(f"(declare-fun {_smt_symbol(symbol_by_name[name], step)} () (_ BitVec 1))")
    for step in range(bound + 1):
        lines.append(f"(declare-fun {_smt_symbol('q0', step)} () (_ BitVec 1))")
    initial_value = "#b1" if model.initial_value else "#b0"
    lines.append(f"(assert (= q0_0 {initial_value}))")
    for name, value in sorted(model.initial_inputs):
        literal = "#b1" if value else "#b0"
        lines.append(f"(assert (= {_smt_symbol(symbol_by_name[name], 0)} {literal}))")

    for step in range(bound):
        next_value = _smt_symbol("q0", step)
        for assignment in model.assignments:
            condition = _to_smt_bool(
                assignment.condition,
                step=step,
                symbol_by_name=symbol_by_name,
                target_signal=model.target_signal,
            )
            value_term = _to_smt_bv1(
                assignment.value,
                step=step,
                symbol_by_name=symbol_by_name,
                target_signal=model.target_signal,
            )
            next_value = f"(ite {condition} {value_term} {next_value})"
        lines.append(f"(assert (= {_smt_symbol('q0', step + 1)} {next_value}))")

    initial_guard = _smt_symbol(symbol_by_name[model.guard_signal], 0)
    violations = [f"(and (= q0_0 #b1) (= {initial_guard} #b0))"]
    for step in range(bound):
        sampled_guard = _smt_symbol(symbol_by_name[model.guard_signal], step)
        successor = _smt_symbol("q0", step + 1)
        violations.append(f"(and (= {successor} #b1) (= {sampled_guard} #b0))")
    lines.append(f"(assert (or {' '.join(violations)}))")
    lines.extend(("(check-sat)", "(exit)"))
    smt2 = "\n".join(lines) + "\n"
    encoded = smt2.encode("utf-8")
    if len(encoded) > MAX_SMT2_BYTES:
        raise ValueError("Generated SMT-LIB exceeds the 64 KiB limit")
    fingerprint = hashlib.sha256(encoded).hexdigest()
    return SMTProblem(smt2=smt2, fingerprint=fingerprint, symbol_map=symbol_map)


def _solver_status(stdout: str) -> Literal["SAT", "UNSAT", "UNKNOWN"] | None:
    statuses = [
        line.strip().casefold()
        for line in stdout.splitlines()
        if line.strip().casefold() in {"sat", "unsat", "unknown"}
    ]
    if len(statuses) != 1:
        return None
    if statuses[0] == "sat":
        return "SAT"
    if statuses[0] == "unsat":
        return "UNSAT"
    return "UNKNOWN"


def _with_model_values(smt2: str, symbols: tuple[str, ...]) -> str:
    if not symbols:
        raise ValueError("SMT query has no declared symbols")
    without_exit, delimiter, _ = smt2.rpartition("(exit)\n")
    if not delimiter:
        raise ValueError("SMT query is missing its terminal command")
    values = " ".join(symbols)
    return f"{without_exit}(get-value ({values}))\n(exit)\n"


def run_formal_solver(
    problem: SMTProblem,
    *,
    backend: Literal["z3", "cvc5"],
    timeout_seconds: int = DEFAULT_SOLVER_TIMEOUT_SECONDS,
    target: Path | None = None,
    search_path: str | None = None,
    toolchain_root: Path | None = None,
) -> SolverExecution:
    """Run a locally installed solver with fixed arguments, timeout, and output cap."""
    if backend not in {"z3", "cvc5"}:
        raise ValueError("Formal solver backend must be z3 or cvc5")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SOLVER_TIMEOUT_SECONDS:
        raise ValueError(f"Solver timeout must be from 1 to {MAX_SOLVER_TIMEOUT_SECONDS} seconds")
    from .analyzer_runtime import (
        AnalyzerOutputLimitError,
        inspect_tool_version,
        resolve_host_executable,
        run_bounded_host_tool,
    )
    from .formal_toolchain import formal_tool_environment
    from .path_safety import safe_write_text

    executable = resolve_host_executable(backend, search_path=search_path, target=target)
    if executable is None:
        return SolverExecution(
            backend=backend,
            status="UNSUPPORTED",
            version=None,
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=0.0,
            timeout_seconds=timeout_seconds,
            diagnostic_code="solver-not-found",
        )
    environment_overrides = None
    if toolchain_root is not None:
        try:
            environment_overrides = formal_tool_environment(
                (executable,), toolchain_root=toolchain_root, target=target
            )
        except (OSError, RuntimeError, ValueError):
            return SolverExecution(
                backend=backend,
                status="UNSUPPORTED",
                version=None,
                problem_fingerprint=problem.fingerprint,
                elapsed_seconds=0.0,
                timeout_seconds=timeout_seconds,
                diagnostic_code="unsafe-toolchain-path",
            )
    version = (
        inspect_tool_version(
            executable, environment_overrides=environment_overrides, timeout_seconds=15
        )
        if environment_overrides is not None
        else inspect_tool_version(executable)
    )
    command_prefix = (
        [executable, "-smt2", "-model"]
        if backend == "z3"
        else [executable, "--lang=smt2", "--produce-models"]
    )
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="vigil-fuse-formal-") as temporary:
            query_path = Path(temporary) / "problem.smt2"
            safe_write_text(query_path, problem.smt2)
            first = run_bounded_host_tool(
                [*command_prefix, str(query_path)],
                timeout=timeout_seconds,
                output_limit_bytes=MAX_SOLVER_OUTPUT_BYTES,
                environment_overrides=environment_overrides,
            )
            status = _solver_status(first.stdout)
            elapsed = time.monotonic() - started
            if first.returncode != 0 or status is None:
                return SolverExecution(
                    backend=backend,
                    status="ERROR",
                    version=version,
                    problem_fingerprint=problem.fingerprint,
                    elapsed_seconds=elapsed,
                    timeout_seconds=timeout_seconds,
                    diagnostic_code="invalid-solver-response",
                )
            if status != "SAT":
                return SolverExecution(
                    backend=backend,
                    status=status,
                    version=version,
                    problem_fingerprint=problem.fingerprint,
                    elapsed_seconds=elapsed,
                    timeout_seconds=timeout_seconds,
                )

            remaining_seconds = timeout_seconds - elapsed
            if remaining_seconds < 1:
                return SolverExecution(
                    backend=backend,
                    status="SAT",
                    version=version,
                    problem_fingerprint=problem.fingerprint,
                    elapsed_seconds=elapsed,
                    timeout_seconds=timeout_seconds,
                    diagnostic_code="counterexample-time-budget-exhausted",
                )
            symbols = tuple(_DECLARED_SYMBOL.findall(problem.smt2))
            safe_write_text(query_path, _with_model_values(problem.smt2, symbols))
            try:
                second = run_bounded_host_tool(
                    [*command_prefix, str(query_path)],
                    timeout=max(1, int(remaining_seconds)),
                    output_limit_bytes=MAX_SOLVER_OUTPUT_BYTES,
                    environment_overrides=environment_overrides,
                )
            except subprocess.TimeoutExpired:
                return SolverExecution(
                    backend=backend,
                    status="SAT",
                    version=version,
                    problem_fingerprint=problem.fingerprint,
                    elapsed_seconds=time.monotonic() - started,
                    timeout_seconds=timeout_seconds,
                    diagnostic_code="counterexample-timeout",
                )
            except AnalyzerOutputLimitError:
                return SolverExecution(
                    backend=backend,
                    status="SAT",
                    version=version,
                    problem_fingerprint=problem.fingerprint,
                    elapsed_seconds=time.monotonic() - started,
                    timeout_seconds=timeout_seconds,
                    diagnostic_code="counterexample-output-limit",
                )
            if second.returncode != 0 or _solver_status(second.stdout) != "SAT":
                return SolverExecution(
                    backend=backend,
                    status="SAT",
                    version=version,
                    problem_fingerprint=problem.fingerprint,
                    elapsed_seconds=time.monotonic() - started,
                    timeout_seconds=timeout_seconds,
                    diagnostic_code="counterexample-response-invalid",
                )
            parsed_values = {
                name: value == "1" for name, value in _MODEL_VALUE.findall(second.stdout)
            }
            if set(parsed_values) != set(symbols):
                return SolverExecution(
                    backend=backend,
                    status="SAT",
                    version=version,
                    problem_fingerprint=problem.fingerprint,
                    elapsed_seconds=time.monotonic() - started,
                    timeout_seconds=timeout_seconds,
                    diagnostic_code="counterexample-values-incomplete",
                )
            return SolverExecution(
                backend=backend,
                status="SAT",
                version=version,
                problem_fingerprint=problem.fingerprint,
                elapsed_seconds=time.monotonic() - started,
                timeout_seconds=timeout_seconds,
                values=tuple(sorted(parsed_values.items())),
            )
    except subprocess.TimeoutExpired:
        return SolverExecution(
            backend=backend,
            status="TIMEOUT",
            version=version,
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=time.monotonic() - started,
            timeout_seconds=timeout_seconds,
            diagnostic_code="solver-timeout",
        )
    except AnalyzerOutputLimitError:
        return SolverExecution(
            backend=backend,
            status="ERROR",
            version=version,
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=time.monotonic() - started,
            timeout_seconds=timeout_seconds,
            diagnostic_code="solver-output-limit",
        )
    except (OSError, RuntimeError, ValueError):
        return SolverExecution(
            backend=backend,
            status="ERROR",
            version=version,
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=time.monotonic() - started,
            timeout_seconds=timeout_seconds,
            diagnostic_code="solver-invocation-failed",
        )


def derive_formal_status(executions: tuple[SolverExecution, ...]) -> SolverStatus:
    """Combine solver outcomes without selecting a favorable backend."""
    if not executions:
        return "UNSUPPORTED"
    statuses = {execution.status for execution in executions}
    definitive = statuses & {"SAT", "UNSAT"}
    if definitive == {"SAT", "UNSAT"}:
        return "SOLVER_DISAGREEMENT"
    if "TIMEOUT" in statuses:
        return "TIMEOUT"
    if "ERROR" in statuses:
        return "ERROR"
    if "UNSUPPORTED" in statuses:
        return "UNSUPPORTED"
    if "UNKNOWN" in statuses:
        return "UNKNOWN"
    if len(statuses) == 1:
        return next(iter(statuses))
    return "UNKNOWN"


def build_formal_artifact(
    *,
    status: SolverStatus,
    source_sha256: str | None,
    source_path: str,
    source_line: int | None,
    target_signal: str,
    guard_signal: str,
    bound: int,
    candidate_id: str | None,
    problem: SMTProblem | None,
    executions: tuple[SolverExecution, ...],
    model: TransitionSystem | None = None,
    diagnostic_code: str | None = None,
) -> dict[str, object]:
    """Build a provenance sidecar without retaining source code or expressions."""
    if source_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", source_sha256):
        raise ValueError("Formal source fingerprint must be a lowercase SHA-256")
    if (
        not source_path
        or len(source_path) > 512
        or re.search(r"[\x00-\x1f\x7f]", source_path)
        or source_path.startswith(("/", "\\"))
        or re.match(r"^[A-Za-z]:", source_path)
        or ".." in source_path.replace("\\", "/").split("/")
    ):
        raise ValueError("Formal source path must be root-relative")
    if source_line is not None and (type(source_line) is not int or source_line < 1):
        raise ValueError("Formal source line must be positive")
    if not _RTL_IDENTIFIER.fullmatch(target_signal) or not _RTL_IDENTIFIER.fullmatch(guard_signal):
        raise ValueError("Formal target and guard identifiers are invalid")
    if type(bound) is not int or not 1 <= bound <= MAX_FORMAL_BOUND:
        raise ValueError("Formal artifact bound is invalid")
    if candidate_id is not None and (
        not isinstance(candidate_id, str)
        or not candidate_id
        or len(candidate_id) > 128
        or re.search(r"[\x00-\x1f\x7f]", candidate_id)
    ):
        raise ValueError("Formal candidate identifier is invalid")
    symbol_map = (
        [{"signal": signal, "symbol": symbol} for signal, symbol in problem.symbol_map]
        if problem is not None
        else []
    )
    rendered_executions = [
        {
            "backend": execution.backend,
            "status": execution.status,
            "version": execution.version,
            "problem_sha256": execution.problem_fingerprint,
            "timeout_seconds": execution.timeout_seconds,
            "elapsed_seconds": round(execution.elapsed_seconds, 6),
            "model_values": dict(execution.values),
            "diagnostic_code": execution.diagnostic_code,
        }
        for execution in executions
    ]
    return {
        "schema_version": "fuse-formal-validation-1",
        "status": status,
        "candidate_id": candidate_id,
        "source": {
            "path": source_path.replace("\\", "/"),
            "sha256": source_sha256,
            "line": source_line,
        },
        "question": {
            "target_signal": target_signal,
            "guard_signal": guard_signal,
            "property": "target is active while guard is false",
            "encoding_version": 1,
            "logic": "QF_BV",
            "bound_transitions": bound,
        },
        "assumptions": [
            "Only declared one-bit input ports vary at each modeled state.",
            "The target starts at its recognized reset-assigned value.",
            "The recognized reset input is active at state zero.",
            "The initial state uses its state-zero guard; each successor uses its sampled transition guard.",
            "Only the documented one-bit synchronous subset is represented.",
        ],
        "initial_constraints": (
            {
                "target_value": model.initial_value,
                "input_values": {name: value for name, value in model.initial_inputs},
            }
            if model is not None
            else None
        ),
        "problem_sha256": problem.fingerprint if problem is not None else None,
        "symbol_map": symbol_map,
        "solver_runs": rendered_executions,
        "proof_artifact": None,
        "diagnostic_code": diagnostic_code,
        "interpretation": {
            "SAT": "A violating trace exists under this encoded model and finite bound.",
            "UNSAT": "No violating trace exists under this encoded model and finite bound.",
            "UNKNOWN": "Validation is inconclusive.",
            "TIMEOUT": "Validation exceeded its configured time limit.",
            "ERROR": "The solver or its output could not be validated.",
            "UNSUPPORTED": "The RTL, solver, or configuration is outside the supported contract.",
            "SOLVER_DISAGREEMENT": "The requested solvers returned different definitive results.",
        }[status],
    }


def _formal_binary_stage(
    name: str,
    *,
    version_args: tuple[str, ...] = ("--version",),
    search_path: str | None = None,
) -> dict[str, str | None]:
    from .analyzer_runtime import (
        MAX_ANALYZER_OUTPUT_BYTES,
        inspect_tool_version,
        resolve_host_executable,
        run_bounded_host_tool,
    )

    executable = resolve_host_executable(name, search_path=search_path)
    if executable is None:
        return {"status": "MISSING", "version": None}
    if version_args == ("--version",) and search_path is None:
        version = inspect_tool_version(executable)
    else:
        environment_overrides = None
        if search_path is not None:
            search_directories = [search_path]
            lib_directory = Path(search_path).parent / "lib"
            if lib_directory.is_dir():
                search_directories.append(str(lib_directory))
            system_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
            if system_root and (Path(system_root) / "System32").is_dir():
                search_directories.append(str(Path(system_root) / "System32"))
            environment_overrides = {"PATH": os.pathsep.join(search_directories)}
        try:
            completed = run_bounded_host_tool(
                [executable, *version_args],
                timeout=5,
                output_limit_bytes=min(MAX_ANALYZER_OUTPUT_BYTES, 2048),
                environment_overrides=environment_overrides,
            )
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            version = None
        else:
            lines = (completed.stdout or completed.stderr).strip().splitlines()
            version = lines[0][:120] if completed.returncode == 0 and lines else None
    return {"status": "AVAILABLE", "version": version}


def inspect_formal_readiness(*, toolchain_root: Path | None = None) -> dict[str, object]:
    """Report optional formal tools as independent stages plus derived summaries."""
    search_path: str | None = None
    if toolchain_root is None:
        toolchain_stage: dict[str, object] = {"status": "PATH", "configured": False}
    else:
        try:
            resolved_root = toolchain_root.expanduser().resolve(strict=True)
            valid_root = (resolved_root / "bin").is_dir() and (resolved_root / "lib").is_dir()
        except (OSError, RuntimeError, ValueError):
            valid_root = False
            resolved_root = None
        toolchain_stage = {
            "status": "AVAILABLE" if valid_root else "INVALID",
            "configured": True,
        }
        if resolved_root is not None:
            search_path = str(resolved_root / "bin")
    solvers: dict[str, object] = {}
    solver_binary_stages: dict[str, dict[str, str | None]] = {}
    available_solvers = 0
    for name in ("z3", "cvc5"):
        binary = _formal_binary_stage(name, search_path=search_path)
        available = binary["status"] == "AVAILABLE"
        available_solvers += int(available)
        solver_binary_stages[name] = binary
        solvers[name] = {
            "binary": binary,
            "adapter": {"status": "AVAILABLE", "protocol": "SMT-LIB 2"},
            "live_validation": {"status": "NOT_RUN"},
            "summary_status": "READY_FOR_VALIDATION" if available else "OPTIONAL",
        }

    spin_binary = _formal_binary_stage("spin", version_args=("-V",), search_path=search_path)
    compiler = None
    for name in ("gcc", "clang", "cl"):
        candidate = _formal_binary_stage(name, search_path=search_path)
        if candidate["status"] == "AVAILABLE":
            compiler = {"name": name, **candidate}
            break
    if compiler is None:
        compiler = {"name": None, "status": "MISSING", "version": None}
    spin_available = spin_binary["status"] == "AVAILABLE"
    compiler_available = compiler["status"] == "AVAILABLE"
    if spin_available and compiler_available:
        spin_summary = "READY_FOR_VALIDATION"
    elif spin_available or compiler_available:
        spin_summary = "PARTIAL"
    else:
        spin_summary = "OPTIONAL"

    python_packages: dict[str, dict[str, str | None]] = {}
    for distribution in ("z3-solver", "cvc5", "PySMT"):
        try:
            version = importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            version = None
        python_packages[distribution] = {
            "status": "AVAILABLE" if version is not None else "NOT_INSTALLED",
            "version": version,
        }
    pysmt_package = python_packages["PySMT"]
    pysmt_package["adapter_status"] = (
        "EVALUATION_ONLY" if importlib.util.find_spec("pysmt") is not None else "NOT_INSTALLED"
    )
    if available_solvers == 2:
        summary = "READY_FOR_VALIDATION"
    elif available_solvers == 1:
        summary = "PARTIAL"
    else:
        summary = "OPTIONAL"
    yosys_binary = _formal_binary_stage("yosys", version_args=("-V",), search_path=search_path)
    sby_binary = _formal_binary_stage("sby", search_path=search_path)
    sby_solver_available = any(
        stage["status"] == "AVAILABLE" for stage in solver_binary_stages.values()
    )
    if (
        toolchain_stage["status"] in {"PATH", "AVAILABLE"}
        and yosys_binary["status"] == "AVAILABLE"
        and sby_binary["status"] == "AVAILABLE"
        and sby_solver_available
    ):
        sby_summary = "READY_FOR_VALIDATION"
    elif any(
        stage["status"] == "AVAILABLE"
        for stage in (yosys_binary, sby_binary, *solver_binary_stages.values())
    ):
        sby_summary = "PARTIAL"
    else:
        sby_summary = "OPTIONAL"
    return {
        "readiness_summary": summary,
        "solvers": solvers,
        "python_packages": python_packages,
        "symbiyosys": {
            "toolchain_root": toolchain_stage,
            "yosys": yosys_binary,
            "sby": sby_binary,
            "solvers": solver_binary_stages,
            "adapter": {"status": "AVAILABLE", "method": "bounded-model-checking"},
            "live_validation": {"status": "NOT_RUN"},
            "summary_status": sby_summary,
        },
        "promela_spin": {
            "binary": spin_binary,
            "adapter": {"status": "AVAILABLE", "model": "synthetic authorization FSM"},
            "c_compiler": compiler,
            "live_validation": {"status": "NOT_RUN"},
            "summary_status": spin_summary,
        },
    }
