"""Opt-in, bounded SymbiYosys backend for the supported debug property."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from typing import Literal

from .analyzer_runtime import (
    AnalyzerOutputLimitError,
    inspect_tool_version,
    resolve_host_executable,
    run_bounded_host_tool,
)
from .formal_contracts import (
    FormalBackendRun,
    FormalTraceSample,
    FormalTraceSummary,
    FormalValidationArtifact,
    PropertyBinding,
)
from .formal_validation import MAX_FORMAL_BOUND, MAX_FORMAL_SOURCE_BYTES
from .path_safety import assert_no_path_aliases, safe_write_text
from .rtl_ir import RTLFileIR, RTLUnitSyntax
from .rtl_formal import lower_rtl_transition

MAX_SBY_TIMEOUT_SECONDS = 30
DEFAULT_SBY_TIMEOUT_SECONDS = 10
MAX_SBY_OUTPUT_BYTES = 64 * 1024
MAX_SBY_STATUS_BYTES = 256
MAX_SBY_TRACE_BYTES = 2 * 1024 * 1024
MAX_VCD_SIGNALS = 128
MAX_VCD_LINES = 100_000
MAX_VCD_LINE_LENGTH = 4096
MAX_VCD_SCOPE_DEPTH = 32
_SUPPORTED_SOLVERS = frozenset({"z3", "cvc5"})
_FORMAL_SOURCE_FEATURES = frozenset(
    {
        "assert",
        "assume",
        "cover",
        "restrict",
        "property",
        "sequence",
        "bind",
        "blackbox",
        "whitebox",
        "anyseq",
        "anyconst",
        "allseq",
        "allconst",
        "gclk",
    }
)
_UNKNOWN_LITERAL = re.compile(r"(?i)(?:\d[\d_]*'[s]?[bodh][0-9a-f_]*[xz?][0-9a-f_xz?]*|'[xz])\Z")
_SBY_STATUS_LINE = re.compile(r"(PASS|FAIL|UNKNOWN|ERROR)(?: [0-9]+ [0-9]+)?\Z")
_RTL_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,127}\Z")
_MODEL_DOMAIN = b"VIGIL-FUSE-SBY-BMC-v1\0"
_VCD_SIMPLE_VALUE = re.compile(r"([01xXzZ])([^\s]+)\Z")
_VCD_VECTOR_VALUE = re.compile(r"[bB]([01xXzZ]+)\s+([^\s]+)\Z")
_VCD_TIME = re.compile(r"#([0-9]+)\Z")


@dataclass(frozen=True)
class PreparedSbyInput:
    """Deterministic source copy and generated harness for one supported BMC run."""

    design_text: str
    harness_text: str
    config_text: str
    source_sha256: str
    model_fingerprint: str
    module_name: str
    input_signals: tuple[str, ...]
    bound: int
    engine_depth: int
    solver: Literal["z3", "cvc5"]
    binding: PropertyBinding


@dataclass(frozen=True)
class SbyRunResult:
    """Bounded native result with only a size-limited trace copied from temp storage."""

    native_status: Literal["PASS", "FAIL", "UNKNOWN", "ERROR", "TIMEOUT", "UNSUPPORTED"]
    bound: int
    engine_depth: int
    solver: Literal["z3", "cvc5"]
    sby_version: str | None
    solver_version: str | None
    yosys_version: str | None
    return_code: int | None
    elapsed_seconds: float
    timeout_seconds: int
    diagnostic_code: str | None = None
    trace_relative_path: str | None = None
    trace_bytes: bytes | None = None
    trace_sha256: str | None = None


def _render_config(*, bound: int, solver: str, timeout_seconds: int) -> str:
    return (
        "[options]\n"
        "mode bmc\n"
        f"depth {bound}\n"
        f"timeout {timeout_seconds}\n"
        "\n"
        "[engines]\n"
        f"smtbmc {solver}\n"
        "\n"
        "[script]\n"
        "read -formal -sv design.sv harness.sv\n"
        "prep -top fuse_formal_top\n"
        "\n"
        "[files]\n"
        "design.sv\n"
        "harness.sv\n"
    )


def _render_harness(binding: PropertyBinding, input_signals: tuple[str, ...]) -> str:
    occupied = {*input_signals, binding.target_signal}

    def fresh_name(base: str) -> str:
        candidate = base
        suffix = 0
        while candidate in occupied:
            suffix += 1
            candidate = f"{base}_{suffix}"
        occupied.add(candidate)
        return candidate

    clock = fresh_name("fuse_formal_clk")
    past_valid = fresh_name("fuse_formal_past_valid")
    instance = fresh_name("fuse_formal_dut")
    declarations = [f"    (* gclk *) reg {clock};"]
    declarations.extend(f"    (* anyseq *) reg {name};" for name in input_signals)
    declarations.append(f"    wire {binding.target_signal};")
    ports = [(binding.clock_signal, clock), (binding.target_signal, binding.target_signal)]
    ports.extend((name, name) for name in input_signals)
    connections = ",\n".join(f"        .{port}({signal})" for port, signal in sorted(ports))
    return (
        "module fuse_formal_top;\n"
        + "\n".join(declarations)
        + f"\n    reg {past_valid} = 1'b0;\n"
        + f"    always @(posedge {clock}) begin\n"
        + f"        if (!{past_valid}) assume (!{binding.reset_signal});\n"
        + f"        if ({past_valid})\n"
        + f"            assert (!{binding.target_signal} || $past({binding.guard_signal}));\n"
        + f"        {past_valid} <= 1'b1;\n"
        + "    end\n"
        + f"    {binding.module_name} {instance} (\n{connections}\n    );\n"
        + "endmodule\n"
    )


def _output_is_declared(unit: RTLUnitSyntax, signal: str) -> bool:
    header = [token.text for token in unit.header]
    for index, token in enumerate(header):
        if token != "output":
            continue
        stop = next(
            (
                position
                for position in range(index + 1, len(header))
                if header[position] in {",", ")"}
            ),
            len(header),
        )
        if signal in header[index + 1 : stop]:
            return True
    return False


def _event_clock(unit: RTLUnitSyntax) -> str | None:
    body = [token.text for token in unit.body]
    positions = [index for index, value in enumerate(body) if value == "always_ff"]
    if len(positions) != 1:
        return None
    index = positions[0] + 1
    if index >= len(body) or body[index] != "@":
        return None
    index += 1
    if index >= len(body) or body[index] != "(":
        return None
    event: list[str] = []
    depth = 0
    for value in body[index:]:
        if value == "(":
            depth += 1
        elif value == ")":
            depth -= 1
            if depth == 0:
                break
        event.append(value)
    if len(event) != 3 or event[1] != "posedge" or event[0] != "(":
        return None
    return event[2]


def _validate_source(source_text: str, rtl: RTLFileIR, binding: PropertyBinding) -> RTLUnitSyntax:
    if not isinstance(source_text, str):
        raise ValueError("Formal source must be text")
    try:
        source_bytes = source_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as error:
        raise ValueError("Formal source must be valid UTF-8 text") from error
    if not source_bytes or len(source_bytes) > MAX_FORMAL_SOURCE_BYTES:
        raise ValueError("Formal source is empty or exceeds the 2 MiB limit")
    if "\x00" in source_text:
        raise ValueError("Formal source contains a NUL character")
    if not isinstance(rtl, RTLFileIR) or rtl.path != binding.source_path:
        raise ValueError("Formal RTL IR path does not match the property binding")
    if rtl.directives:
        raise ValueError("Formal source directives and include expansion are unsupported")
    if rtl.omitted_units or len(rtl.units) != 1:
        raise ValueError("Exactly one complete RTL module is supported")
    unit = rtl.units[0]
    if unit.kind != "module" or unit.name != binding.module_name:
        raise ValueError("The selected formal module does not match the property binding")
    if unit.name == "fuse_formal_top":
        raise ValueError("The source module name conflicts with the generated harness top")
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    if source_hash != binding.source_sha256:
        raise ValueError("Formal source fingerprint does not match the property binding")
    if _event_clock(unit) != binding.clock_signal:
        raise ValueError("Formal module must use the bound single positive-edge clock")
    if not _output_is_declared(unit, binding.target_signal):
        raise ValueError("The bound target must be an explicit module output")
    unit_tokens = (*unit.header, *unit.body)
    if any(
        token.kind.casefold() == "number" and _UNKNOWN_LITERAL.fullmatch(token.text)
        for token in unit_tokens
    ):
        raise ValueError("Four-state X/Z numeric literals are unsupported")
    if any(token.text.casefold() in _FORMAL_SOURCE_FEATURES for token in unit_tokens):
        raise ValueError("Source-owned formal properties or synthesis attributes are unsupported")
    return unit


def prepare_sby_input(
    source_text: str,
    rtl: RTLFileIR,
    binding: PropertyBinding,
    *,
    bound: int,
    solver: Literal["z3", "cvc5"],
) -> PreparedSbyInput:
    """Build a fixed top-level harness and SBY BMC configuration for one binding."""
    if not isinstance(binding, PropertyBinding):
        raise ValueError("A validated formal property binding is required")
    if binding.property_id != "FUSE-PROP-RTL-DEBUG-AUTH@1":
        raise ValueError("The selected formal property is unsupported by this SBY adapter")
    if type(bound) is not int or not 1 <= bound <= MAX_FORMAL_BOUND:
        raise ValueError(f"Formal BMC depth must be from 1 to {MAX_FORMAL_BOUND}")
    if not isinstance(solver, str) or solver not in _SUPPORTED_SOLVERS:
        raise ValueError("Formal SBY solver must be z3 or cvc5")
    unit = _validate_source(source_text, rtl, binding)
    model = lower_rtl_transition(
        unit, target_signal=binding.target_signal, guard_signal=binding.guard_signal
    )
    if model.initial_value is not False or model.initial_inputs != ((binding.reset_signal, False),):
        raise ValueError("Formal source must implement the bound active-low synchronous reset")
    if tuple(model.input_signals) != tuple(sorted(model.input_signals)):
        raise ValueError("Formal module input ordering is not deterministic")
    input_signals = tuple(model.input_signals)
    source_hash = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
    harness = _render_harness(binding, input_signals)
    engine_depth = bound + 1
    config = _render_config(
        bound=engine_depth, solver=solver, timeout_seconds=MAX_SBY_TIMEOUT_SECONDS
    )
    fingerprint_material = (
        _MODEL_DOMAIN
        + source_hash.encode("ascii")
        + b"\0"
        + binding.property_id.encode("ascii")
        + b"\0"
        + harness.encode("utf-8")
        + b"\0"
        + str(bound).encode("ascii")
    )
    return PreparedSbyInput(
        design_text=source_text,
        harness_text=harness,
        config_text=config,
        source_sha256=source_hash,
        model_fingerprint=hashlib.sha256(fingerprint_material).hexdigest(),
        module_name=unit.name,
        input_signals=input_signals,
        bound=bound,
        engine_depth=engine_depth,
        solver=solver,
        binding=binding,
    )


def _validate_prepared(prepared: PreparedSbyInput) -> None:
    if (
        type(prepared.bound) is not int
        or not 1 <= prepared.bound <= MAX_FORMAL_BOUND
        or prepared.engine_depth != prepared.bound + 1
        or not isinstance(prepared.solver, str)
        or prepared.solver not in _SUPPORTED_SOLVERS
        or not isinstance(prepared.binding, PropertyBinding)
        or prepared.module_name != prepared.binding.module_name
    ):
        raise ValueError("Prepared formal input metadata is invalid")
    source_hash = hashlib.sha256(prepared.design_text.encode("utf-8")).hexdigest()
    if source_hash != prepared.source_sha256 or source_hash != prepared.binding.source_sha256:
        raise ValueError("Prepared formal source fingerprint is inconsistent")
    if (
        not isinstance(prepared.input_signals, tuple)
        or any(
            not isinstance(name, str) or _RTL_IDENTIFIER.fullmatch(name) is None
            for name in prepared.input_signals
        )
        or prepared.input_signals != tuple(sorted(set(prepared.input_signals)))
        or prepared.binding.clock_signal in prepared.input_signals
        or not {prepared.binding.guard_signal, prepared.binding.reset_signal}.issubset(
            prepared.input_signals
        )
    ):
        raise ValueError("Prepared formal input ports are inconsistent")
    if prepared.harness_text != _render_harness(prepared.binding, prepared.input_signals):
        raise ValueError("Prepared formal harness differs from the fixed property template")
    expected_config = _render_config(
        bound=prepared.engine_depth,
        solver=prepared.solver,
        timeout_seconds=MAX_SBY_TIMEOUT_SECONDS,
    )
    if prepared.config_text != expected_config:
        raise ValueError("Prepared SBY configuration differs from the fixed BMC template")
    fingerprint_material = (
        _MODEL_DOMAIN
        + source_hash.encode("ascii")
        + b"\0"
        + prepared.binding.property_id.encode("ascii")
        + b"\0"
        + prepared.harness_text.encode("utf-8")
        + b"\0"
        + str(prepared.bound).encode("ascii")
    )
    if hashlib.sha256(fingerprint_material).hexdigest() != prepared.model_fingerprint:
        raise ValueError("Prepared formal model fingerprint is inconsistent")


def parse_sby_status(status_text: str) -> Literal["PASS", "FAIL", "UNKNOWN", "ERROR"]:
    """Parse a canonical one-line SBY status file, never process stdout."""
    if not isinstance(status_text, str):
        raise ValueError("SymbiYosys status text is invalid or too large")
    try:
        if len(status_text.encode("utf-8", errors="strict")) > MAX_SBY_STATUS_BYTES:
            raise ValueError("SymbiYosys status text is invalid or too large")
    except UnicodeEncodeError as error:
        raise ValueError("SymbiYosys status text is invalid or too large") from error
    lines = [line.strip() for line in status_text.splitlines() if line.strip()]
    match = _SBY_STATUS_LINE.fullmatch(lines[0]) if len(lines) == 1 else None
    if match is None:
        raise ValueError("SymbiYosys status file is not canonical")
    return match.group(1)  # type: ignore[return-value]


def _tool_environment(
    executables: tuple[str, ...], *, toolchain_root: Path | None, target: Path | None
) -> dict[str, str]:
    paths = [str(Path(executable).resolve().parent) for executable in executables]
    root: Path | None = None
    lib_dir: Path | None = None
    if toolchain_root is not None:
        root = toolchain_root.expanduser().resolve(strict=True)
        bin_dir = (root / "bin").resolve(strict=True)
        lib_dir = (root / "lib").resolve(strict=True)
        if not bin_dir.is_dir() or not lib_dir.is_dir():
            raise ValueError("Formal toolchain root must contain bin and lib directories")
        trusted_roots = [Path.cwd().resolve()]
        if target is not None:
            resolved_target = target.expanduser().resolve()
            trusted_roots.append(
                resolved_target.parent if resolved_target.is_file() else resolved_target
            )
        if any(
            _path_is_within(root, untrusted_root)
            or _path_is_within(bin_dir, untrusted_root)
            or _path_is_within(lib_dir, untrusted_root)
            for untrusted_root in trusted_roots
        ):
            raise ValueError("Formal toolchain paths must be outside the current and target trees")
        paths[:0] = [str(bin_dir), str(lib_dir)]
    system_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if system_root and (Path(system_root) / "System32").is_dir():
        paths.append(str(Path(system_root) / "System32"))
    path_value = os.pathsep.join(dict.fromkeys(paths))
    overrides = {"PATH": path_value}
    if root is not None:
        assert lib_dir is not None
        overrides["YOSYSHQ_ROOT"] = str(root)
        python_path = lib_dir / ("python3.exe" if os.name == "nt" else "python3")
        if python_path.is_file():
            resolved_python = resolve_host_executable(str(python_path), target=target)
            if resolved_python is None:
                raise ValueError("Formal toolchain Python path is unsafe")
            overrides["PYTHON_EXECUTABLE"] = resolved_python
    return overrides


def _within_workspace(path: Path, workspace: Path) -> bool:
    try:
        resolved_path = path.resolve(strict=True)
        resolved_workspace = workspace.resolve(strict=True)
        resolved_path.relative_to(resolved_workspace)
    except (OSError, RuntimeError, ValueError):
        return False
    return path.is_file() and not path.is_symlink()


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve(strict=True).relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        return False
    return True


def _base_result(
    status: Literal["ERROR", "TIMEOUT", "UNSUPPORTED"],
    prepared: PreparedSbyInput,
    *,
    timeout_seconds: int,
    started: float,
    diagnostic_code: str,
) -> SbyRunResult:
    return SbyRunResult(
        native_status=status,
        bound=prepared.bound,
        engine_depth=prepared.engine_depth,
        solver=prepared.solver,
        sby_version=None,
        solver_version=None,
        yosys_version=None,
        return_code=None,
        elapsed_seconds=max(0.0, time.monotonic() - started),
        timeout_seconds=timeout_seconds,
        diagnostic_code=diagnostic_code,
    )


def _inspect_yosys_version(executable: str, environment: dict[str, str]) -> str | None:
    try:
        process = run_bounded_host_tool(
            [executable, "-V"],
            timeout=3,
            output_limit_bytes=2048,
            environment_overrides=environment,
        )
    except (OSError, subprocess.TimeoutExpired, AnalyzerOutputLimitError):
        return None
    if process.returncode != 0:
        return None
    lines = (process.stdout or process.stderr).strip().splitlines()
    return lines[0][:120] if lines else None


def run_sby_validation(
    prepared: PreparedSbyInput,
    *,
    timeout_seconds: int = DEFAULT_SBY_TIMEOUT_SECONDS,
    target: Path | None = None,
    toolchain_root: Path | None = None,
) -> SbyRunResult:
    """Run exactly ``sby -f formal.sby`` using the bounded FUSE host runner."""
    if not isinstance(prepared, PreparedSbyInput):
        raise ValueError("A prepared bounded SymbiYosys input is required")
    try:
        _validate_prepared(prepared)
    except (AttributeError, UnicodeError, ValueError):
        raise ValueError("Prepared SymbiYosys input failed integrity validation") from None
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SBY_TIMEOUT_SECONDS:
        raise ValueError(f"SymbiYosys timeout must be from 1 to {MAX_SBY_TIMEOUT_SECONDS} seconds")
    started = time.monotonic()
    search_path: str | None = None
    try:
        if toolchain_root is not None:
            root = toolchain_root.expanduser().resolve(strict=True)
            search_path = str(root / "bin")
        sby_executable = resolve_host_executable("sby", search_path=search_path, target=target)
        yosys_executable = resolve_host_executable("yosys", search_path=search_path, target=target)
        solver_executable = resolve_host_executable(
            prepared.solver, search_path=search_path, target=target
        )
    except (OSError, RuntimeError, ValueError):
        return _base_result(
            "UNSUPPORTED",
            prepared,
            timeout_seconds=timeout_seconds,
            started=started,
            diagnostic_code="unsafe-toolchain-path",
        )
    if not all((sby_executable, yosys_executable, solver_executable)):
        return _base_result(
            "UNSUPPORTED",
            prepared,
            timeout_seconds=timeout_seconds,
            started=started,
            diagnostic_code="formal-tool-not-found",
        )
    assert (
        sby_executable is not None
        and yosys_executable is not None
        and solver_executable is not None
    )
    executables = (sby_executable, yosys_executable, solver_executable)
    try:
        environment = _tool_environment(executables, toolchain_root=toolchain_root, target=target)
        sby_version = inspect_tool_version(sby_executable)
        yosys_version = _inspect_yosys_version(yosys_executable, environment)
        solver_version = inspect_tool_version(solver_executable)
    except (OSError, RuntimeError, ValueError):
        return _base_result(
            "ERROR",
            prepared,
            timeout_seconds=timeout_seconds,
            started=started,
            diagnostic_code="formal-tool-version-error",
        )

    try:
        with tempfile.TemporaryDirectory(prefix="vigil-fuse-sby-") as temporary:
            workspace = Path(temporary)
            assert_no_path_aliases(workspace)
            untrusted_roots = [Path.cwd().resolve()]
            if target is not None:
                resolved_target = target.expanduser().resolve()
                untrusted_roots.append(
                    resolved_target.parent if resolved_target.is_file() else resolved_target
                )
            if any(_path_is_within(workspace, root) for root in untrusted_roots):
                raise OSError(
                    "Formal temporary workspace must be outside the current and target trees"
                )
            design_path = safe_write_text(workspace / "design.sv", prepared.design_text)
            safe_write_text(workspace / "harness.sv", prepared.harness_text)
            safe_write_text(workspace / "formal.sby", prepared.config_text)
            if design_path.resolve() == Path(prepared.binding.source_path).resolve():
                raise OSError("Formal temporary source aliases the selected target")
            command = [sby_executable, "-f", "formal.sby"]
            try:
                process = run_bounded_host_tool(
                    command,
                    timeout=timeout_seconds,
                    output_limit_bytes=MAX_SBY_OUTPUT_BYTES,
                    cwd=workspace,
                    environment_overrides=environment,
                )
            except subprocess.TimeoutExpired:
                return _base_result(
                    "TIMEOUT",
                    prepared,
                    timeout_seconds=timeout_seconds,
                    started=started,
                    diagnostic_code="formal-run-timeout",
                )
            except AnalyzerOutputLimitError:
                return _base_result(
                    "ERROR",
                    prepared,
                    timeout_seconds=timeout_seconds,
                    started=started,
                    diagnostic_code="formal-output-limit",
                )
            except OSError:
                return _base_result(
                    "ERROR",
                    prepared,
                    timeout_seconds=timeout_seconds,
                    started=started,
                    diagnostic_code="formal-tool-execution-error",
                )
            status_path = workspace / "formal" / "status"
            if not _within_workspace(status_path, workspace):
                return SbyRunResult(
                    native_status="ERROR",
                    bound=prepared.bound,
                    engine_depth=prepared.engine_depth,
                    solver=prepared.solver,
                    sby_version=sby_version,
                    solver_version=solver_version,
                    yosys_version=yosys_version,
                    return_code=process.returncode,
                    elapsed_seconds=max(0.0, time.monotonic() - started),
                    timeout_seconds=timeout_seconds,
                    diagnostic_code="formal-status-missing-or-unsafe",
                )
            status_diagnostic: str | None = None
            try:
                with status_path.open("rb") as stream:
                    status_bytes = stream.read(MAX_SBY_STATUS_BYTES + 1)
                if len(status_bytes) > MAX_SBY_STATUS_BYTES:
                    status = "ERROR"
                    status_diagnostic = "formal-status-too-large"
                else:
                    status = parse_sby_status(status_bytes.decode("utf-8", errors="strict"))
            except (OSError, UnicodeError, ValueError):
                status = "ERROR"
                status_diagnostic = "formal-status-invalid"
            if status == "PASS" and process.returncode != 0:
                status = "ERROR"
                status_diagnostic = "formal-status-exit-mismatch"
            elif status == "ERROR" and status_diagnostic is None:
                status_diagnostic = "formal-tool-reported-error"
            trace_path: str | None = None
            trace_bytes: bytes | None = None
            trace_hash: str | None = None
            diagnostic = status_diagnostic
            if status == "FAIL":
                candidate_trace = workspace / "formal" / "engine_0" / "trace.vcd"
                if not _within_workspace(candidate_trace, workspace):
                    status = "ERROR"
                    diagnostic = "counterexample-trace-missing-or-unsafe"
                else:
                    with candidate_trace.open("rb") as stream:
                        trace_bytes = stream.read(MAX_SBY_TRACE_BYTES + 1)
                    if not trace_bytes:
                        status = "ERROR"
                        diagnostic = "counterexample-trace-empty"
                        trace_bytes = None
                    elif len(trace_bytes) > MAX_SBY_TRACE_BYTES:
                        status = "ERROR"
                        diagnostic = "counterexample-trace-too-large"
                        trace_bytes = None
                    else:
                        trace_hash = hashlib.sha256(trace_bytes).hexdigest()
                        trace_path = "formal/engine_0/trace.vcd"
            return SbyRunResult(
                native_status=status,  # type: ignore[arg-type]
                bound=prepared.bound,
                engine_depth=prepared.engine_depth,
                solver=prepared.solver,
                sby_version=sby_version,
                solver_version=solver_version,
                yosys_version=yosys_version,
                return_code=process.returncode,
                elapsed_seconds=max(0.0, time.monotonic() - started),
                timeout_seconds=timeout_seconds,
                diagnostic_code=diagnostic,
                trace_relative_path=trace_path,
                trace_bytes=trace_bytes,
                trace_sha256=trace_hash,
            )
    except (OSError, RuntimeError, ValueError):
        return _base_result(
            "ERROR",
            prepared,
            timeout_seconds=timeout_seconds,
            started=started,
            diagnostic_code="formal-workspace-error",
        )


def _trace_samples(
    raw_trace: bytes, binding: PropertyBinding, *, maximum_step: int
) -> tuple[tuple[FormalTraceSample, ...], int]:
    if not isinstance(raw_trace, bytes) or not raw_trace or len(raw_trace) > MAX_SBY_TRACE_BYTES:
        raise ValueError("VCD trace is empty or exceeds its 2 MiB size limit")
    try:
        text = raw_trace.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("VCD trace is not valid UTF-8") from error
    lines = text.splitlines()
    if len(lines) > MAX_VCD_LINES:
        raise ValueError("VCD trace exceeds its line limit")

    scope_stack: list[str] = []
    declarations: dict[str, int] = {}
    selected_ids: dict[str, str] = {}
    selected_names = {
        binding.target_signal: "target",
        binding.guard_signal: "guard",
        binding.reset_signal: "reset",
    }
    step_id: str | None = None
    variable_count = 0
    header_end_index: int | None = None

    for line_index, line in enumerate(lines):
        if len(line) > MAX_VCD_LINE_LENGTH:
            raise ValueError("VCD trace contains an oversized line")
        stripped = line.strip()
        if not stripped:
            continue
        fields = stripped.split()
        if fields[0] == "$scope":
            if len(fields) != 4 or fields[3] != "$end" or len(scope_stack) >= MAX_VCD_SCOPE_DEPTH:
                raise ValueError("VCD scope declaration is malformed or too deep")
            scope_stack.append(fields[2])
        elif fields[0] == "$upscope":
            if fields != ["$upscope", "$end"] or not scope_stack:
                raise ValueError("VCD scope nesting is malformed")
            scope_stack.pop()
        elif fields[0] == "$var":
            if len(fields) < 6 or fields[-1] != "$end":
                raise ValueError("VCD variable declaration is malformed")
            variable_count += 1
            if variable_count > MAX_VCD_SIGNALS:
                raise ValueError("VCD trace exceeds the 128 signal limit")
            try:
                width = int(fields[2])
            except ValueError as error:
                raise ValueError("VCD variable width is invalid") from error
            identifier, reference = fields[3], fields[4]
            if width < 1 or not identifier or any(character.isspace() for character in identifier):
                raise ValueError("VCD variable metadata is invalid")
            previous_width = declarations.get(identifier)
            if previous_width is not None and previous_width != width:
                raise ValueError("VCD aliases disagree about signal width")
            declarations[identifier] = width
            if reference == "smt_step":
                if step_id is not None and step_id != identifier:
                    raise ValueError("VCD trace contains ambiguous smt_step variables")
                step_id = identifier
            if tuple(scope_stack) == ("fuse_formal_top",) and reference in selected_names:
                if width != 1:
                    raise ValueError("VCD property signals must be scalar")
                logical_name = selected_names[reference]
                previous_id = selected_ids.get(logical_name)
                if previous_id is not None and previous_id != identifier:
                    raise ValueError("VCD property signal declaration is ambiguous")
                selected_ids[logical_name] = identifier
        elif fields == ["$enddefinitions", "$end"]:
            if scope_stack:
                raise ValueError("VCD scope nesting is incomplete")
            header_end_index = line_index
            break
        elif fields[0] in {"$version", "$timescale", "$date", "$comment"}:
            if fields[-1] != "$end":
                raise ValueError("Multi-line VCD header directives are unsupported")
        else:
            raise ValueError("VCD trace has an unsupported header directive")

    if header_end_index is None:
        raise ValueError("VCD trace is missing enddefinitions")
    if step_id is None or any(name not in selected_ids for name in ("target", "guard", "reset")):
        raise ValueError("VCD trace is missing smt_step or a bound property signal")
    if step_id in selected_ids.values():
        raise ValueError("VCD smt_step cannot alias a property signal")

    values_by_id: dict[str, str] = {}
    seen_selected: set[str] = set()
    samples: list[FormalTraceSample] = []
    current_time: int | None = None
    current_step: int | None = None
    group_step_changed = False
    value_change_count = 0

    def finish_time_group() -> None:
        if not group_step_changed:
            return
        if current_step is None or current_step > maximum_step:
            raise ValueError("VCD trace step exceeds the recorded semantic bound")
        expected_step = len(samples)
        if current_step != expected_step:
            raise ValueError("VCD smt_step values must start at zero and be contiguous")
        samples.append(
            FormalTraceSample(
                step=current_step,
                target=values_by_id.get(selected_ids["target"], "x"),  # type: ignore[arg-type]
                guard=values_by_id.get(selected_ids["guard"], "x"),  # type: ignore[arg-type]
                reset=values_by_id.get(selected_ids["reset"], "x"),  # type: ignore[arg-type]
            )
        )

    for line in lines[header_end_index + 1 :]:
        if len(line) > MAX_VCD_LINE_LENGTH:
            raise ValueError("VCD trace contains an oversized line")
        stripped = line.strip()
        if not stripped:
            continue
        timestamp_match = _VCD_TIME.fullmatch(stripped)
        if timestamp_match is not None:
            timestamp = int(timestamp_match.group(1))
            if current_time is not None:
                if timestamp < current_time:
                    raise ValueError("VCD timestamps must be nondecreasing")
                finish_time_group()
            current_time = timestamp
            group_step_changed = False
            continue
        if stripped.startswith("$"):
            if stripped in {"$dumpvars", "$dumpall", "$dumpoff", "$dumpon", "$end"}:
                continue
            if stripped.startswith("$comment ") and stripped.endswith(" $end"):
                continue
            raise ValueError("VCD trace contains an unsupported value directive")
        if current_time is None:
            raise ValueError("VCD value changes require an initial timestamp")

        simple_match = _VCD_SIMPLE_VALUE.fullmatch(stripped)
        vector_match = _VCD_VECTOR_VALUE.fullmatch(stripped)
        if simple_match is not None:
            value = simple_match.group(1).casefold()
            identifier = simple_match.group(2)
            bits = value
        elif vector_match is not None:
            bits = vector_match.group(1).casefold()
            identifier = vector_match.group(2)
            value = bits[-1]
        else:
            raise ValueError("VCD value change is malformed")
        if identifier not in declarations:
            raise ValueError("VCD value change references an undeclared identifier")
        width = declarations[identifier]
        value_change_count += 1
        if value_change_count > MAX_VCD_LINES:
            raise ValueError("VCD trace exceeds its value-change limit")
        if identifier == step_id:
            if any(bit not in "01" for bit in bits) or len(bits) > width:
                raise ValueError("VCD smt_step is not a bounded two-state integer")
            next_step = int(bits, 2)
            if next_step != current_step:
                current_step = next_step
                group_step_changed = True
        if identifier in selected_ids.values():
            if width != 1 or len(bits) != 1 or value not in "01xz":
                raise ValueError("VCD property value is not one four-state scalar")
            values_by_id[identifier] = value
            seen_selected.add(identifier)
        elif len(bits) > width or any(bit not in "01xz" for bit in bits):
            raise ValueError("VCD value width or alphabet is invalid")
    if current_time is not None:
        finish_time_group()
    if any(identifier not in seen_selected for identifier in selected_ids.values()):
        raise ValueError("VCD trace does not contain values for every bound property signal")
    if not 2 <= len(samples) <= maximum_step + 1:
        raise ValueError("VCD trace has too few or too many sampled cycles")
    violation_step = next(
        (
            sample.step
            for sample in samples[1:]
            if sample.target == "1" and samples[sample.step - 1].guard == "0"
        ),
        None,
    )
    if violation_step is None:
        raise ValueError("VCD counterexample does not demonstrate the bound property violation")
    return tuple(samples), violation_step


def normalize_sby_trace(result: SbyRunResult, binding: PropertyBinding) -> FormalTraceSummary:
    """Parse a bounded SBY counterexample into deterministic property samples."""
    if not isinstance(result, SbyRunResult) or not isinstance(binding, PropertyBinding):
        raise ValueError("A SymbiYosys run and validated property binding are required")
    if (
        result.native_status != "FAIL"
        or result.trace_bytes is None
        or result.trace_relative_path != "formal/engine_0/trace.vcd"
        or result.engine_depth != result.bound + 1
        or type(result.bound) is not int
        or not 1 <= result.bound <= MAX_FORMAL_BOUND
    ):
        raise ValueError("Trace normalization requires a bounded SBY FAIL result and trace")
    digest = hashlib.sha256(result.trace_bytes).hexdigest()
    if result.trace_sha256 != digest:
        raise ValueError("SBY trace digest does not match its raw VCD bytes")
    samples, violation_step = _trace_samples(result.trace_bytes, binding, maximum_step=result.bound)
    return FormalTraceSummary(
        trace_sha256=digest,
        samples=samples,
        violation_step=violation_step,
    )


def build_sby_artifact(
    prepared: PreparedSbyInput,
    result: SbyRunResult,
    *,
    validation_id: str,
    finding_fingerprint: str | None = None,
) -> FormalValidationArtifact:
    """Create a path-free artifact and drop raw VCD bytes from its serialized form."""
    _validate_prepared(prepared)
    if not isinstance(result, SbyRunResult):
        raise ValueError("A SymbiYosys backend run is required")
    if (
        result.bound != prepared.bound
        or result.engine_depth != prepared.engine_depth
        or result.solver != prepared.solver
        or result.native_status
        not in {"PASS", "FAIL", "UNKNOWN", "ERROR", "TIMEOUT", "UNSUPPORTED"}
        or not isinstance(result.elapsed_seconds, (int, float))
        or not math.isfinite(result.elapsed_seconds)
        or result.elapsed_seconds < 0
        or type(result.timeout_seconds) is not int
        or not 1 <= result.timeout_seconds <= MAX_SBY_TIMEOUT_SECONDS
    ):
        raise ValueError("SymbiYosys backend run metadata does not match the prepared input")
    trace: FormalTraceSummary | None = None
    model_complete = True
    diagnostic_code = result.diagnostic_code
    if result.native_status == "FAIL":
        try:
            trace = normalize_sby_trace(result, prepared.binding)
        except ValueError:
            model_complete = False
            diagnostic_code = diagnostic_code or "counterexample-trace-invalid"
    elif result.trace_bytes is not None or result.trace_relative_path is not None:
        raise ValueError("Only a native SBY FAIL result may carry a counterexample trace")
    backend_run = FormalBackendRun(
        backend="symbiyosys",
        backend_version=result.sby_version or "NOT_AVAILABLE",
        method="bounded-model-checking",
        native_status=result.native_status,
        bound=result.bound,
        engine_depth=result.engine_depth,
        model_fingerprint=prepared.model_fingerprint,
        assumptions=prepared.binding.assumptions,
        runtime_ms=min(300_000, max(0, round(result.elapsed_seconds * 1000))),
        timeout_ms=result.timeout_seconds * 1000,
        model_complete=model_complete,
        solver_id=result.solver,
        solver_version=result.solver_version,
        diagnostic_code=diagnostic_code,
        yosys_version=result.yosys_version,
    )
    return FormalValidationArtifact(
        validation_id=validation_id,
        binding=prepared.binding,
        model_fingerprint=prepared.model_fingerprint,
        backend_runs=(backend_run,),
        finding_fingerprint=finding_fingerprint,
        trace=trace,
    )
