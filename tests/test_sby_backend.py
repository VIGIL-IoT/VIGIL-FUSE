from __future__ import annotations

import hashlib
import subprocess
import time
from dataclasses import replace
from pathlib import Path

import pytest

from vigil_fuse.formal_contracts import PropertyBinding, StructuralEvidence, get_property_definition
from vigil_fuse.parsers.antlr.systemverilog.adapter import parse_systemverilog
from vigil_fuse.sby_backend import (
    MAX_SBY_OUTPUT_BYTES,
    parse_sby_status,
    prepare_sby_input,
    run_sby_validation,
)


PROPERTY_ID = "FUSE-PROP-RTL-DEBUG-AUTH@1"
FIXTURE = Path(__file__).parent / "fixtures" / "formal_hardware" / "debug_control.sv"


def _parse(source: str, path: str = "rtl/debug_control.sv"):
    parsed = parse_systemverilog(source, path, deadline=time.monotonic() + 3)
    assert parsed.value is not None
    return parsed.value


def _binding(source: str, **overrides: object) -> PropertyBinding:
    source_path = str(overrides.get("source_path", "rtl/debug_control.sv"))
    source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    candidate_hash = "b" * 64
    module = str(overrides.get("module_name", "debug_control"))
    target = str(overrides.get("target_signal", "debug_enable"))
    guard = str(overrides.get("guard_signal", "auth_ok"))
    clock = str(overrides.get("clock_signal", "clk"))
    reset = str(overrides.get("reset_signal", "rst_n"))
    common = {
        "source_path": source_path,
        "source_sha256": source_hash,
        "candidate_fingerprint": candidate_hash,
        "module_name": module,
        "target_signal": target,
    }
    evidence = (
        StructuralEvidence(kind="debug-control-path", source_signal="debug_req", **common),
        StructuralEvidence(kind="authorization-guard", source_signal=guard, **common),
        StructuralEvidence(kind="clocked-target", source_signal=clock, **common),
        StructuralEvidence(kind="synchronous-reset", source_signal=reset, **common),
    )
    values: dict[str, object] = {
        "property_id": PROPERTY_ID,
        "candidate_id": "candidate-debug-1",
        "candidate_fingerprint": candidate_hash,
        "source_path": source_path,
        "source_sha256": source_hash,
        "module_name": module,
        "target_signal": target,
        "guard_signal": guard,
        "clock_signal": clock,
        "reset_signal": reset,
        "reset_polarity": "active-low",
        "reset_style": "synchronous",
        "structural_evidence": evidence,
        "assumptions": get_property_definition(PROPERTY_ID).assumptions,
    }
    values.update(overrides)
    return PropertyBinding(**values)  # type: ignore[arg-type]


@pytest.fixture
def source() -> str:
    return FIXTURE.read_text(encoding="utf-8")


def test_generated_sby_input_is_deterministic_and_does_not_edit_source(source: str) -> None:
    before = source
    rtl = _parse(source)
    binding = _binding(source)

    first = prepare_sby_input(source, rtl, binding, bound=4, solver="z3")
    second = prepare_sby_input(source, rtl, binding, bound=4, solver="z3")

    assert first == second
    assert first.design_text == before
    assert FIXTURE.read_text(encoding="utf-8") == before
    assert "mode bmc" in first.config_text
    assert "depth 5" in first.config_text
    assert "smtbmc z3" in first.config_text
    assert "read -formal -sv design.sv harness.sv" in first.config_text
    assert "assume (!rst_n);" in first.harness_text
    assert "assert (!debug_enable || $past(auth_ok));" in first.harness_text
    assert "(* anyseq *) reg auth_ok;" in first.harness_text
    assert first.input_signals == ("auth_ok", "debug_req", "rst_n")


@pytest.mark.parametrize(
    ("source_change", "binding_change"),
    [
        ("", {"clock_signal": "wrong_clk"}),
        ("", {"reset_signal": "wrong_rst_n"}),
        ("", {"reset_style": "asynchronous"}),
        ("", {"reset_polarity": "active-high"}),
        ("", {"source_path": "rtl/other.sv"}),
    ],
)
def test_binding_must_match_selected_source_clock_and_sync_reset(
    source: str, source_change: str, binding_change: dict[str, object]
) -> None:
    selected_source = source + source_change
    with pytest.raises(ValueError):
        prepare_sby_input(
            selected_source,
            _parse(selected_source),
            _binding(selected_source, **binding_change),
            bound=3,
            solver="z3",
        )


@pytest.mark.parametrize(
    "source_change",
    [
        '`include "external.svh"\n',
        "`define ENABLE_DEBUG 1\n",
        "module unrelated; endmodule\n",
        "module debug_control (input logic clk, input logic rst_n, input logic auth_ok, input logic debug_req, output logic debug_enable);\n"
        "always_ff @(posedge clk or negedge rst_n) begin if (!rst_n) debug_enable <= 1'b0; else debug_enable <= auth_ok && debug_req; end endmodule",
        "module debug_control (input logic clk, input logic rst_n, input logic auth_ok, input logic debug_req, output logic debug_enable);\n"
        "always_ff @(posedge clk) begin if (!rst_n) debug_enable <= 1'bx; else debug_enable <= auth_ok && debug_req; end endmodule",
    ],
)
def test_unsupported_directives_modules_reset_styles_and_xz_are_rejected(
    source: str, source_change: str
) -> None:
    selected_source = (
        source_change + source
        if source_change.startswith("`")
        else source + source_change
        if source_change == "module unrelated; endmodule\n"
        else source_change
    )
    binding = _binding(selected_source)
    with pytest.raises(ValueError):
        prepare_sby_input(selected_source, _parse(selected_source), binding, bound=4, solver="z3")


def test_multiple_clocked_processes_are_rejected(source: str) -> None:
    selected_source = source.replace("endmodule", "    always_ff @(posedge aux_clk) begin end\nendmodule")
    binding = _binding(selected_source)

    with pytest.raises(ValueError):
        prepare_sby_input(
            selected_source, _parse(selected_source), binding, bound=4, solver="z3"
        )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("PASS\n", "PASS"),
        ("PASS 0 0\n", "PASS"),
        ("FAIL 0 3\n", "FAIL"),
        ("UNKNOWN 0 0\n", "UNKNOWN"),
        ("ERROR 0 0\n", "ERROR"),
    ],
)
def test_native_sby_status_is_parsed_exactly(text: str, expected: str) -> None:
    assert parse_sby_status(text) == expected


@pytest.mark.parametrize("text", ["", "PASS\nFAIL\n", "PASSING\n", "pass extra\n", "DONE (PASS)\n"])
def test_ambiguous_or_noncanonical_sby_status_is_rejected(text: str) -> None:
    with pytest.raises(ValueError):
        parse_sby_status(text)


def test_runner_uses_fixed_argv_caps_and_removes_success_workspace(
    source: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import vigil_fuse.sby_backend as backend

    prepared = prepare_sby_input(source, _parse(source), _binding(source), bound=2, solver="cvc5")
    observed: dict[str, object] = {}

    monkeypatch.setattr(backend, "resolve_host_executable", lambda name, **kwargs: f"C:/safe/{Path(name).stem}.exe")
    monkeypatch.setattr(backend, "inspect_tool_version", lambda executable: "test-version")
    monkeypatch.setattr(backend, "_inspect_yosys_version", lambda executable, environment: "Yosys test")

    def fake_run(command, *, timeout, output_limit_bytes, cwd, environment_overrides):
        observed.update(
            command=command,
            timeout=timeout,
            output_limit_bytes=output_limit_bytes,
            cwd=cwd,
            environment_overrides=environment_overrides,
            config=(cwd / "formal.sby").read_text(encoding="utf-8"),
        )
        (cwd / "formal").mkdir()
        (cwd / "formal" / "status").write_text("PASS\n", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(backend, "run_bounded_host_tool", fake_run)
    result = run_sby_validation(prepared, timeout_seconds=7, target=tmp_path / "target")

    assert observed["command"] == ["C:/safe/sby.exe", "-f", "formal.sby"]
    assert observed["timeout"] == 7
    assert observed["output_limit_bytes"] == MAX_SBY_OUTPUT_BYTES
    assert "smtbmc cvc5" in observed["config"]
    assert result.native_status == "PASS"
    assert not Path(observed["cwd"]).exists()


def test_runner_maps_timeout_and_cleans_workspace(
    source: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import vigil_fuse.sby_backend as backend

    prepared = prepare_sby_input(source, _parse(source), _binding(source), bound=2, solver="z3")
    observed: dict[str, Path] = {}
    monkeypatch.setattr(backend, "resolve_host_executable", lambda name, **kwargs: f"C:/safe/{Path(name).name}")
    monkeypatch.setattr(backend, "inspect_tool_version", lambda executable: "test-version")
    monkeypatch.setattr(backend, "_inspect_yosys_version", lambda executable, environment: "Yosys test")

    def fake_timeout(command, *, timeout, output_limit_bytes, cwd, environment_overrides):
        observed["cwd"] = cwd
        raise subprocess.TimeoutExpired(command, timeout)

    monkeypatch.setattr(backend, "run_bounded_host_tool", fake_timeout)
    result = run_sby_validation(prepared, timeout_seconds=3, target=tmp_path / "target")

    assert result.native_status == "TIMEOUT"
    assert not observed["cwd"].exists()


def test_runner_maps_output_limit_and_cleans_workspace(
    source: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import vigil_fuse.sby_backend as backend
    from vigil_fuse.analyzer_runtime import AnalyzerOutputLimitError

    prepared = prepare_sby_input(source, _parse(source), _binding(source), bound=2, solver="z3")
    observed: dict[str, Path] = {}
    monkeypatch.setattr(backend, "resolve_host_executable", lambda name, **kwargs: f"C:/safe/{Path(name).stem}.exe")
    monkeypatch.setattr(backend, "inspect_tool_version", lambda executable: "test-version")
    monkeypatch.setattr(backend, "_inspect_yosys_version", lambda executable, environment: "Yosys test")

    def fake_output_limit(command, *, timeout, output_limit_bytes, cwd, environment_overrides):
        observed["cwd"] = cwd
        assert output_limit_bytes == MAX_SBY_OUTPUT_BYTES
        raise AnalyzerOutputLimitError("bounded test output limit")

    monkeypatch.setattr(backend, "run_bounded_host_tool", fake_output_limit)
    result = run_sby_validation(prepared, target=tmp_path / "target")

    assert result.native_status == "ERROR"
    assert result.diagnostic_code == "formal-output-limit"
    assert not observed["cwd"].exists()


def test_runner_retains_only_bounded_counterexample_bytes_and_cleans_workspace(
    source: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import vigil_fuse.sby_backend as backend

    prepared = prepare_sby_input(source, _parse(source), _binding(source), bound=2, solver="z3")
    observed: dict[str, Path] = {}
    trace = b"$version\nfixture\n$end\n"
    monkeypatch.setattr(backend, "resolve_host_executable", lambda name, **kwargs: f"C:/safe/{Path(name).name}")
    monkeypatch.setattr(backend, "inspect_tool_version", lambda executable: "test-version")
    monkeypatch.setattr(backend, "_inspect_yosys_version", lambda executable, environment: "Yosys test")

    def fake_failure(command, *, timeout, output_limit_bytes, cwd, environment_overrides):
        observed["cwd"] = cwd
        trace_path = cwd / "formal" / "engine_0" / "trace.vcd"
        trace_path.parent.mkdir(parents=True)
        trace_path.write_bytes(trace)
        (cwd / "formal" / "status").write_text("FAIL 0 2\n", encoding="utf-8")
        return subprocess.CompletedProcess(command, 2, "", "")

    monkeypatch.setattr(backend, "run_bounded_host_tool", fake_failure)
    result = run_sby_validation(prepared, target=tmp_path / "target")

    assert result.native_status == "FAIL"
    assert result.trace_relative_path == "formal/engine_0/trace.vcd"
    assert result.trace_bytes == trace
    assert result.trace_sha256 == hashlib.sha256(trace).hexdigest()
    assert str(observed["cwd"]) not in (result.trace_relative_path or "")
    assert not observed["cwd"].exists()


def test_untrusted_tool_path_inside_target_is_not_executed(source: str, tmp_path: Path) -> None:
    target = tmp_path / "target"
    tool_root = target / "tools"
    (tool_root / "bin").mkdir(parents=True)
    (tool_root / "bin" / "sby.exe").write_bytes(b"not executable")
    prepared = prepare_sby_input(source, _parse(source), _binding(source), bound=1, solver="z3")

    result = run_sby_validation(prepared, target=target, toolchain_root=tool_root)

    assert result.native_status == "UNSUPPORTED"


def test_runner_rejects_modified_untrusted_sby_configuration(source: str) -> None:
    prepared = prepare_sby_input(source, _parse(source), _binding(source), bound=1, solver="z3")
    modified = replace(prepared, config_text=prepared.config_text + "\n[script]\nshell rm -rf .\n")

    with pytest.raises(ValueError, match="integrity validation"):
        run_sby_validation(modified)
