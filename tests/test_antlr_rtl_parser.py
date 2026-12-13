from __future__ import annotations

from pathlib import Path
import random
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from vigil_fuse.parse_resilience import ParseResult
from vigil_fuse.parsers.antlr.systemverilog import adapter
from vigil_fuse.rtl_ir import RTLFileIR
from vigil_fuse.rtl_analysis import _parse_unit, _rtl_file_ir_units, _rtl_unit_ir


ACCEPTANCE_MODULE = """\
module access_ctrl #(
    parameter int WIDTH = 4
) (
    input logic clk,
    input logic rst_n,
    input logic auth_ok,
    output logic debug_enable
);
    logic [WIDTH-1:0] state;
    assign debug_enable = auth_ok && (state == 0);
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) state <= '0;
        else if (auth_ok) state <= state + 1'b1;
    end
endmodule
"""


def _parse(
    source: str,
    *,
    path: str = "rtl/access_ctrl.sv",
    per_file_timeout_seconds: float | None = None,
) -> ParseResult[RTLFileIR]:
    return adapter.parse_systemverilog(
        source,
        path,
        deadline=adapter.time.monotonic() + 30,
        per_file_timeout_seconds=per_file_timeout_seconds,
    )


def test_acceptance_module_has_unit_spans_tokens_and_locations() -> None:
    result = _parse(ACCEPTANCE_MODULE, per_file_timeout_seconds=30)

    assert result.status == "full"
    assert result.value is not None
    assert len(result.value.units) == 1
    unit = result.value.units[0]
    assert (unit.kind, unit.name) == ("module", "access_ctrl")
    assert unit.location.path == "rtl/access_ctrl.sv"
    assert unit.location.line == 1
    assert {token.text for token in unit.header} >= {"input", "output", "clk", "auth_ok"}
    assert {token.text for token in unit.body} >= {"assign", "always_ff", "if", "state"}


def test_generated_parser_initialization_does_not_consume_per_file_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [0.0]
    load_runtime = adapter._load_runtime

    def slow_runtime_initialization() -> tuple[object, ...]:
        clock[0] = 10.0
        return load_runtime()

    monkeypatch.setattr(adapter, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(adapter, "_load_runtime", slow_runtime_initialization)

    result = adapter.parse_systemverilog(
        "module cold_start; endmodule\n",
        "rtl/cold_start.sv",
        deadline=100.0,
        per_file_timeout_seconds=5.0,
    )

    assert result.status == "full"
    assert result.value is not None
    assert len(result.value.units) == 1


def test_scan_deadline_expired_during_runtime_initialization_returns_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [0.0]
    load_runtime = adapter._load_runtime

    def late_runtime_initialization() -> tuple[object, ...]:
        clock[0] = 101.0
        return load_runtime()

    monkeypatch.setattr(adapter, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(adapter, "_load_runtime", late_runtime_initialization)

    result = adapter.parse_systemverilog(
        "module late_start; endmodule\n",
        "rtl/late_start.sv",
        deadline=100.0,
        per_file_timeout_seconds=30.0,
    )

    assert result.status == "partial"
    assert result.value is None
    assert result.diagnostics[0].reason == "resource-limit"


def test_based_integer_literal_is_a_single_numeric_token() -> None:
    result = _parse("module literal; assign x = 8'hff; endmodule\n")

    assert result.value is not None
    literal_tokens = [token for token in result.value.tokens if token.text == "8'hff"]
    assert len(literal_tokens) == 1
    assert literal_tokens[0].kind == "number"


def test_syntax_errors_retain_partial_units_and_bounded_diagnostics() -> None:
    source = "module broken(input logic clk) logic x; assign x = ; endmodule\n"

    result = _parse(source)

    assert result.status == "partial"
    assert result.value is not None
    assert result.diagnostics
    assert result.diagnostics[0].reason == "syntax-error"
    assert result.diagnostics[0].message
    assert len(result.diagnostics) <= 8


def test_preprocessor_directives_remain_partial_without_expansion() -> None:
    source = '`include "defs.svh"\n`ifdef FUSE_DEBUG\nmodule candidate; endmodule\n`endif\n'

    result = _parse(source)

    assert result.status == "partial"
    assert result.value is not None
    assert result.value.directives
    assert any(item.reason == "unsupported-syntax" for item in result.diagnostics)


def test_preprocessor_tokens_keep_include_paths_and_conditional_source_distinct() -> None:
    result = _parse('`include "defs.svh"\n`ifdef FUSE_DEBUG\nmodule candidate; endmodule\n`endif\n')

    assert result.value is not None
    tokens = {(token.text, token.kind, token.conditional) for token in result.value.tokens}
    assert ('"defs.svh"', "string", False) in tokens
    assert ("FUSE_DEBUG", "identifier", True) in tokens
    assert ("candidate", "identifier", True) in tokens
    assert not result.value.units


def test_invalid_source_character_is_partial_not_a_clean_parse() -> None:
    result = _parse("module candidate; 😀 endmodule\n")

    assert result.status == "partial"
    assert result.diagnostics
    assert all(len(item.message or "") <= 240 for item in result.diagnostics)


def test_control_character_is_sanitized_and_keeps_partial_coverage() -> None:
    result = _parse("module candidate; \x00 endmodule\n")

    assert result.status == "partial"
    assert result.value is not None
    assert result.diagnostics
    assert all(
        not any(ord(character) < 32 or ord(character) == 127 for character in token.text)
        for token in result.value.tokens
    )


def test_escaped_identifier_line_terminator_is_not_retained_as_token_text() -> None:
    result = _parse("module escaped; wire \\signal\r\n; endmodule\n")

    assert result.status == "full"
    assert result.value is not None
    assert any(
        token.text == "signal" and token.kind == "identifier" for token in result.value.tokens
    )
    assert all(
        not any(ord(character) < 32 or ord(character) == 127 for character in token.text)
        for token in result.value.tokens
    )


def test_structural_fixture_reaches_fuse_ir_without_vulnerability_claim() -> None:
    fixture = Path(__file__).parent / "fixtures" / "rtl" / "antlr" / "structural_features.sv"
    source = fixture.read_text(encoding="utf-8")
    result = _parse(source, path="tests/fixtures/rtl/antlr/structural_features.sv")

    assert result.status == "full"
    assert result.value is not None
    units, omitted = _rtl_file_ir_units(result.value, 500)
    assert omitted == 0
    access = next(unit for unit in units if unit["name"] == "access_ctrl")
    parsed, _, events, _ = _parse_unit(
        access, "tests/fixtures/rtl/antlr/structural_features.sv", "SystemVerilog"
    )
    unit_ir = _rtl_unit_ir(
        access, parsed, events, "tests/fixtures/rtl/antlr/structural_features.sv"
    )

    assert unit_ir is not None
    facts = unit_ir.to_report_dict()["facts"]
    assert {fact["kind"] for fact in facts} >= {
        "port",
        "parameter",
        "signal",
        "assignment",
        "condition",
        "case",
        "process",
        "instance",
    }
    assert any(fact["name"] == "debug_enable" for fact in facts if fact["kind"] == "assignment")
    assert any(event["kind"] == "rtl-reset-security-state" for event in events)
    assert all(fact["kind"] not in {"vulnerability", "confirmed-finding"} for fact in facts)


def test_macro_fixture_is_partial_and_malformed_fixture_preserves_errors() -> None:
    fixture_root = Path(__file__).parent / "fixtures" / "rtl" / "antlr"
    macro = _parse(
        (fixture_root / "macro_conditionals.sv").read_text(encoding="utf-8"),
        path="tests/fixtures/rtl/antlr/macro_conditionals.sv",
    )
    malformed = _parse(
        (fixture_root / "malformed.sv").read_text(encoding="utf-8"),
        path="tests/fixtures/rtl/antlr/malformed.sv",
    )

    assert macro.status == "partial"
    assert macro.value is not None and macro.value.directives
    assert malformed.status == "partial"
    assert any(item.reason == "syntax-error" for item in malformed.diagnostics)


def test_seeded_malformed_inputs_keep_diagnostics_and_ir_bounded() -> None:
    generator = random.Random(20261211)
    atoms = (
        "module",
        "candidate",
        ";",
        "logic",
        "debug_enable",
        "assign",
        "=",
        "1'b1",
        "(",
        ")",
        "end",
        "endmodule",
        "`ifdef",
        "FUSE_FLAG",
        ".",
    )

    for index in range(24):
        source = " ".join(generator.choice(atoms) for _ in range(generator.randint(1, 32)))
        result = _parse(source, path=f"fuzz/case-{index}.sv")

        assert result.status in {"full", "partial", "unparseable", "unsupported", "failed"}
        assert len(result.diagnostics) <= 8
        if result.value is not None:
            assert len(result.value.tokens) <= adapter._MAX_TOKENS
            assert len(result.value.units) <= adapter._MAX_UNITS


def test_error_recovery_storm_keeps_diagnostic_count_bounded() -> None:
    source = "module malformed;\n" + ("😀\n" * 40) + "endmodule\n"

    result = _parse(source)

    assert result.status == "partial"
    assert result.diagnostics
    assert len(result.diagnostics) <= 8
    assert result.diagnostics_omitted >= 0
    assert sum(item.error_count for item in result.diagnostics) >= 30


def test_file_size_limit_returns_bounded_partial_coverage() -> None:
    with patch.object(adapter, "_MAX_FILE_BYTES", 12):
        result = _parse(ACCEPTANCE_MODULE)

    assert result.status == "partial"
    assert result.value is None
    assert result.diagnostics[0].reason == "resource-limit"


def test_per_file_time_limit_returns_partial_coverage() -> None:
    with patch.object(adapter, "_MAX_PARSE_SECONDS_PER_FILE", 0.0):
        result = _parse(ACCEPTANCE_MODULE)

    assert result.status == "partial"
    assert result.value is None
    assert result.diagnostics[0].reason == "resource-limit"


def test_bounded_timeout_override_parses_with_a_larger_explicit_budget() -> None:
    with patch.object(adapter, "_MAX_PARSE_SECONDS_PER_FILE", 0.0):
        result = adapter.parse_systemverilog(
            ACCEPTANCE_MODULE,
            "rtl/access_ctrl.sv",
            deadline=adapter.time.monotonic() + 20,
            per_file_timeout_seconds=20,
        )

    assert result.status == "full"


def test_timeout_override_rejects_values_outside_the_hard_bound() -> None:
    for timeout in (0.0, 30.1, float("nan"), True):
        with pytest.raises(ValueError, match="per-file timeout"):
            adapter.parse_systemverilog(
                ACCEPTANCE_MODULE,
                "rtl/access_ctrl.sv",
                deadline=adapter.time.monotonic() + 30,
                per_file_timeout_seconds=timeout,
            )


def test_token_limit_truncates_with_an_explicit_diagnostic() -> None:
    with patch.object(adapter, "_MAX_TOKENS", 8):
        result = _parse(ACCEPTANCE_MODULE)

    assert result.status == "partial"
    assert result.value is not None
    assert len(result.value.tokens) <= 8
    assert any(item.reason == "resource-limit" for item in result.diagnostics)


def test_recursive_expression_limit_returns_partial_without_parser_crash() -> None:
    source = "module nested; assign x = " + "(" * 80 + "1" + ")" * 80 + "; endmodule\n"
    with patch.object(adapter, "_MAX_NESTING", 32):
        result = _parse(source)

    assert result.status == "partial"
    assert result.diagnostics[0].reason == "resource-limit"


def test_missing_or_mismatched_runtime_never_falls_back_silently() -> None:
    with patch.object(adapter, "_runtime_version", return_value=None):
        missing = _parse(ACCEPTANCE_MODULE)
    with patch.object(adapter, "_runtime_version", return_value="4.12.0"):
        mismatched = _parse(ACCEPTANCE_MODULE)

    assert missing.status == "unsupported"
    assert missing.value is None
    assert mismatched.status == "unsupported"
    assert mismatched.value is None
    assert missing.diagnostics[0].reason == "dependency-unavailable"
