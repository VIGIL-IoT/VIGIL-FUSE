from __future__ import annotations

import json

import pytest

from vigil_fuse.rtl_analysis import _module_units, _parse_unit, _rtl_unit_ir, _tokenize
from vigil_fuse.rtl_ir import RTLFact, RTLSourceLocation, RTLToken, RTLUnitIR, RTLUnitSyntax


def test_rtl_ir_serialization_is_deterministic_and_root_relative() -> None:
    location = RTLSourceLocation("rtl/top.sv", 7, 3)
    syntax = RTLUnitSyntax(
        kind="module",
        name="top",
        location=location,
        header=(RTLToken("input", "keyword", location), RTLToken("clk", "identifier", location)),
        body=(),
    )
    unit = RTLUnitIR(
        syntax=syntax,
        facts=(
            RTLFact("signal", "debug_enable", location, (("direction", "internal"),)),
            RTLFact("port", "clk", location, (("direction", "input"),)),
        ),
    )

    first = unit.to_report_dict()
    second = unit.to_report_dict()

    assert first == second
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["location"] == {"path": "rtl/top.sv", "line": 7, "column": 3}
    assert [fact["kind"] for fact in first["facts"]] == ["port", "signal"]


@pytest.mark.parametrize("path", ["../outside.sv", "C:/outside.sv", "/outside.sv"])
def test_rtl_source_location_rejects_paths_outside_the_scan_root(path: str) -> None:
    with pytest.raises(ValueError, match="root-relative"):
        RTLSourceLocation(path, 1, 1)


def test_rtl_source_location_rejects_invalid_coordinates() -> None:
    with pytest.raises(ValueError, match="line"):
        RTLSourceLocation("rtl/top.sv", 0, 1)
    with pytest.raises(ValueError, match="column"):
        RTLSourceLocation("rtl/top.sv", 1, -1)


def test_existing_fuse_extractor_emits_parser_neutral_structural_facts() -> None:
    source = """\
module access_ctrl #(parameter int WIDTH = 4) (
    input logic clk,
    input logic auth_ok,
    output logic debug_enable
);
    logic secret_ok;
    assign debug_enable = auth_ok && secret_ok;
    always_ff @(posedge clk) begin
        if (auth_ok) debug_enable <= 1'b1;
    end
endmodule
"""
    tokens = _tokenize(source)
    raw_units, omitted = _module_units(tokens, 10)
    assert omitted == 0 and len(raw_units) == 1
    report_unit, _, events, _ = _parse_unit(raw_units[0], "rtl/top.sv", "SystemVerilog")

    unit_ir = _rtl_unit_ir(raw_units[0], report_unit, events, "rtl/top.sv")

    assert unit_ir is not None
    serialized = unit_ir.to_report_dict()
    facts = serialized["facts"]
    kinds = {item["kind"] for item in facts}
    assert {"port", "parameter", "signal", "assignment", "process", "condition"} <= kinds
    assert serialized["name"] == "access_ctrl"


def test_rtl_ir_location_lookup_preserves_first_matching_token() -> None:
    first_location = RTLSourceLocation("rtl/top.sv", 7, 3)
    syntax = RTLUnitSyntax(
        kind="module",
        name="top",
        location=RTLSourceLocation("rtl/top.sv", 1, 1),
        header=(),
        body=(
            RTLToken("debug_enable", "identifier", first_location),
            RTLToken("debug_enable", "identifier", RTLSourceLocation("rtl/top.sv", 7, 30)),
        ),
    )

    unit_ir = _rtl_unit_ir(
        {"syntax": syntax},
        {"assignments": [{"signal": "debug_enable", "line": 7}]},
        [],
        "rtl/top.sv",
    )

    assert unit_ir is not None
    assignment = next(fact for fact in unit_ir.facts if fact.kind == "assignment")
    assert assignment.location == first_location
