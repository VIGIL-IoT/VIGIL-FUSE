from __future__ import annotations

import time
from dataclasses import replace

import pytest

from vigil_fuse.parsers.antlr.systemverilog import adapter
from vigil_fuse.rtl_formal import lower_rtl_transition


def _unit(source: str):
    result = adapter.parse_systemverilog(
        source,
        "rtl/candidate.sv",
        deadline=time.monotonic() + 10,
    )
    assert result.value is not None
    assert len(result.value.units) == 1
    return result.value.units[0]


def _source(
    process: str,
    ports: str = "input logic clk, input logic rst_n, input logic auth_ok, input logic debug_req, output logic debug_enable",
) -> str:
    return f"""module candidate ({ports});
  always_ff @(posedge clk) begin
    {process}
  end
endmodule
"""


def test_lowerer_models_reset_and_guarded_assignment_from_fuse_rtl_ir() -> None:
    unit = _unit(
        _source("if (!rst_n) debug_enable <= 1'b0;\nelse if (auth_ok) debug_enable <= debug_req;")
    )

    model = lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")

    assert model.initial_value is False
    assert model.initial_inputs == (("rst_n", False),)
    assert model.input_signals == ("auth_ok", "debug_req", "rst_n")
    assert [assignment.line for assignment in model.assignments] == [3, 4]


@pytest.mark.parametrize(
    ("source", "message"),
    [
        (_source("if (auth_ok) debug_enable <= debug_req;"), "(?i)reset"),
        (
            _source(
                "if (!rst_n) debug_enable <= 1'b0;\n"
                "else if (auth_ok && internal_state) debug_enable <= debug_req;"
            ),
            "input or target",
        ),
        (
            _source(
                "if (!rst_n) debug_enable <= 1'b0;\n"
                "else if (auth_ok) debug_enable <= debug_req + 1'b1;"
            ),
            "expression",
        ),
        (
            _source(
                "if (!rst_n) debug_enable <= 1'b0;\nelse if (auth_ok) debug_enable <= debug_req;",
                ports="input logic clk, input logic rst_n, input logic auth_ok, input logic debug_req, output logic [1:0] debug_enable",
            ),
            "one-bit",
        ),
    ],
)
def test_lowerer_abstains_on_unsupported_or_unmodeled_rtl(source: str, message: str) -> None:
    unit = _unit(source)

    with pytest.raises(ValueError, match=message):
        lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")


def test_lowerer_rejects_multiple_always_ff_writers() -> None:
    unit = _unit(
        """module candidate (input logic clk, input logic rst_n, input logic auth_ok,
          input logic debug_req, output logic debug_enable);
          always_ff @(posedge clk) if (!rst_n) debug_enable <= 1'b0;
          always_ff @(posedge clk) if (auth_ok) debug_enable <= debug_req;
        endmodule
        """
    )

    with pytest.raises(ValueError, match="Exactly one always_ff"):
        lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")


def test_lowerer_rejects_signed_scalar_inputs() -> None:
    unit = _unit(
        _source(
            "if (!rst_n) debug_enable <= 1'b0;\n"
            "else debug_enable <= !auth_ok && flag && (flag != 1);",
            ports=(
                "input logic clk, input logic rst_n, input logic auth_ok, "
                "input logic debug_req, input logic signed flag, output logic debug_enable"
            ),
        )
    )

    with pytest.raises(ValueError, match="(?i)signed"):
        lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")


def test_lowerer_rejects_inherited_packed_target_width() -> None:
    unit = _unit(
        _source(
            "if (!rst_n) debug_enable <= 1'b0;\n"
            "else if (auth_ok) debug_enable <= '1;",
            ports=(
                "input logic clk, input logic rst_n, input logic auth_ok, "
                "output logic [7:0] unused, debug_enable"
            ),
        )
    )

    with pytest.raises(ValueError, match="one-bit"):
        lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")


def test_lowerer_rejects_reset_value_overridden_by_later_assignment() -> None:
    unit = _unit(
        _source(
            "if (!rst_n) debug_enable <= 1'b1;\n"
            "else debug_enable <= 1'b0;\n"
            "debug_enable <= 1'b0;"
        )
    )

    with pytest.raises(ValueError, match="(?i)single.*reset|reset.*single"):
        lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")


def test_lowerer_rejects_unsupported_module_item_before_process() -> None:
    unit = _unit(
        """module candidate (input logic clk, input logic rst_n, input logic auth_ok,
          input logic debug_req, output logic debug_enable);
          assign (strong1, weak0) debug_enable = 1'b1;
          always_ff @(posedge clk) begin
            if (!rst_n) debug_enable <= 1'b0;
            else if (auth_ok) debug_enable <= debug_req;
          end
        endmodule
        """
    )

    with pytest.raises(ValueError, match="(?i)module item|declaration"):
        lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")


def test_lowerer_accepts_reset_equality_to_a_one_bit_literal() -> None:
    unit = _unit(
        _source(
            "if (rst_n == 1'b0) debug_enable <= 1'b0;\nelse if (auth_ok) debug_enable <= debug_req;"
        )
    )

    model = lower_rtl_transition(unit, target_signal="debug_enable", guard_signal="auth_ok")

    assert model.initial_inputs == (("rst_n", False),)


def test_lowerer_rejects_conditional_source_tokens() -> None:
    unit = _unit(
        _source("if (!rst_n) debug_enable <= 1'b0;\nelse if (auth_ok) debug_enable <= debug_req;")
    )
    tokens = list(unit.body)
    target_index = next(index for index, token in enumerate(tokens) if token.text == "debug_req")
    tokens[target_index] = replace(tokens[target_index], conditional=True)
    conditional_unit = replace(unit, body=tuple(tokens))

    with pytest.raises(ValueError, match="Conditional RTL tokens"):
        lower_rtl_transition(
            conditional_unit,
            target_signal="debug_enable",
            guard_signal="auth_ok",
        )
