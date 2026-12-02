from __future__ import annotations

import json
from pathlib import Path
import tempfile
from unittest.mock import patch

import pytest

from vigil_fuse.matlab_parser import (
    MAX_MATLAB_NODES,
    MAX_MATLAB_SOURCE_BYTES,
    parse_matlab,
)
from vigil_fuse.model import SourceFile
from vigil_fuse.reporting import to_json
from vigil_fuse.rules.base import RuleInputError
from vigil_fuse.rules.matlab_security import MAT001, MAT002
from vigil_fuse.rules.registry import RULES
from vigil_fuse.scanner import scan


FIXTURES = Path(__file__).parent / "fixtures" / "matlab-security"


def _source(name: str) -> SourceFile:
    return SourceFile(
        path=name,
        text=(FIXTURES / name).read_text(encoding="utf-8"),
        encoding="utf-8",
    )


def test_matlab_command_flow_tracks_input_alias_and_string_formatting() -> None:
    source = _source("mat001-dynamic-command.m")
    result = MAT001.scan(source)

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "FUSE-MAT-001"
    assert finding.start_line == 5
    assert "input() at line 2 reaches system() at line 5" in finding.evidence
    assert "alias@4" in finding.evidence
    assert "sprintf()@4" in finding.evidence
    assert finding.applicability == "unknown"
    assert finding.validation_method == "static"


@pytest.mark.parametrize(
    ("name", "sink"),
    [
        ("mat001-concatenated-command.m", "system"),
        ("mat001-converted-command.m", "unix"),
    ],
)
def test_matlab_command_flow_tracks_concatenation_and_string_conversions(
    name: str, sink: str
) -> None:
    result = MAT001.scan(_source(name))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert f"reaches {sink}()" in result.findings[0].evidence


def test_matlab_getenv_is_an_external_environment_source() -> None:
    result = MAT001.scan(_source("mat001-getenv-command.m"))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert "getenv() at line 2 reaches system() at line 3" in result.findings[0].evidence


@pytest.mark.parametrize(
    ("name", "sink"),
    [
        ("mat001-dynamic-unix.m", "unix"),
        ("mat001-dynamic-dos.m", "dos"),
    ],
)
def test_matlab_command_rule_covers_supported_os_sinks(name: str, sink: str) -> None:
    result = MAT001.scan(_source(name))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert f"reaches {sink}()" in result.findings[0].evidence


@pytest.mark.parametrize(
    "name",
    [
        "mat001-constant-command.m",
        "mat001-fixed-constant-variable.m",
        "mat001-validated-command.m",
        "mat001-shadowed-sink.m",
        "mat001-validated-untrusted-commands.m",
        "mat002-fixed-constant-variable.m",
        "mat002-string-negative.m",
        "mat002-unrelated-input.m",
    ],
)
def test_matlab_rule_negative_controls_do_not_report(name: str) -> None:
    source = _source(name)
    command = MAT001.scan(source)
    dynamic_eval = MAT002.scan(source)

    assert command.findings == ()
    assert dynamic_eval.findings == ()


def test_matlab_command_flow_marks_unsupported_constructs_partial() -> None:
    command_form = MAT001.scan(_source("mat001-command-form.m"))
    control_flow = MAT001.scan(_source("mat001-control-flow.m"))
    dispatch = MAT001.scan(_source("mat001-dynamic-dispatch.m"))

    assert command_form.findings == ()
    assert command_form.parse_result.status == "partial"
    assert control_flow.findings == ()
    assert control_flow.parse_result.status == "partial"
    assert dispatch.findings == ()
    assert dispatch.parse_result.status == "partial"


def test_matlab_dynamic_evaluation_tracks_eval_and_evalin_arguments() -> None:
    source = _source("mat002-dynamic-evaluation.m")
    result = MAT002.scan(source)

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "FUSE-MAT-002"
    assert finding.start_line == 4
    assert "input() at line 2 reaches evalin() at line 4" in finding.evidence


def test_matlab_dynamic_evaluation_tracks_direct_eval() -> None:
    result = MAT002.scan(_source("mat002-dynamic-eval.m"))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert "input() at line 2 reaches eval() at line 3" in result.findings[0].evidence


@pytest.mark.parametrize(
    "name",
    ["mat002-getenv-eval.m", "mat002-concatenated-eval.m"],
)
def test_matlab_dynamic_evaluation_tracks_environment_and_concatenated_values(
    name: str,
) -> None:
    result = MAT002.scan(_source(name))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert "reaches eval()" in result.findings[0].evidence


def test_matlab_parameter_and_malformed_eval_context_are_explicit() -> None:
    parameter = MAT002.scan(_source("mat002-parameter-context.m"))
    malformed = MAT002.scan(_source("mat002-malformed-tail.m"))

    assert parameter.parse_result.status == "partial"
    assert parameter.findings == ()
    assert any(item.reason == "unsupported-syntax" for item in parameter.parse_result.diagnostics)
    assert malformed.parse_result.status == "partial"
    assert len(malformed.findings) == 1


def test_literal_matlab_eval_is_not_reported() -> None:
    result = MAT002.scan(_source("mat002-constant-evaluation.m"))

    assert result.parse_result.status == "full"
    assert result.findings == ()


def test_matlab_user_defined_sink_name_is_shadowed() -> None:
    result = MAT001.scan(_source("mat001-shadowed-sink.m"))

    assert result.parse_result.status == "partial"
    assert result.findings == ()

    safe_source = SourceFile(
        path="shadowed-safe-call.m",
        text='function runWithParameter(system)\nsystem("status");\nend\n',
        encoding="utf-8",
    )
    safe_result = MAT001.scan(safe_source)

    assert safe_result.parse_result.status == "full"
    assert safe_result.findings == ()


def test_matlab_shadowed_eval_handle_with_external_input_is_partial() -> None:
    result = MAT002.scan(_source("mat002-shadowed-sink.m"))

    assert result.parse_result.status == "partial"
    assert result.findings == ()

    safe_source = SourceFile(
        path="shadowed-safe-eval.m",
        text='function runWithParameter(eval)\neval("fixed code");\nend\n',
        encoding="utf-8",
    )
    safe_result = MAT002.scan(safe_source)

    assert safe_result.parse_result.status == "full"
    assert safe_result.findings == ()


def test_matlab_parameter_flow_is_partial_without_a_finding() -> None:
    result = MAT001.scan(_source("mat001-parameter-context.m"))

    assert result.parse_result.status == "partial"
    assert result.findings == ()
    assert any(item.reason == "unsupported-syntax" for item in result.parse_result.diagnostics)


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-anonymous-parameter-context.m"),
        (MAT002, "mat002-anonymous-parameter-context.m"),
        (MAT001, "mat001-nested-parameter-context.m"),
        (MAT002, "mat002-nested-parameter-context.m"),
    ],
)
def test_matlab_function_scope_parameters_are_partial_context(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture", "sink"),
    [
        (MAT001, "mat001-nested-local-source.m", "system"),
        (MAT002, "mat002-nested-local-source.m", "eval"),
    ],
)
def test_matlab_nested_scope_local_source_to_sink_is_supported(
    rule, fixture: str, sink: str
) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert f"reaches {sink}()" in result.findings[0].evidence


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-nested-captured-source.m"),
        (MAT002, "mat002-nested-captured-source.m"),
    ],
)
def test_matlab_nested_scope_captured_taint_remains_partial(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-unresolved-value-context.m"),
        (MAT002, "mat002-unresolved-value-context.m"),
    ],
)
def test_matlab_unresolved_sink_values_are_partial_without_a_finding(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-member-method-context.m"),
        (MAT002, "mat002-member-method-context.m"),
    ],
)
def test_matlab_member_methods_named_like_sinks_are_not_builtin_sinks(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


def test_matlab_anonymous_function_captures_local_tainted_value() -> None:
    result = MAT001.scan(_source("mat001-anonymous-capture.m"))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert "input() at line 2 reaches system() at line 3" in result.findings[0].evidence


@pytest.mark.parametrize(("rule", "sink"), [(MAT001, "system"), (MAT002, "eval")])
@pytest.mark.parametrize(
    "lambda_body",
    ['input("Command:", "s")', "command"],
    ids=["direct-source", "captured-source"],
)
def test_matlab_anonymous_function_return_through_feval_tracks_input(
    rule, sink: str, lambda_body: str
) -> None:
    setup = 'command = input("Command:", "s");\n' if lambda_body == "command" else ""
    source = SourceFile(
        path="anonymous-return.m",
        text=(
            "function run\n"
            f"{setup}"
            f"reader = @() {lambda_body};\n"
            "command = feval(reader);\n"
            f"{sink}(command);\n"
            "end\n"
        ),
        encoding="utf-8",
    )

    result = rule.scan(source)

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert f"reaches {sink}()" in result.findings[0].evidence


@pytest.mark.parametrize(("rule", "sink"), [(MAT001, "system"), (MAT002, "eval")])
@pytest.mark.parametrize(
    "dynamic_expression",
    [
        'feval("input", "Command:", "s")',
        'feval(str2func("input"), "Command:", "s")',
    ],
    ids=["literal-feval", "str2func-handle"],
)
def test_matlab_dynamic_input_inside_anonymous_function_is_partial(
    rule, sink: str, dynamic_expression: str
) -> None:
    source = SourceFile(
        path="anonymous-dynamic-source.m",
        text=(
            "function run\n"
            f"reader = @() {dynamic_expression};\n"
            "command = feval(reader);\n"
            f"{sink}(command);\n"
            "end\n"
        ),
        encoding="utf-8",
    )

    result = rule.scan(source)

    assert result.parse_result.status == "partial"
    assert result.findings == ()


def test_matlab_parameterized_anonymous_return_from_input_is_partial() -> None:
    source = SourceFile(
        path="anonymous-parameter-return.m",
        text=(
            "function run\n"
            "reader = @(value) value;\n"
            'command = feval(reader, input("Command:", "s"));\n'
            "system(command);\n"
            "end\n"
        ),
        encoding="utf-8",
    )

    result = MAT001.scan(source)

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-caller-callback-return.m"),
        (MAT002, "mat002-caller-callback-return.m"),
    ],
)
def test_matlab_caller_supplied_callable_return_is_partial(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-interprocedural-return.m"),
        (MAT002, "mat002-interprocedural-return.m"),
    ],
)
def test_matlab_user_function_return_to_sink_is_partial(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-unknown-external-return.m"),
        (MAT002, "mat002-unknown-external-return.m"),
    ],
)
def test_matlab_unknown_external_return_to_sink_is_partial(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-shadowed-call-return.m"),
        (MAT002, "mat002-shadowed-call-return.m"),
    ],
)
def test_matlab_shadowed_sink_return_to_sink_is_partial(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "fixture"),
    [
        (MAT001, "mat001-shadowed-sink-parameter.m"),
        (MAT002, "mat002-shadowed-sink-parameter.m"),
    ],
)
def test_matlab_shadowed_sink_parameter_call_is_partial(rule, fixture: str) -> None:
    result = rule.scan(_source(fixture))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


def test_matlab_contextual_callback_call_is_partial() -> None:
    result = MAT001.scan(_source("mat001-contextual-callback.m"))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


def test_matlab_direct_anonymous_function_call_with_input_tracks_flow() -> None:
    source = SourceFile(
        path="anonymous-direct-call.m",
        text=(
            "function run\n"
            'reader = @() input("Command:", "s");\n'
            "command = reader();\n"
            "system(command);\n"
            "end\n"
        ),
        encoding="utf-8",
    )

    result = MAT001.scan(source)

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert "reaches system()" in result.findings[0].evidence


def test_matlab_unused_parameterized_lambda_does_not_downgrade_coverage() -> None:
    source = SourceFile(
        path="benign-lambda.m",
        text="function run\nincrement = @(value) value + 1;\nend\n",
        encoding="utf-8",
    )

    result = MAT001.scan(source)

    assert result.parse_result.status == "full"
    assert result.findings == ()


def test_matlab_unused_source_lambda_does_not_create_partial_coverage() -> None:
    source = SourceFile(
        path="unused-source-lambda.m",
        text='function run\nreader = @() input("Command:", "s");\nend\n',
        encoding="utf-8",
    )

    result = MAT001.scan(source)

    assert result.parse_result.status == "full"
    assert result.findings == ()


@pytest.mark.parametrize(
    ("rule", "source_name", "source_arguments", "sink"),
    [
        (MAT001, "input", '"Command:", "s"', "system"),
        (MAT001, "getenv", '"COMMAND"', "system"),
        (MAT002, "input", '"Code:", "s"', "eval"),
    ],
)
def test_matlab_named_source_function_handle_tracks_input(
    rule, source_name: str, source_arguments: str, sink: str
) -> None:
    source = SourceFile(
        path="named-source-handle.m",
        text=(
            "function run\n"
            f"reader = @{source_name};\n"
            f"command = reader({source_arguments});\n"
            f"{sink}(command);\n"
            "end\n"
        ),
        encoding="utf-8",
    )

    result = rule.scan(source)

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert f"reaches {sink}()" in result.findings[0].evidence


@pytest.mark.parametrize(("rule", "sink"), [(MAT001, "system"), (MAT002, "eval")])
def test_matlab_named_sink_function_handle_tracks_input(rule, sink: str) -> None:
    source = SourceFile(
        path="named-sink-handle.m",
        text=(
            "function run\n"
            'command = input("Command:", "s");\n'
            f"handler = @{sink};\n"
            "handler(command);\n"
            "end\n"
        ),
        encoding="utf-8",
    )

    result = rule.scan(source)

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert f"reaches {sink}()" in result.findings[0].evidence


def test_matlab_named_handle_shadowed_by_parameter_remains_partial() -> None:
    source = SourceFile(
        path="shadowed-named-handle.m",
        text=(
            "function run(system)\n"
            'command = input("Command:", "s");\n'
            "handler = @system;\n"
            "handler(command);\n"
            "end\n"
        ),
        encoding="utf-8",
    )

    result = MAT001.scan(source)

    assert result.parse_result.status == "partial"
    assert result.findings == ()


def test_matlab_unknown_function_return_does_not_inherit_callback_identity() -> None:
    result = MAT001.scan(_source("mat001-unknown-callback-return.m"))

    assert result.parse_result.status == "partial"
    assert result.findings == ()


def test_matlab_unrelated_function_handle_does_not_downgrade_coverage() -> None:
    source = SourceFile(
        path="unrelated-function-handle.m",
        text=(
            "function run(values)\n"
            "arrayfun(@sin, values);\n"
            "arrayfun(@(value) value, values);\n"
            'system(input("Command:", "s"));\n'
            "end\n"
        ),
        encoding="utf-8",
    )

    result = MAT001.scan(source)

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1


def test_malformed_matlab_recovers_safe_statements_and_resets_flow_at_error() -> None:
    recovered = MAT001.scan(_source("mat001-malformed-tail.m"))
    boundary = MAT001.scan(_source("mat001-malformed-boundary.m"))

    assert recovered.parse_result.status == "partial"
    assert len(recovered.findings) == 1
    assert boundary.parse_result.status == "partial"
    assert boundary.findings == ()


def test_unparseable_matlab_input_is_reported_as_input_error() -> None:
    with pytest.raises(RuleInputError) as caught:
        MAT001.scan(_source("mat001-unparseable.m"))

    assert caught.value.parse_result is not None
    assert caught.value.parse_result.status == "unparseable"
    assert caught.value.parse_result.diagnostics[0].reason == "syntax-error"


def test_matlab_parser_extra_is_optional_and_unavailable_is_reported() -> None:
    missing_module = ModuleNotFoundError(
        "No module named 'tree_sitter_matlab'", name="tree_sitter_matlab"
    )
    source = SourceFile(path="runner.m", text='function runner\nsystem("status")\nend\n')

    with patch("vigil_fuse.matlab_parser._new_parser", side_effect=missing_module):
        result = parse_matlab(source)

    assert result.status == "unsupported"
    assert result.value is None
    assert result.diagnostics[0].reason == "dependency-unavailable"


def test_matlab_rule_preserves_generic_scan_behavior_without_parser_extra() -> None:
    missing_module = ModuleNotFoundError("No module named 'tree_sitter'", name="tree_sitter")
    source = SourceFile(path="runner.m", text='system("status")\n')

    with patch("vigil_fuse.matlab_parser._new_parser", side_effect=missing_module):
        result = MAT001.scan(source)

    assert result.findings == ()
    assert result.parse_result is not None
    assert result.parse_result.status == "unsupported"
    assert result.parse_result.diagnostics[0].reason == "dependency-unavailable"


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("matlab-objective-c.m", "unsupported-syntax"),
        ("ambiguous.m", "unsupported-syntax"),
        ("octave-specific.m", "unsupported-syntax"),
    ],
)
def test_matlab_parser_keeps_objective_c_ambiguous_and_octave_inputs_unsupported(
    name: str, reason: str
) -> None:
    result = parse_matlab(_source(name))

    assert result.status == "unsupported"
    assert result.diagnostics[0].reason == reason


def test_matlab_parser_reports_encoding_and_source_size_limits() -> None:
    wrong_encoding = SourceFile(
        path="legacy.m",
        text="function run()\nend\n",
        encoding="latin-1",
    )
    oversized = SourceFile(
        path="large.m",
        text="function run()\n" + "x" * (MAX_MATLAB_SOURCE_BYTES + 1) + "\nend\n",
    )

    encoding_result = parse_matlab(wrong_encoding)
    size_result = parse_matlab(oversized)

    assert encoding_result.status == "unsupported"
    assert encoding_result.diagnostics[0].reason == "invalid-source"
    assert size_result.status == "unsupported"
    assert size_result.diagnostics[0].reason == "resource-limit"


def test_matlab_parser_reports_node_limit_and_invalid_unicode(monkeypatch) -> None:
    monkeypatch.setattr("vigil_fuse.matlab_parser.MAX_MATLAB_NODES", 1)
    limited = parse_matlab(_source("mat001-constant-command.m"))
    invalid_unicode = SourceFile(
        path="invalid-unicode.m",
        text="function run()\nvalue = '" + chr(0xD800) + "';\nend\n",
    )
    monkeypatch.setattr("vigil_fuse.matlab_parser.MAX_MATLAB_NODES", MAX_MATLAB_NODES)
    invalid = parse_matlab(invalid_unicode)

    assert limited.status == "unsupported"
    assert limited.diagnostics[0].reason == "resource-limit"
    assert invalid.status == "unparseable"
    assert invalid.diagnostics[0].reason == "invalid-source"


@pytest.mark.parametrize(
    "name",
    [
        "parser-torture-matrix.m",
        "parser-torture-multiline.m",
        "parser-torture-classdef.m",
    ],
)
def test_matlab_parser_torture_valid_structures_are_full(name: str) -> None:
    result = parse_matlab(_source(name))

    assert result.status == "full"
    assert result.diagnostics == ()


def test_matlab_parser_torture_deep_expression_is_bounded() -> None:
    depth = 160
    text = (
        'function run_torture()\nvalue = input("Command: ", "s");\n'
        + "nested = "
        + "(" * depth
        + "value"
        + ")" * depth
        + ";\nsystem(nested);\nend\n"
    )
    result = MAT001.scan(SourceFile(path="deep-expression.m", text=text, encoding="utf-8"))

    assert result.parse_result.status == "partial"
    assert result.findings == ()
    assert any(item.reason == "resource-limit" for item in result.parse_result.diagnostics)


def test_matlab_parser_torture_long_alias_chain_retains_flow() -> None:
    result = MAT001.scan(_source("parser-torture-long-flow.m"))

    assert result.parse_result.status == "full"
    assert len(result.findings) == 1
    assert "input() at line 2 reaches system() at line 28" in result.findings[0].evidence


@pytest.mark.parametrize(
    ("name", "expected_findings"),
    [
        ("parser-torture-multiple-errors.m", 1),
        ("parser-torture-unclosed-block.m", 0),
        ("parser-torture-unclosed-string.m", 0),
    ],
)
def test_matlab_parser_torture_malformed_inputs_remain_partial(
    name: str, expected_findings: int
) -> None:
    result = MAT001.scan(_source(name))

    assert result.parse_result.status == "partial"
    assert len(result.findings) == expected_findings
    assert result.parse_result.diagnostics


def test_matlab_parser_torture_rejects_malformed_objective_c_and_fake_markers() -> None:
    malformed_objective_c = parse_matlab(_source("parser-torture-malformed-objective-c.m"))
    fake_markers = parse_matlab(_source("parser-torture-comments-and-literals.m"))

    assert malformed_objective_c.status == "unsupported"
    assert fake_markers.status == "unsupported"


def test_matlab_files_keep_existing_generic_secret_and_http_rules() -> None:
    source = _source("generic-analysis.m")
    findings = [
        finding
        for rule in RULES
        if rule.id in {"FUSE001", "FUSE002", "FUSE004"}
        for finding in rule.scan(source)
    ]

    assert {finding.rule_id for finding in findings} == {"FUSE001", "FUSE002", "FUSE004"}


def test_unexpected_matlab_parser_error_is_not_downgraded_to_partial() -> None:
    with patch("vigil_fuse.matlab_parser._new_parser", side_effect=RuntimeError("adapter defect")):
        with pytest.raises(RuntimeError, match="adapter defect"):
            MAT001.scan(_source("mat001-constant-command.m"))


def test_matlab_rule_findings_are_deterministic() -> None:
    source = _source("mat001-dynamic-command.m")

    first = MAT001.scan(source)
    second = MAT001.scan(source)

    assert first.findings == second.findings
    assert [item.fingerprint for item in first.findings] == [
        item.fingerprint for item in second.findings
    ]


def test_scanner_reports_matlab_parse_coverage_in_json() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "flow.m").write_text(
            (FIXTURES / "mat001-dynamic-command.m").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (root / "objc.m").write_text(
            (FIXTURES / "matlab-objective-c.m").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (root / "ambiguous.m").write_text(
            (FIXTURES / "ambiguous.m").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        result = scan(root, profile="generic", max_scan_seconds=30)

    analyzers = {item.name: item for item in result.analyzers}
    coverage = analyzers["native-rule:FUSE-MAT-001"].parse_coverage
    assert coverage is not None
    assert coverage.selected_files == 3
    assert coverage.fully_parsed_files == 1
    assert coverage.unsupported_files == 2
    report = json.loads(to_json(result))
    reported = next(
        item
        for item in report["coverage"]["analyzers"]
        if item["name"] == "native-rule:FUSE-MAT-001"
    )
    assert reported["parse_coverage"]["selected_files"] == 3
    assert reported["parse_coverage"]["unsupported_files"] == 2
    assert any(item["rule_id"] == "FUSE-MAT-001" for item in report["findings"])
