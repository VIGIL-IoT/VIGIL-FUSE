from __future__ import annotations

import pytest

from vigil_fuse.parse_resilience import (
    ParseCoverageAccumulator,
    ParseDiagnostic,
    ParseResult,
    parse_with,
)
from vigil_fuse.python_parser import MAX_PYTHON_AST_NODES, parse_python_ast


def test_parse_result_keeps_recovered_value_but_serializes_only_bounded_diagnostics() -> None:
    result = ParseResult.partial(
        "example-parser",
        {"sensitive": "target source must not appear in reports"},
        (
            ParseDiagnostic(
                path="src/module.m",
                parser="example-parser",
                status="partial",
                reason="recovery-error",
                error_count=2,
                recovered_regions=1,
                line=4,
                column=7,
            ),
        ),
    )

    report = result.to_report_dict()

    assert result.status == "partial"
    assert result.value == {"sensitive": "target source must not appear in reports"}
    assert "value" not in report
    assert report["diagnostics"] == [
        {
            "path": "src/module.m",
            "parser": "example-parser",
            "status": "partial",
            "reason": "recovery-error",
            "error_count": 2,
            "recovered_regions": 1,
            "line": 4,
            "column": 7,
        }
    ]
    assert ParseResult.from_report_dict(report) == ParseResult(
        parser="example-parser",
        status="partial",
        diagnostics=result.diagnostics,
    )


def test_parse_diagnostics_redact_absolute_paths_and_bound_path_length() -> None:
    absolute = ParseDiagnostic(
        path="C:" + r"\Users\private\project\broken.py",
        parser="python-ast",
        status="unparseable",
        reason="syntax-error",
    ).to_report_dict()
    oversized = ParseDiagnostic(
        path="a" * 700,
        parser="python-ast",
        status="unparseable",
        reason="syntax-error",
    ).to_report_dict()

    assert absolute["path"] == "<absolute-path>/broken.py"
    assert len(oversized["path"]) == 512
    assert "private" not in str(absolute)


def test_parse_coverage_counts_all_states_sorts_and_limits_diagnostics() -> None:
    accumulator = ParseCoverageAccumulator("test-parser", max_diagnostics=2)
    outcomes = (
        ParseResult.full("test-parser", object()),
        ParseResult.partial(
            "test-parser",
            object(),
            (ParseDiagnostic("z.m", "test-parser", "partial", "recovery-error"),),
        ),
        ParseResult.unparseable(
            "test-parser",
            (ParseDiagnostic("b.m", "test-parser", "unparseable", "syntax-error"),),
        ),
        ParseResult.unsupported(
            "test-parser",
            (ParseDiagnostic("a.m", "test-parser", "unsupported", "unsupported-syntax"),),
        ),
        ParseResult.failed(
            "test-parser",
            ParseDiagnostic("c.m", "test-parser", "failed", "analyzer-error"),
        ),
    )
    for outcome in outcomes:
        accumulator.record(outcome)

    coverage = accumulator.build(selected_files=6).to_report_dict()

    assert coverage["fully_parsed_files"] == 1
    assert coverage["partially_parsed_files"] == 1
    assert coverage["unparseable_files"] == 1
    assert coverage["unsupported_files"] == 1
    assert coverage["failed_files"] == 1
    assert coverage["not_processed_files"] == 1
    assert [item["path"] for item in coverage["diagnostics"]] == ["a.m", "b.m"]
    assert coverage["diagnostics_omitted"] == 2


def test_parse_coverage_rejects_more_outcomes_than_selected_inputs() -> None:
    accumulator = ParseCoverageAccumulator("test-parser")
    accumulator.record(ParseResult.full("test-parser", object()))

    with pytest.raises(ValueError, match="exceed selected"):
        accumulator.build(selected_files=0)


def test_parse_with_classifies_input_errors_but_propagates_adapter_defects() -> None:
    input_result = parse_with(
        parser="test-parser",
        path="broken.src",
        operation=lambda: (_ for _ in ()).throw(SyntaxError("bad syntax")),
        input_errors=(SyntaxError,),
        reason_for=lambda _: "syntax-error",
    )
    assert input_result.status == "unparseable"
    assert input_result.diagnostics[0].reason == "syntax-error"

    with pytest.raises(RuntimeError, match="adapter defect"):
        parse_with(
            parser="test-parser",
            path="broken.src",
            operation=lambda: (_ for _ in ()).throw(RuntimeError("adapter defect")),
            input_errors=(SyntaxError,),
            reason_for=lambda _: "syntax-error",
        )


def test_python_parser_handles_valid_invalid_and_node_limit_inputs(monkeypatch) -> None:
    valid = parse_python_ast("x = 1\n", "src/valid.py")
    malformed = parse_python_ast("def broken(:\n", "src/broken.py")

    assert valid.status == "full"
    assert malformed.status == "unparseable"
    assert malformed.diagnostics[0].reason == "syntax-error"

    monkeypatch.setattr("vigil_fuse.python_parser.MAX_PYTHON_AST_NODES", 1)
    over_limit = parse_python_ast("x = 1\n", "src/large.py")
    assert MAX_PYTHON_AST_NODES > 1
    assert over_limit.status == "unparseable"
    assert over_limit.diagnostics[0].reason == "resource-limit"
