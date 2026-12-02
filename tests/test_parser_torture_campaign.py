from __future__ import annotations

import json
from pathlib import Path

import pytest

from vigil_fuse.parse_resilience import ParseResult
from vigil_fuse.python_parser import parse_python_ast
from vigil_fuse.reporting import to_json
from vigil_fuse.scanner import _load_source, scan


FIXTURES = Path(__file__).parent / "fixtures" / "parser-torture" / "python"


@pytest.mark.parametrize(
    ("fixture", "expected_status"),
    (
        ("valid.py", "full"),
        ("single-syntax-error.py", "unparseable"),
        ("multiple-syntax-errors.py", "unparseable"),
        ("error-before-sink.py", "unparseable"),
        ("error-after-sink.py", "unparseable"),
        ("error-between-flow.py", "unparseable"),
        ("truncated.py", "unparseable"),
        ("merge-conflict", "unparseable"),
        ("unicode.py", "full"),
    ),
)
def test_authored_python_torture_fixtures_have_strict_parse_states(
    fixture: str, expected_status: str
) -> None:
    if fixture == "merge-conflict":
        source = (
            "<" * 7
            + " HEAD\nimport yaml\nyaml.unsafe_load(data)\n"
            + "=" * 7
            + "\nyaml.safe_load(data)\n"
            + ">" * 7
            + " other-branch\n"
        )
    else:
        source = (FIXTURES / fixture).read_text(encoding="utf-8")
    result = parse_python_ast(source, f"fixtures/{fixture}")

    assert result.status == expected_status
    if expected_status == "unparseable":
        assert result.diagnostics
        assert result.diagnostics[0].status == "unparseable"
    else:
        assert result.value is not None


def test_python_torture_boundaries_remain_bounded_and_classified() -> None:
    deep_nesting = "value = " + "[" * 256 + "0" + "]" * 256 + "\n"
    matrix = (
        "matrix = [\n"
        + ",\n".join("[" + ", ".join(str(column) for column in range(32)) + "]" for _ in range(32))
        + "\n]\n"
    )
    large_expression = "value = " + " + ".join("1" for _ in range(1024)) + "\n"
    long_line = "payload = " + repr("x" * 65_536) + "\n"
    comments_and_literal = (
        "".join("# " + "c" * 1022 + "\n" for _ in range(64))
        + "payload = "
        + repr("u" * 65_536)
        + "\n"
    )
    cases = {
        "deep-nesting": deep_nesting,
        "large-matrix": matrix,
        "large-expression": large_expression,
        "long-line": long_line,
        "comments-and-large-literal": comments_and_literal,
        "embedded-nul": "value = 1\x00\n",
        "repeated-malformed-tokens": "???\n" * 64,
    }

    for name, source in cases.items():
        result = parse_python_ast(source, f"fixtures/{name}.py")
        expected = (
            "unparseable"
            if name in {"deep-nesting", "embedded-nul", "repeated-malformed-tokens"}
            else "full"
        )
        assert result.status == expected, name
        if expected == "unparseable":
            assert result.diagnostics


def test_python_ast_node_limit_returns_unparseable(monkeypatch) -> None:
    monkeypatch.setattr("vigil_fuse.python_parser.MAX_PYTHON_AST_NODES", 10)

    result = parse_python_ast("value = [1, 2, 3, 4, 5, 6, 7, 8]\n", "fixtures/node-limit.py")

    assert result.status == "unparseable"
    assert result.diagnostics[0].reason == "resource-limit"


def test_source_loader_bounds_invalid_encoding_nul_and_oversized_inputs(tmp_path: Path) -> None:
    invalid_utf8 = tmp_path / "legacy.py"
    invalid_utf8.write_bytes(b"import yaml\n# \xff\nyaml.safe_load(data)\n")
    loaded, reason, size = _load_source(invalid_utf8, tmp_path, 1024)

    assert reason is None
    assert loaded is not None
    assert loaded.encoding == "iso-8859-1"
    assert parse_python_ast(loaded.text, loaded.path).status == "full"
    assert size == invalid_utf8.stat().st_size

    nul_source = tmp_path / "nul.py"
    nul_source.write_bytes(b"import yaml\x00\n")
    loaded, reason, size = _load_source(nul_source, tmp_path, 1024)
    assert loaded is None
    assert reason == "binary_or_nul"
    assert size > 0

    oversized = tmp_path / "oversized.py"
    oversized.write_bytes(b"x" * 65)
    loaded, reason, size = _load_source(oversized, tmp_path, 64)
    assert loaded is None
    assert reason == "too_large"
    assert size == 65


def test_ten_input_false_clean_is_reported_partial() -> None:
    # Seven valid inputs and three malformed inputs must not yield complete coverage.
    import tempfile

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for index in range(7):
            (root / f"valid-{index:02d}.py").write_text(
                "import yaml\nyaml.safe_load(data)\n", encoding="utf-8"
            )
        malformed = {
            "bad-before.py": "def broken(:\npass\nimport yaml\nyaml.unsafe_load(data)\n",
            "bad-after.py": "import yaml\nyaml.unsafe_load(data)\ndef broken(:\npass\n",
            "bad-between.py": "import yaml\nsource = data\ndef broken(:\npass\nyaml.unsafe_load(source)\n",
        }
        for name, source in malformed.items():
            (root / name).write_text(source, encoding="utf-8")

        report = json.loads(to_json(scan(root, profile="generic")))

    analyzer = next(
        item for item in report["coverage"]["analyzers"] if item["name"] == "native-rule:FUSE-SW003"
    )
    parse_coverage = analyzer["parse_coverage"]
    assert analyzer["status"] == "partial"
    assert analyzer["findings"] == 0
    assert parse_coverage["selected_files"] == 10
    assert parse_coverage["fully_parsed_files"] == 7
    assert parse_coverage["unparseable_files"] == 3
    assert parse_coverage["not_processed_files"] == 0
    assert parse_coverage["failed_files"] == 0


def test_python_syntax_errors_do_not_claim_recovered_values() -> None:
    result = parse_python_ast("value = 1\ndef broken(:\n", "fixtures/error-after.py")

    assert isinstance(result, ParseResult)
    assert result.status == "unparseable"
    assert result.value is None
