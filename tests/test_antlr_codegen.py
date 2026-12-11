from __future__ import annotations

from pathlib import Path

import pytest

from scripts.generate_antlr_parsers import (
    OUTPUT_DIR,
    _annotate_generated_source,
    sync_generated_outputs,
    verify_generator_checksum,
    verify_generator_version,
    verify_pinned_grammar_files,
)


def test_generator_rejects_a_checksum_mismatch(tmp_path: Path) -> None:
    jar = tmp_path / "antlr.jar"
    jar.write_bytes(b"not the pinned generator")

    with pytest.raises(ValueError, match="SHA-256"):
        verify_generator_checksum(jar)


def test_generator_rejects_a_version_mismatch() -> None:
    with pytest.raises(ValueError, match="4.13.2"):
        verify_generator_version("ANTLR Parser Generator Version 4.14.0")


def test_generator_rejects_modified_pinned_grammar(tmp_path: Path) -> None:
    (tmp_path / "SystemVerilogLexer.g4").write_text("modified grammar\n", encoding="utf-8")
    (tmp_path / "SystemVerilogParser.g4").write_text("modified parser\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Git blob"):
        verify_pinned_grammar_files(tmp_path)


def test_generated_from_comment_uses_repository_relative_grammar_path() -> None:
    generated = _annotate_generated_source(
        "# Generated from C:/private/worktree/SystemVerilogLexer.g4 by ANTLR 4.13.2\n",
        "SystemVerilogLexer.py",
    )

    assert (
        "# Generated from grammars/antlr/systemverilog/SystemVerilogLexer.g4 by ANTLR 4.13.2"
        in generated
    )
    assert "C:/private/worktree" not in generated


def test_committed_generated_sources_have_no_absolute_grammar_paths() -> None:
    for filename in ("SystemVerilogLexer.py", "SystemVerilogParser.py"):
        source = (OUTPUT_DIR / filename).read_text(encoding="utf-8")
        assert "# Generated from grammars/antlr/systemverilog/" in source
        assert not any(
            line.startswith("# Generated from C:/") or line.startswith("# Generated from /")
            for line in source.splitlines()
        )
        assert all(line == line.rstrip(" \t") for line in source.splitlines())
        assert source.endswith("\n") and not source.endswith("\n\n")


def test_generated_annotation_removes_trailing_whitespace() -> None:
    generated = _annotate_generated_source(
        "# Generated from C:/private/SystemVerilogLexer.g4 by ANTLR 4.13.2  \nprint('ok')  \n\n",
        "SystemVerilogLexer.py",
    )

    assert all(line == line.rstrip(" \t") for line in generated.splitlines())
    assert generated.endswith("\n") and not generated.endswith("\n\n")


def test_check_mode_reports_stale_outputs_without_writing(tmp_path: Path) -> None:
    output = tmp_path / "generated"
    output.mkdir()
    existing = output / "SystemVerilogLexer.py"
    existing.write_text("old output\n", encoding="utf-8")
    before = {path.name: path.read_bytes() for path in output.iterdir()}

    stale = sync_generated_outputs(
        output,
        {"SystemVerilogLexer.py": b"new output\n", "SystemVerilogParser.py": b"parser\n"},
        check=True,
    )

    assert stale == ("SystemVerilogLexer.py", "SystemVerilogParser.py")
    assert {path.name: path.read_bytes() for path in output.iterdir()} == before


def test_generation_mode_writes_only_expected_outputs(tmp_path: Path) -> None:
    output = tmp_path / "generated"

    stale = sync_generated_outputs(
        output,
        {"SystemVerilogLexer.py": b"lexer\n", "SystemVerilogParser.py": b"parser\n"},
        check=False,
    )

    assert stale == ()
    assert {path.name for path in output.iterdir()} == {
        "SystemVerilogLexer.py",
        "SystemVerilogParser.py",
    }
