from __future__ import annotations

import json
from pathlib import Path

from scripts.compare_rtl_parsers import compare_corpus, compare_source
from vigil_fuse.parsers.antlr.systemverilog import adapter


def test_comparison_accepts_the_parser_per_file_timeout_limit(tmp_path: Path) -> None:
    report = compare_corpus(tmp_path, timeout_seconds=adapter._MAX_PARSE_SECONDS_PER_FILE)

    assert report["limits"]["timeout_seconds"] == adapter._MAX_PARSE_SECONDS_PER_FILE


def test_comparison_reports_parser_neutral_counts_and_coverage() -> None:
    source = """\
module access_ctrl(
    input logic clk,
    input logic auth_ok,
    output logic debug_enable,
    output logic security_bypass
);
    logic state;
    assign security_bypass = 1'b1;
    always_ff @(posedge clk) begin
        if (auth_ok) state <= 1'b1;
        else state <= 1'b0;
    end
    assign debug_enable = state;
endmodule
"""

    row = compare_source(source, "rtl/access_ctrl.sv")

    assert row["native"]["status"] == "partial"
    assert row["native"]["metrics"]["modules"] == 1
    assert row["antlr"]["status"] == "full"
    assert row["antlr"]["metrics"]["modules"] == 1
    assert row["antlr"]["metrics"]["ports"] == 4
    assert row["antlr"]["metrics"]["assignments"] >= 2
    assert row["antlr"]["metrics"]["conditions"] >= 1
    assert row["antlr"]["metrics"]["processes"] == 1
    assert row["antlr"]["metrics"]["security_evidence"] >= 1


def test_comparison_corpus_skips_oversized_source_and_sorts_paths(tmp_path: Path) -> None:
    (tmp_path / "b.sv").write_text("module b; endmodule\n", encoding="utf-8")
    (tmp_path / "a.sv").write_text("module a; endmodule\n", encoding="utf-8")
    (tmp_path / "large.sv").write_text("module too_large; endmodule\n", encoding="utf-8")
    (tmp_path / "z.sv").write_text("module z; endmodule\n", encoding="utf-8")

    report = compare_corpus(tmp_path, max_files=3, max_file_bytes=24)
    encoded = json.dumps(report, sort_keys=True)

    assert report["files"][0]["path"] == "a.sv"
    assert report["files"][-1]["path"] == "large.sv"
    assert report["files"][-1]["native"]["reason"] == "file byte limit reached"
    assert report["files"][-1]["antlr"]["status"] == "partial"
    assert "C:\\Users" not in encoded
    assert report["omitted_files"] == 1
    assert report["summary"]["antlr"]["files"] == 3
    assert "not_processed" not in report["summary"]["antlr"]["coverage"]
    assert sum(report["summary"]["antlr"]["coverage"].values()) == 3


def test_comparison_reports_invalid_utf8_as_partial(tmp_path: Path) -> None:
    source = tmp_path / "invalid.sv"
    source.write_bytes(b"module bad; \xff endmodule\n")

    report = compare_corpus(tmp_path)

    assert report["files"][0]["native"]["status"] == "partial"
    assert report["files"][0]["antlr"]["status"] == "partial"
    assert report["files"][0]["native"]["reason"] == (
        "invalid UTF-8 bytes were replaced during decoding"
    )
