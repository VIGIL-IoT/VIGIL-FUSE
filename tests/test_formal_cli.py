from __future__ import annotations

import json

from vigil_fuse import cli


SOURCE = """module candidate (
  input logic clk,
  input logic rst_n,
  input logic auth_ok,
  input logic debug_req,
  output logic debug_enable
);
  always_ff @(posedge clk) begin
    if (!rst_n) debug_enable <= 1'b0;
    else if (auth_ok) debug_enable <= debug_req;
  end
endmodule
"""


def test_formal_cli_writes_smt_and_separate_candidate_sidecar_when_solver_missing(
    tmp_path, monkeypatch, capsys
) -> None:
    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"
    smt2 = tmp_path / "formal.smt2"
    monkeypatch.setattr(
        "vigil_fuse.analyzer_runtime.resolve_host_executable",
        lambda *_args, **_kwargs: None,
    )

    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--solver",
            "both",
            "--candidate-id",
            "FUSE001-abc123",
            "--output",
            str(output),
            "--smt2-output",
            str(smt2),
        ],
        _show_banner=False,
    )

    assert code == 2
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["status"] == "UNSUPPORTED"
    assert report["candidate_id"] == "FUSE001-abc123"
    assert report["problem_sha256"]
    assert [item["status"] for item in report["solver_runs"]] == ["UNSUPPORTED", "UNSUPPORTED"]
    assert smt2.is_file()
    assert "debug_req" not in smt2.read_text(encoding="utf-8")
    assert "SAT" not in capsys.readouterr().out
