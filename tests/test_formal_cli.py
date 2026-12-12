from __future__ import annotations

import json
import hashlib
from types import SimpleNamespace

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


def test_default_backend_preserves_success_status_and_v1_sidecar(tmp_path, monkeypatch) -> None:
    from vigil_fuse import formal_validation

    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"
    observed_solvers = []

    def custom_unsat(problem, *, backend, timeout_seconds, target):
        observed_solvers.append(backend)
        return formal_validation.SolverExecution(
            backend=backend,
            status="UNSAT",
            version="test solver",
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=0.01,
            timeout_seconds=timeout_seconds,
        )

    monkeypatch.setattr(formal_validation, "run_formal_solver", custom_unsat)
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 0
    assert observed_solvers == ["z3", "cvc5"]
    assert report["schema_version"] == "fuse-formal-validation-1"
    assert report["status"] == "UNSAT"
    assert "routing" not in report


def test_custom_backend_passes_explicit_toolchain_root_to_solver_runner(
    tmp_path, monkeypatch
) -> None:
    from vigil_fuse import formal_validation

    source_directory = tmp_path / "source"
    source_directory.mkdir()
    source = source_directory / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    toolchain_root = tmp_path / "oss-cad-suite"
    (toolchain_root / "bin").mkdir(parents=True)
    (toolchain_root / "lib").mkdir()
    output = tmp_path / "formal.json"
    calls = []

    def custom_unsat(problem, *, backend, timeout_seconds, target, **kwargs):
        calls.append(kwargs)
        return formal_validation.SolverExecution(
            backend=backend,
            status="UNSAT",
            version="test solver",
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=0.01,
            timeout_seconds=timeout_seconds,
        )

    model = formal_validation.TransitionSystem(
        target_signal="debug_enable",
        guard_signal="auth_ok",
        input_signals=("auth_ok", "debug_req", "rst_n"),
        assignments=(
            formal_validation.GuardedAssignment(
                target_signal="debug_enable",
                condition=formal_validation.BooleanExpression.signal("auth_ok"),
                value=formal_validation.BooleanExpression.signal("debug_req"),
                line=1,
            ),
        ),
        initial_value=False,
    )
    module = SimpleNamespace(kind="module", name="candidate")
    parsed_rtl = SimpleNamespace(directives=(), units=(module,))
    monkeypatch.setattr(formal_validation, "run_formal_solver", custom_unsat)
    monkeypatch.setattr(
        "vigil_fuse.parsers.antlr.systemverilog.adapter.parse_systemverilog",
        lambda *_args, **_kwargs: SimpleNamespace(status="full", value=parsed_rtl),
    )
    monkeypatch.setattr(
        "vigil_fuse.rtl_formal.lower_rtl_transition", lambda *_args, **_kwargs: model
    )
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--toolchain-root",
            str(toolchain_root),
            "--backend",
            "custom-smt",
            "--solver",
            "z3",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    assert code == 0
    assert len(calls) == 1
    assert all(call["toolchain_root"] == toolchain_root for call in calls)


def test_explicit_symbiyosys_backend_does_not_fall_back_to_custom_solver(
    tmp_path, monkeypatch
) -> None:
    from vigil_fuse import formal_validation, sby_backend

    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"
    observed = {}

    def unexpected_custom_solver(*_args, **_kwargs):
        raise AssertionError("explicit SymbiYosys selection ran the custom solver")

    def missing_sby_tools(prepared, **kwargs):
        observed["prepared"] = prepared
        observed["kwargs"] = kwargs
        return sby_backend.SbyRunResult(
            native_status="UNSUPPORTED",
            bound=prepared.bound,
            engine_depth=prepared.engine_depth,
            solver=prepared.solver,
            sby_version=None,
            solver_version=None,
            yosys_version=None,
            return_code=None,
            elapsed_seconds=0.0,
            timeout_seconds=5,
            diagnostic_code="formal-tool-not-found",
        )

    monkeypatch.setattr(formal_validation, "run_formal_solver", unexpected_custom_solver)
    monkeypatch.setattr(sby_backend, "run_sby_validation", missing_sby_tools)
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--request",
            "debug_req",
            "--backend",
            "symbiyosys",
            "--solver",
            "z3",
            "--toolchain-root",
            str(tmp_path / "toolchain"),
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 2
    assert report["schema_version"] == "fuse-formal-validation-2"
    assert report["outcome"] == "UNSUPPORTED"
    assert report["backend_runs"][0]["backend"] == "symbiyosys"
    assert observed["prepared"].binding.structural_evidence
    assert observed["kwargs"]["toolchain_root"] == tmp_path / "toolchain"


def test_cli_formal_artifact_imports_as_immutable_report_evidence(tmp_path, monkeypatch) -> None:
    from vigil_fuse import evidence_graph as eg, sby_backend

    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"
    result = sby_backend.SbyRunResult(
        native_status="PASS",
        bound=4,
        engine_depth=5,
        solver="z3",
        sby_version="SBY test",
        solver_version="Z3 test",
        yosys_version="Yosys test",
        return_code=0,
        elapsed_seconds=0.01,
        timeout_seconds=30,
    )
    monkeypatch.setattr(sby_backend, "run_sby_validation", lambda *_args, **_kwargs: result)

    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--request",
            "debug_req",
            "--backend",
            "symbiyosys",
            "--solver",
            "z3",
            "--bound",
            "4",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    formal_document = json.loads(output.read_text(encoding="utf-8"))
    assert code == 0
    assert formal_document["outcome"] == "BOUNDED_NO_COUNTEREXAMPLE"
    finding = {
        "id": "FUSE-RTL-002:candidate.sv:2",
        "fingerprint": hashlib.sha256(b"CLI finding").hexdigest(),
        "analyzer": "rtl-security",
        "rule_id": "FUSE-RTL-002",
        "location": {"file": "candidate.sv"},
    }
    report = {
        "schema_version": "fuse-report-1",
        "target": "cli-formal-import",
        "scan": {"input_manifest_sha256": "1" * 64},
        "coverage": {"analyzers": []},
        "findings": [finding],
        "hardware_inventory": {
            "rtl_analysis": {
                "files": [
                    {
                        "path": "candidate.sv",
                        "language": "systemverilog",
                        "parse_status": "antlr",
                        "units": [{"kind": "module", "name": "candidate", "line": 1}],
                    }
                ],
                "evidence": [],
            }
        },
    }
    graph = eg.graph_from_report(report)
    eg.import_formal_validation(
        graph,
        source_report=report,
        finding_id=finding["id"],
        finding_fingerprint=finding["fingerprint"],
        finding_sha256=hashlib.sha256(eg.canonical(finding).encode("utf-8")).hexdigest(),
        artifact=formal_document,
    )

    assert eg.EvidenceGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()


def test_auto_backend_does_not_fallback_after_selected_custom_backend_fails(
    tmp_path, monkeypatch
) -> None:
    from vigil_fuse import formal_validation, sby_backend

    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"
    readiness = {
        "solvers": {
            "z3": {"binary": {"status": "AVAILABLE"}},
            "cvc5": {"binary": {"status": "AVAILABLE"}},
        },
        "symbiyosys": {"summary_status": "READY_FOR_VALIDATION"},
    }
    calls = {"custom": 0, "sby": 0}

    def failed_custom_solver(problem, *, backend, timeout_seconds, target):
        calls["custom"] += 1
        return formal_validation.SolverExecution(
            backend=backend,
            status="UNSUPPORTED",
            version=None,
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=0.0,
            timeout_seconds=timeout_seconds,
            diagnostic_code="solver-not-found",
        )

    def unexpected_sby(*_args, **_kwargs):
        calls["sby"] += 1
        raise AssertionError("automatic routing retried with SBY after a runtime failure")

    monkeypatch.setattr(formal_validation, "inspect_formal_readiness", lambda **_kwargs: readiness)
    monkeypatch.setattr(formal_validation, "run_formal_solver", failed_custom_solver)
    monkeypatch.setattr(sby_backend, "run_sby_validation", unexpected_sby)
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--backend",
            "auto",
            "--solver",
            "z3",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 2
    assert calls == {"custom": 1, "sby": 0}
    assert report["routing"] == {"requested": "auto", "selected": "custom-smt"}
    assert report["status"] == "UNSUPPORTED"


def test_auto_routes_to_sby_only_when_custom_tools_are_missing_and_sby_is_ready(
    tmp_path, monkeypatch
) -> None:
    from vigil_fuse import formal_validation, sby_backend

    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"
    readiness = {
        "solvers": {
            "z3": {"binary": {"status": "MISSING"}},
            "cvc5": {"binary": {"status": "MISSING"}},
        },
        "symbiyosys": {
            "toolchain_root": {"status": "PATH"},
            "yosys": {"status": "AVAILABLE"},
            "sby": {"status": "AVAILABLE"},
            "solvers": {
                "z3": {"status": "AVAILABLE"},
                "cvc5": {"status": "MISSING"},
            },
        },
    }
    observed = {"custom": 0, "sby": 0}

    def unexpected_custom_solver(*_args, **_kwargs):
        observed["custom"] += 1
        raise AssertionError("automatic selection used an unavailable custom solver")

    def bounded_sby_pass(prepared, **_kwargs):
        observed["sby"] += 1
        return sby_backend.SbyRunResult(
            native_status="PASS",
            bound=prepared.bound,
            engine_depth=prepared.engine_depth,
            solver=prepared.solver,
            sby_version="SBY test",
            solver_version="Z3 test",
            yosys_version="Yosys test",
            return_code=0,
            elapsed_seconds=0.01,
            timeout_seconds=5,
        )

    monkeypatch.setattr(formal_validation, "inspect_formal_readiness", lambda **_kwargs: readiness)
    monkeypatch.setattr(formal_validation, "run_formal_solver", unexpected_custom_solver)
    monkeypatch.setattr(sby_backend, "run_sby_validation", bounded_sby_pass)
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--backend",
            "auto",
            "--solver",
            "z3",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 0
    assert observed == {"custom": 0, "sby": 1}
    assert report["requested_backend"] == "auto"
    assert report["selected_backend"] == "symbiyosys"
    assert report["status"] == "BOUNDED_NO_COUNTEREXAMPLE"
    assert report["artifact"]["outcome"] == "BOUNDED_NO_COUNTEREXAMPLE"


def test_auto_unsupported_model_does_not_invoke_either_backend(tmp_path, monkeypatch) -> None:
    from vigil_fuse import formal_validation, sby_backend

    source = tmp_path / "candidate.sv"
    source.write_text(
        SOURCE.replace("endmodule", "assign debug_enable = debug_req;\nendmodule"), encoding="utf-8"
    )
    output = tmp_path / "formal.json"
    readiness = {
        "solvers": {"z3": {"binary": {"status": "AVAILABLE"}}},
        "symbiyosys": {"summary_status": "READY_FOR_VALIDATION"},
    }

    def unexpected_backend(*_args, **_kwargs):
        raise AssertionError("unsupported model reached a formal backend")

    monkeypatch.setattr(formal_validation, "inspect_formal_readiness", lambda **_kwargs: readiness)
    monkeypatch.setattr(formal_validation, "run_formal_solver", unexpected_backend)
    monkeypatch.setattr(sby_backend, "run_sby_validation", unexpected_backend)
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--backend",
            "auto",
            "--solver",
            "z3",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 2
    assert report["status"] == "UNSUPPORTED"
    assert report["routing"] == {"requested": "auto", "selected": "unsupported"}


def test_both_backends_preserve_results_and_report_bounded_agreement(tmp_path, monkeypatch) -> None:
    from vigil_fuse import formal_validation, sby_backend

    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"

    def custom_unsat(problem, *, backend, timeout_seconds, target):
        return formal_validation.SolverExecution(
            backend=backend,
            status="UNSAT",
            version="Z3 test",
            problem_fingerprint=problem.fingerprint,
            elapsed_seconds=0.01,
            timeout_seconds=timeout_seconds,
        )

    def sby_pass(prepared, **_kwargs):
        return sby_backend.SbyRunResult(
            native_status="PASS",
            bound=prepared.bound,
            engine_depth=prepared.engine_depth,
            solver=prepared.solver,
            sby_version="SBY test",
            solver_version="Z3 test",
            yosys_version="Yosys test",
            return_code=0,
            elapsed_seconds=0.01,
            timeout_seconds=5,
        )

    monkeypatch.setattr(formal_validation, "run_formal_solver", custom_unsat)
    monkeypatch.setattr(sby_backend, "run_sby_validation", sby_pass)
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--backend",
            "both",
            "--solver",
            "z3",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 0
    assert report["selected_backend"] == "both"
    assert report["status"] == "AGREEMENT"
    assert report["comparison"] == "AGREEMENT_BOUNDED_NO_COUNTEREXAMPLE"
    assert report["custom_smt"]["status"] == "UNSAT"
    assert report["symbiyosys"][0]["outcome"] == "BOUNDED_NO_COUNTEREXAMPLE"


def test_sby_solver_both_does_not_promote_one_pass_over_one_unknown(tmp_path, monkeypatch) -> None:
    from vigil_fuse import formal_validation, sby_backend

    source = tmp_path / "candidate.sv"
    source.write_text(SOURCE, encoding="utf-8")
    output = tmp_path / "formal.json"

    def mixed_sby_results(prepared, **_kwargs):
        return sby_backend.SbyRunResult(
            native_status="PASS" if prepared.solver == "z3" else "UNKNOWN",
            bound=prepared.bound,
            engine_depth=prepared.engine_depth,
            solver=prepared.solver,
            sby_version="SBY test",
            solver_version="test solver",
            yosys_version="Yosys test",
            return_code=0,
            elapsed_seconds=0.01,
            timeout_seconds=5,
        )

    def unexpected_custom_solver(*_args, **_kwargs):
        raise AssertionError("SymbiYosys-only route invoked the custom solver")

    monkeypatch.setattr(sby_backend, "run_sby_validation", mixed_sby_results)
    monkeypatch.setattr(formal_validation, "run_formal_solver", unexpected_custom_solver)
    code = cli.main(
        [
            "formal-validate-rtl",
            str(source),
            "--target",
            "debug_enable",
            "--guard",
            "auth_ok",
            "--backend",
            "symbiyosys",
            "--solver",
            "both",
            "--output",
            str(output),
        ],
        _show_banner=False,
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 2
    assert report["status"] == "UNKNOWN"
    assert [item["outcome"] for item in report["backend_artifacts"]] == [
        "BOUNDED_NO_COUNTEREXAMPLE",
        "UNKNOWN",
    ]
