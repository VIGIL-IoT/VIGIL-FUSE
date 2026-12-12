from __future__ import annotations

import json
from contextlib import redirect_stderr, redirect_stdout
from importlib.metadata import PackageNotFoundError
from io import StringIO
from types import SimpleNamespace
from unittest.mock import patch

from vigil_fuse.analyzer_runtime import AdapterResult
from vigil_fuse.cli import _producer_readiness, main
from vigil_fuse.model import AnalyzerStatus


def test_scan_plan_reports_producer_routes_without_running_analyzer(tmp_path) -> None:
    (tmp_path / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    stdout = StringIO()
    stderr = StringIO()

    with (
        patch("vigil_fuse.cli._optional_analyzer_available", return_value=False),
        patch("vigil_fuse.cli.scan", side_effect=AssertionError("scanner ran")) as scan_call,
        redirect_stdout(stdout),
        redirect_stderr(stderr),
    ):
        exit_code = main(
            [
                "scan",
                str(tmp_path),
                "--producer-profile",
                "standard",
                "--plan",
                "--format",
                "json",
            ]
        )

    plan = json.loads(stdout.getvalue())
    federation = plan["producer_federation"]
    assert exit_code == 0
    assert plan["executed"] is False
    assert federation["profile"] == "standard"
    assert federation["plan_only"] is True
    assert {route["capability"] for route in federation["routes"]} >= {
        "source.pattern",
        "dependency.inventory",
        "dependency.advisory",
    }
    assert all(route["status"] != "selected" for route in federation["routes"])
    scan_call.assert_not_called()


def test_scan_plan_allows_semgrep_when_docker_provides_network_isolation(tmp_path) -> None:
    (tmp_path / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    semgrep_config = tmp_path / "semgrep.yml"
    semgrep_config.write_text("rules: []\n", encoding="utf-8")
    stdout = StringIO()
    stderr = StringIO()

    with (
        patch("vigil_fuse.cli.resolve_host_executable", return_value="docker"),
        patch(
            "vigil_fuse.cli._optional_analyzer_available",
            side_effect=lambda name, *args, **kwargs: name == "semgrep",
        ),
        redirect_stdout(stdout),
        redirect_stderr(stderr),
    ):
        exit_code = main(
            [
                "scan",
                str(tmp_path),
                "--producer-profile",
                "standard",
                "--semgrep-config",
                str(semgrep_config),
                "--analyzer-sandbox",
                "docker",
                "--sandbox-image",
                "semgrep=semgrep/semgrep@sha256:" + "a" * 64,
                "--plan",
                "--format",
                "json",
            ]
        )

    plan = json.loads(stdout.getvalue())
    semgrep_stage = next(stage for stage in plan["stages"] if stage["name"] == "semgrep")
    assert exit_code == 0
    assert semgrep_stage["status"] == "planned"
    assert (
        next(
            route
            for route in plan["producer_federation"]["routes"]
            if route["capability"] == "source.pattern"
        )["status"]
        == "selected"
    )


def test_scan_report_includes_profile_routes_and_normalized_analyzer_runs(tmp_path) -> None:
    (tmp_path / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    semgrep_config = tmp_path / "semgrep.yml"
    semgrep_config.write_text("rules: []\n", encoding="utf-8")
    stdout = StringIO()
    stderr = StringIO()

    with (
        patch(
            "vigil_fuse.cli.run_semgrep",
            return_value=AdapterResult(
                AnalyzerStatus("semgrep", "partial", version="1.2.3", findings=1)
            ),
        ),
        patch("vigil_fuse.cli._optional_analyzer_available", return_value=False),
        redirect_stdout(stdout),
        redirect_stderr(stderr),
    ):
        exit_code = main(
            [
                "scan",
                str(tmp_path),
                "--producer-profile",
                "standard",
                "--semgrep-config",
                str(semgrep_config),
                "--output-dir",
                str(tmp_path / "reports"),
                "--format",
                "json",
            ]
        )

    report = json.loads((tmp_path / "reports" / "findings.json").read_text(encoding="utf-8"))
    federation = report["producer_federation"]
    assert exit_code == 2
    assert "incomplete coverage" in stderr.getvalue()
    assert federation["profile"] == "standard"
    assert federation["plan_only"] is False
    assert len(federation["routes"]) > 0
    assert federation["runs"][0]["producer_id"] == "semgrep"
    assert federation["runs"][0]["status"] == "partial"
    assert (
        next(
            route["execution_status"]
            for route in federation["routes"]
            if route["capability"] == "source.pattern"
        )
        == "executed"
    )


def test_semgrep_profile_records_digest_pinned_docker_execution(tmp_path) -> None:
    (tmp_path / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    semgrep_config = tmp_path / "semgrep.yml"
    semgrep_config.write_text("rules: []\n", encoding="utf-8")
    image_digest = "a" * 64
    semgrep_run = patch(
        "vigil_fuse.cli.run_semgrep",
        return_value=AdapterResult(
            AnalyzerStatus("semgrep", "partial", version="1.2.3", findings=1)
        ),
    )
    stdout = StringIO()
    stderr = StringIO()

    with (
        semgrep_run as run,
        patch("vigil_fuse.cli.resolve_host_executable", return_value="docker"),
        patch(
            "vigil_fuse.cli._optional_analyzer_available",
            side_effect=lambda name, *args, **kwargs: name == "semgrep",
        ),
        redirect_stdout(stdout),
        redirect_stderr(stderr),
    ):
        exit_code = main(
            [
                "scan",
                str(tmp_path),
                "--producer-profile",
                "standard",
                "--semgrep-config",
                str(semgrep_config),
                "--output-dir",
                str(tmp_path / "reports"),
                "--analyzer-sandbox",
                "docker",
                "--sandbox-image",
                f"semgrep=semgrep/semgrep@sha256:{image_digest}",
                "--format",
                "json",
            ]
        )

    assert run.called, stderr.getvalue()
    report = json.loads((tmp_path / "reports" / "findings.json").read_text(encoding="utf-8"))
    run_record = report["producer_federation"]["runs"][0]
    assert exit_code == 2
    assert run.call_args.kwargs["no_network"] is True
    assert run_record["producer_id"] == "semgrep"
    assert run_record["execution_mode"] == "docker"
    assert run_record["tool_digest"] == image_digest


def test_doctor_reports_producer_availability_separately_from_fuse_integration() -> None:
    stdout = StringIO()
    with (
        patch("vigil_fuse.cli.inspect_environment", return_value=()),
        patch(
            "vigil_fuse.cli.inspect_ghidra",
            return_value=SimpleNamespace(
                status="unavailable", version=None, launcher=None, detail="not installed"
            ),
        ),
        patch("vigil_fuse.cli.resolve_analyzer_executable", return_value=None),
        patch("vigil_fuse.cli.importlib.util.find_spec", return_value=None),
        patch(
            "vigil_fuse.clang_analyzer.inspect_clang",
            return_value=(None, AnalyzerStatus("clang", "unavailable")),
        ),
        patch(
            "vigil_fuse.cli.inspect_rtl_backend",
            return_value=("UNAVAILABLE", None, None, "UNAVAILABLE"),
        ),
        patch(
            "vigil_fuse.cli.doctor_status", return_value={"available": False, "installed": False}
        ),
        patch("vigil_fuse.cli.doctor_text", return_value=""),
        patch("vigil_fuse.cli.inspect_tool_version", return_value=None, create=True),
        redirect_stdout(stdout),
    ):
        exit_code = main(["doctor", "--format", "json"])
        text_stdout = StringIO()
        with redirect_stdout(text_stdout):
            text_exit_code = main(["doctor"])

    report = json.loads(stdout.getvalue())
    readiness = {row["producer_id"]: row for row in report["producer_readiness"]}
    assert exit_code == 0
    assert text_exit_code == 0
    assert "Ghidra Java runtime: NOT PROBED" in text_stdout.getvalue()
    assert report["docker_runtime"]["cli"]["status"] == "NOT_FOUND"
    assert report["docker_runtime"]["daemon"]["status"] == "NOT_PROBED"
    assert report["docker_runtime"]["live_validation"] == "NOT_RUN"
    assert report["ghidra_runtime"]["installation"] == "NOT_FOUND"
    assert report["ghidra_runtime"]["headless_analyzer"] == "NOT_FOUND"
    assert report["ghidra_runtime"]["java"]["executable_status"] == "NOT_PROBED"
    assert readiness["semgrep"]["availability"] == "unavailable"
    assert readiness["semgrep"]["capabilities"] == ["source.pattern"]
    assert readiness["semgrep"]["readiness_stages"] == {
        "binary": "NOT_FOUND",
        "version_probe": "NOT_PROBED",
        "adapter": "ADAPTER_AVAILABLE",
        "adapter_validation": "ADAPTER_VALIDATED",
        "live_validation": "LIVE_VALIDATION_PENDING",
    }
    assert readiness["semgrep"]["summary_status"] == "BLOCKED"
    assert readiness["semgrep"]["capability_execution_modes"] == {
        "source.pattern": ["host", "docker"]
    }
    assert readiness["semgrep"]["sandbox_requirements"] == {
        "source.pattern": "Host or Docker; Docker is required for strict no-network scans"
    }
    assert readiness["joern"]["integration"] == "import-only"
    assert readiness["joern"]["readiness_stages"]["adapter_validation"] == "ADAPTER_VALIDATED"
    assert readiness["joern"]["readiness_stages"]["live_validation"] == "BLOCKED"
    assert readiness["joern"]["summary_status"] == "ADAPTER_VALIDATED"
    assert readiness["emba"]["integration"] == "planned"
    assert readiness["emba"]["readiness_stages"]["adapter"] == "BLOCKED"
    assert readiness["emba"]["readiness_stages"]["live_validation"] == "BLOCKED"
    assert readiness["emba"]["summary_status"] == "BLOCKED"
    assert readiness["trivy"]["sandbox_requirements"] == {
        "dependency.inventory": "Docker required",
        "dependency.advisory": "Docker required",
        "iac.configuration": "Docker required",
        "secret.current-tree": "Docker required",
        "container.image": "Host only; not an OS sandbox",
    }


def test_doctor_reports_binary_present_when_version_probe_fails() -> None:
    stdout = StringIO()
    with (
        patch("vigil_fuse.cli.inspect_environment", return_value=()),
        patch(
            "vigil_fuse.cli.inspect_ghidra",
            return_value=SimpleNamespace(
                status="unavailable", version=None, launcher=None, detail="not installed"
            ),
        ),
        patch(
            "vigil_fuse.cli.resolve_analyzer_executable",
            side_effect=lambda name, **_: "C:/tools/semgrep.exe" if name == "semgrep" else None,
        ),
        patch("vigil_fuse.cli.importlib.util.find_spec", return_value=None),
        patch(
            "vigil_fuse.clang_analyzer.inspect_clang",
            return_value=(None, AnalyzerStatus("clang", "unavailable")),
        ),
        patch(
            "vigil_fuse.cli.inspect_rtl_backend",
            return_value=("UNAVAILABLE", None, None, "UNAVAILABLE"),
        ),
        patch(
            "vigil_fuse.cli.doctor_status", return_value={"available": False, "installed": False}
        ),
        patch("vigil_fuse.cli.doctor_text", return_value=""),
        patch("vigil_fuse.cli.inspect_tool_version", return_value=None),
        redirect_stdout(stdout),
    ):
        exit_code = main(["doctor", "--format", "json"])

    report = json.loads(stdout.getvalue())
    readiness = {row["producer_id"]: row for row in report["producer_readiness"]}
    assert exit_code == 0
    assert readiness["semgrep"]["readiness_stages"]["binary"] == "BINARY_PRESENT"
    assert readiness["semgrep"]["readiness_stages"]["version_probe"] == "VERSION_PROBE_FAILED"
    assert readiness["semgrep"]["summary_status"] == "BINARY_PRESENT"


def test_doctor_summarizes_unversioned_python_package_separately() -> None:
    with (
        patch("vigil_fuse.cli.resolve_analyzer_executable", return_value=None),
        patch("vigil_fuse.cli.inspect_tool_version", return_value=None),
        patch(
            "vigil_fuse.cli.importlib.util.find_spec",
            side_effect=lambda name: SimpleNamespace() if name == "lief" else None,
        ),
        patch(
            "vigil_fuse.cli.importlib_metadata.version",
            side_effect=PackageNotFoundError("lief"),
        ),
    ):
        readiness = _producer_readiness(
            (),
            SimpleNamespace(
                status="unavailable", version=None, launcher=None, detail="not installed"
            ),
        )

    lief = next(row for row in readiness if row["producer_id"] == "lief")
    assert lief["readiness_stages"]["binary"] == "NOT_FOUND"
    assert lief["readiness_stages"]["package"] == "PACKAGE_PRESENT"
    assert lief["readiness_stages"]["version_probe"] == "VERSION_PROBE_FAILED"
    assert lief["summary_status"] == "PACKAGE_PRESENT"


def test_doctor_reports_validated_adapter_without_claiming_live_validation() -> None:
    stdout = StringIO()
    with (
        patch("vigil_fuse.cli.inspect_environment", return_value=()),
        patch(
            "vigil_fuse.cli.inspect_ghidra",
            return_value=SimpleNamespace(
                status="unavailable", version=None, launcher=None, detail="not installed"
            ),
        ),
        patch(
            "vigil_fuse.cli.resolve_analyzer_executable",
            side_effect=lambda name, **_: "C:/tools/semgrep.exe" if name == "semgrep" else None,
        ),
        patch("vigil_fuse.cli.importlib.util.find_spec", return_value=None),
        patch(
            "vigil_fuse.clang_analyzer.inspect_clang",
            return_value=(None, AnalyzerStatus("clang", "unavailable")),
        ),
        patch(
            "vigil_fuse.cli.inspect_rtl_backend",
            return_value=("UNAVAILABLE", None, None, "UNAVAILABLE"),
        ),
        patch(
            "vigil_fuse.cli.doctor_status", return_value={"available": False, "installed": False}
        ),
        patch("vigil_fuse.cli.doctor_text", return_value=""),
        patch("vigil_fuse.cli.inspect_tool_version", return_value="1.188.0"),
        redirect_stdout(stdout),
    ):
        exit_code = main(["doctor", "--format", "json"])

    report = json.loads(stdout.getvalue())
    readiness = {row["producer_id"]: row for row in report["producer_readiness"]}
    assert exit_code == 0
    assert readiness["semgrep"]["readiness_stages"]["version_probe"] == "VERSION_PROBED"
    assert readiness["semgrep"]["readiness_stages"]["adapter"] == "ADAPTER_AVAILABLE"
    assert readiness["semgrep"]["readiness_stages"]["adapter_validation"] == "ADAPTER_VALIDATED"
    assert readiness["semgrep"]["readiness_stages"]["live_validation"] == "LIVE_VALIDATION_PENDING"
    assert readiness["semgrep"]["summary_status"] == "ADAPTER_VALIDATED"


def test_text_doctor_prints_derived_status_and_sandbox_requirement() -> None:
    stdout = StringIO()
    with (
        patch("vigil_fuse.cli.inspect_environment", return_value=()),
        patch(
            "vigil_fuse.cli.inspect_ghidra",
            return_value=SimpleNamespace(
                status="unavailable",
                version=None,
                launcher=None,
                java_version=None,
                java_executable=None,
                detail="not installed",
            ),
        ),
        patch("vigil_fuse.cli.resolve_analyzer_executable", return_value=None),
        patch(
            "vigil_fuse.cli.importlib.util.find_spec",
            side_effect=lambda name: SimpleNamespace() if name == "lief" else None,
        ),
        patch(
            "vigil_fuse.cli.importlib_metadata.version",
            side_effect=PackageNotFoundError("lief"),
        ),
        patch(
            "vigil_fuse.clang_analyzer.inspect_clang",
            return_value=(None, AnalyzerStatus("clang", "unavailable")),
        ),
        patch(
            "vigil_fuse.cli.inspect_rtl_backend",
            return_value=("UNAVAILABLE", None, None, "UNAVAILABLE"),
        ),
        patch(
            "vigil_fuse.cli.doctor_status", return_value={"available": False, "installed": False}
        ),
        patch("vigil_fuse.cli.doctor_text", return_value=""),
        patch("vigil_fuse.cli.inspect_tool_version", return_value=None, create=True),
        redirect_stdout(stdout),
    ):
        exit_code = main(["doctor"])

    output = stdout.getvalue()
    assert exit_code == 0
    assert "Semgrep CE: BLOCKED" in output
    assert "binary NOT_FOUND" in output
    assert "adapter validation ADAPTER_VALIDATED" in output
    assert "live validation LIVE_VALIDATION_PENDING" in output
    assert "sandbox requirement: host or Docker" in output
    assert "LIEF: PACKAGE_PRESENT" in output
    assert "package PACKAGE_PRESENT" in output
    assert "binary.metadata: execution native, import" in output
