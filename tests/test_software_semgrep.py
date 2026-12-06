import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from vigil_fuse.analyzer_runtime import analyzer_sandbox_context
from vigil_fuse.analyzer_sandbox import AnalyzerSandbox
from vigil_fuse.software_semgrep import parse_semgrep, run_semgrep


def result(path: str = "app.py") -> dict:
    return {
        "version": "1.0",
        "results": [
            {
                "check_id": "python.example.rule",
                "path": path,
                "start": {"line": 3},
                "end": {"line": 3},
                "extra": {
                    "severity": "WARNING",
                    "message": "SECRET_DO_NOT_STORE",
                    "metadata": {"cwe": ["CWE-78: Command Injection"]},
                },
            }
        ],
        "errors": [],
    }


def test_normalizes_without_persisting_source_or_message(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("pass\n", encoding="utf-8")
    findings, partial = parse_semgrep(json.dumps(result()), tmp_path, "test")
    assert not partial
    assert findings[0].analyzer == "semgrep"
    assert findings[0].severity == "medium"
    assert findings[0].applicability == "candidate"
    assert findings[0].references == ("https://cwe.mitre.org/data/definitions/78.html",)
    assert "SECRET_DO_NOT_STORE" not in repr(findings)


def test_maps_container_paths_and_rejects_paths_outside_the_input_mount(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("pass\n", encoding="utf-8")
    findings, partial = parse_semgrep(
        json.dumps(result("/fuse/input/app.py")),
        tmp_path,
        "test",
        container_root="/fuse/input",
    )
    assert not partial
    assert findings[0].file == "app.py"

    for path in ("/fuse/input/../outside.py", "/fuse/readonly-0/rules.yml"):
        with pytest.raises(ValueError):
            parse_semgrep(
                json.dumps(result(path)),
                tmp_path,
                "test",
                container_root="/fuse/input",
            )


def test_rejects_untrusted_outputs(tmp_path: Path) -> None:
    for data in (
        '{"results":[],"results":[],"errors":[]}',
        "{",
        json.dumps(result("../outside.py")),
    ):
        with pytest.raises(ValueError):
            parse_semgrep(data, tmp_path, "test")


def test_optional_execution_and_strict_offline(tmp_path: Path) -> None:
    config = tmp_path / "rules.yml"
    config.write_text("rules: []", encoding="utf-8")
    with (
        patch("vigil_fuse.software_semgrep.resolve_analyzer_executable", return_value="semgrep"),
        patch(
            "vigil_fuse.software_semgrep._run",
            return_value=subprocess.CompletedProcess([], 0, json.dumps(result()), ""),
        ) as invoke,
    ):
        assert run_semgrep(tmp_path, config, no_network=True).status.status == "skipped"
        invoke.assert_not_called()
        analysis = run_semgrep(tmp_path, config, no_network=False)
        assert analysis.status.status == "partial"
        assert analysis.status.version == "1.0"
        assert len(analysis.findings) == 1
        assert analysis.status.configuration_sha256 is not None
        assert "--metrics=off" in invoke.call_args.args[0]


def test_report_version_is_used_when_cli_version_probe_is_unavailable(
    tmp_path: Path,
) -> None:
    config = tmp_path / "rules.yml"
    config.write_text("rules: []", encoding="utf-8")
    with (
        patch("vigil_fuse.software_semgrep.resolve_analyzer_executable", return_value="semgrep"),
        patch(
            "vigil_fuse.software_semgrep._run",
            return_value=subprocess.CompletedProcess([], 0, json.dumps(result()), ""),
        ),
    ):
        analysis = run_semgrep(tmp_path, config, no_network=False)

    assert analysis.status.version == "1.0"


def test_untrusted_report_version_is_not_persisted(tmp_path: Path) -> None:
    config = tmp_path / "rules.yml"
    config.write_text("rules: []", encoding="utf-8")
    report = result()
    report["version"] = "1.0\n\x1b[31m"
    with (
        patch("vigil_fuse.software_semgrep.resolve_analyzer_executable", return_value="semgrep"),
        patch(
            "vigil_fuse.software_semgrep._run",
            return_value=subprocess.CompletedProcess([], 0, json.dumps(report), ""),
        ),
    ):
        analysis = run_semgrep(tmp_path, config, no_network=False)

    assert analysis.status.version is None


def test_remote_rule_inheritance_is_rejected_before_semgrep_runs(tmp_path: Path) -> None:
    config = tmp_path / "rules.yml"
    config.write_text("extends: p/security-audit\nrules: []\n", encoding="utf-8")

    with (
        patch("vigil_fuse.software_semgrep.resolve_analyzer_executable", return_value="semgrep"),
        patch("vigil_fuse.software_semgrep._run") as invoke,
    ):
        result = run_semgrep(tmp_path, config, no_network=False)

    assert result.status.status == "failed"
    invoke.assert_not_called()


def test_local_rules_run_inside_a_no_network_semgrep_container(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("pass\n", encoding="utf-8")
    config = tmp_path / "rules.yml"
    config.write_text("rules: []\n", encoding="utf-8")
    image = "semgrep/semgrep@sha256:" + "a" * 64
    sandbox = AnalyzerSandbox(runtime="docker", images={"semgrep": image}, target=tmp_path)
    with (
        patch(
            "vigil_fuse.analyzer_runtime.subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 0, "sha256:" + "b" * 64 + '|["semgrep"]', ""
            ),
        ),
        patch(
            "vigil_fuse.software_semgrep._run",
            return_value=subprocess.CompletedProcess(
                [], 0, json.dumps(result("/fuse/input/app.py")), ""
            ),
        ) as invoke,
        analyzer_sandbox_context(sandbox, target=tmp_path),
    ):
        analysis = run_semgrep(tmp_path, config, no_network=True)

    assert analysis.status.status == "partial"
    assert len(analysis.findings) == 1
    invoke.assert_called_once()
