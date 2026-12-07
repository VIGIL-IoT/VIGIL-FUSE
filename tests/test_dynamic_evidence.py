from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from vigil_fuse import dynamic_evidence as dynamic
from vigil_fuse.analyzer_contract import (
    AnalyzerRequest,
    AnalyzerResult,
    SandboxPolicy,
    container_command,
)
from vigil_fuse.analyzer_runtime import AnalyzerOutputLimitError


def plan(root: Path) -> dynamic.ExecutionPlan:
    (root / "main.c").write_text("int main(void) {return 0;}\n")
    sha = dynamic.source_digest(root)
    return dynamic.ExecutionPlan(
        "fixture:" + sha,
        sha,
        "sha256:" + "a" * 64,
        "clang-fixture",
        (("clang", "/input0/main.c", "-o", "/work/main"),),
        ("/work/main",),
        "main",
        ("ASan",),
        repetitions=2,
        expected_error="heap-buffer-overflow",
    )


def payload(error=True, exit_code=1):
    log = (
        "==42==ERROR: AddressSanitizer: heap-buffer-overflow\n #0 0x1234 in decode /input0/main.c:1:1\nTOKEN_SUPER_SECRET\n"
        if error
        else ""
    )
    return {
        "build_exit": 0,
        "binary_sha256": "b" * 64,
        "runs": [{"exit_code": exit_code, "log": log, "seconds": 0.01, "fuzz": {}}] * 2,
        "artifacts": {},
        "tool_version": "clang-fixture",
        "output_truncated": False,
    }


def fake_backend(monkeypatch, data):
    monkeypatch.setattr(dynamic, "resolve_host_executable", lambda name, *, target=None: "docker")
    monkeypatch.setattr(
        dynamic,
        "_run",
        lambda *a, **k: subprocess.CompletedProcess([], 0, "sha256:" + "a" * 64, ""),
    )
    monkeypatch.setattr(
        dynamic,
        "run_analyzer",
        lambda *a, **k: AnalyzerResult(
            "dynamic", "clang", "sha256:" + "a" * 64, "completed", json.dumps(data)
        ),
    )


def test_execution_disabled_and_explicit_authorization(tmp_path, monkeypatch):
    selected = plan(tmp_path)

    def forbidden(*a, **k):
        pytest.fail("Execution attempted without authorization")

    monkeypatch.setattr(dynamic, "resolve_host_executable", forbidden)
    assert dynamic.execute_plan(selected, tmp_path)["state"] == "NOT_RUN"
    assert dynamic.execute_plan(selected, tmp_path, authorized="yes")["state"] == "NOT_RUN"


def test_no_docker_no_host_fallback_and_missing_image(tmp_path, monkeypatch):
    selected = plan(tmp_path)
    monkeypatch.setattr(dynamic, "resolve_host_executable", lambda *_args, **_kwargs: None)
    assert dynamic.execute_plan(selected, tmp_path, authorized=True)["state"] == "UNAVAILABLE"
    monkeypatch.setattr(dynamic, "resolve_host_executable", lambda name, *, target=None: "docker")
    monkeypatch.setattr(dynamic, "_run", lambda *a, **k: subprocess.CompletedProcess([], 1, "", ""))
    assert dynamic.execute_plan(selected, tmp_path, authorized=True)["state"] == "UNAVAILABLE"


def test_shared_policy_keeps_passive_noexec_and_runtime_strong_isolation(tmp_path):
    selected = plan(tmp_path)
    request = AnalyzerRequest(
        "dynamic", "clang", selected.image, ("python3", "runner"), (tmp_path,), True
    )
    assert request.target == tmp_path
    command = container_command(request, selected.policy, "test", "docker")
    for flag in (
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges=true",
        "--cpus=1",
        "--memory=2g",
        "--pids-limit=64",
    ):
        assert flag in command
    assert any(
        argument == "--network=none" or command[index : index + 2] == ["--network", "none"]
        for index, argument in enumerate(command)
    )
    assert any("/input0,readonly" in arg for arg in command)
    assert any("/work:rw,nosuid,nodev,exec,size=" in arg for arg in command)
    assert any(
        "noexec" in arg for arg in container_command(request, SandboxPolicy(), "passive", "docker")
    )
    assert not any("docker.sock" in arg or "--device" in arg for arg in command)


def test_runtime_observation_reproduction_redaction_and_fixed_control(tmp_path, monkeypatch):
    selected = plan(tmp_path)
    fake_backend(monkeypatch, payload())
    result = dynamic.execute_plan(selected, tmp_path, authorized=True)
    assert result["state"] == "REPRODUCED"
    assert result["observations"][0]["source_location"]["file"] == "main.c"
    assert "TOKEN_SUPER_SECRET" not in json.dumps(result)
    assert "0x1234" not in json.dumps(result)
    fake_backend(monkeypatch, payload(False, 0))
    assert (
        dynamic.execute_plan(selected, tmp_path, authorized=True)["state"]
        == "EXECUTED_NO_RELEVANT_OBSERVATION"
    )
    fake_backend(monkeypatch, payload(False, 2))
    assert dynamic.execute_plan(selected, tmp_path, authorized=True)["state"] == "EXECUTION_FAILED"


def test_build_failure_inconsistent_trials_reproducer_and_content_identity(tmp_path, monkeypatch):
    selected = replace(plan(tmp_path), reproducer="main.c")
    data = payload()
    data["runs"][1] = {"exit_code": 0, "log": "", "seconds": 0.01, "fuzz": {}}
    fake_backend(monkeypatch, data)
    result = dynamic.execute_plan(selected, tmp_path, authorized=True)
    assert result["state"] == "RUNTIME_OBSERVED"
    assert (
        result["reproducer_sha256"]
        == hashlib.sha256((tmp_path / "main.c").read_bytes()).hexdigest()
    )
    data["build_exit"] = 1
    assert dynamic.execute_plan(selected, tmp_path, authorized=True)["state"] == "BUILD_FAILED"
    (tmp_path / "main.c").write_text("changed")
    with pytest.raises(ValueError, match="content"):
        dynamic.execute_plan(selected, tmp_path, authorized=True)


@pytest.mark.parametrize("status", ["timeout", "failed", "unavailable"])
def test_timeout_and_output_limit_cannot_prove_clean(tmp_path, monkeypatch, status):
    selected = plan(tmp_path)
    fake_backend(monkeypatch, payload())
    monkeypatch.setattr(
        dynamic,
        "run_analyzer",
        lambda *a, **k: AnalyzerResult("dynamic", "clang", selected.image, status),
    )
    assert dynamic.execute_plan(selected, tmp_path, authorized=True)["state"] in {
        "UNAVAILABLE",
        "EXECUTION_FAILED",
    }


def test_plan_validation_json_roundtrip_and_budget_controls(tmp_path):
    selected = plan(tmp_path)
    assert dynamic.ExecutionPlan.from_document(selected.document()) == selected
    for changed in (
        replace(selected, image="ubuntu:latest"),
        replace(selected, binary="../escape"),
        replace(selected, repetitions=0),
        replace(selected, policy=SandboxPolicy(network="bridge")),
        replace(selected, sanitizers=("TSan", "ASan")),
        replace(selected, mode="libfuzzer"),
    ):
        with pytest.raises(ValueError):
            changed.validate()


def test_container_cleanup_after_timeout_and_large_output(tmp_path, monkeypatch):
    import vigil_fuse.analyzer_contract as contract

    selected = plan(tmp_path)
    request = AnalyzerRequest(
        "dynamic", "clang", selected.image, ("python3", "runner"), (tmp_path,), True
    )
    monkeypatch.setattr(contract, "resolve_host_executable", lambda name, *, target=None: "docker")
    cleanup = []
    for failure in (subprocess.TimeoutExpired("docker", 1), AnalyzerOutputLimitError("large")):

        def run(command, **kwargs):
            cleanup.append(command)
            if command[1] == "run":
                raise failure
            return subprocess.CompletedProcess(command, 0, "", "")

        monkeypatch.setattr(contract, "_run", run)
        result = contract.run_analyzer(request, selected.policy)
        assert result.status in {"failed", "timeout"}
        assert cleanup[-1][1:3] == ["rm", "--force"]
