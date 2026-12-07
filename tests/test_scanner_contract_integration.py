from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from vigil_fuse.analyzer_contract import AnalyzerRequest, SandboxPolicy, run_analyzer
from vigil_fuse.analyzer_runtime import AnalyzerCancelledError


def test_passive_container_enforces_stream_limits_in_shared_runner(tmp_path: Path) -> None:
    request = AnalyzerRequest(
        "oqs-scanner",
        "fixture",
        "sha256:" + "a" * 64,
        ("oqs-scanner", "scan"),
        (tmp_path,),
        authorized=True,
    )
    calls = []

    def complete(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "{}", "")

    with (
        patch("vigil_fuse.analyzer_contract.resolve_host_executable", return_value="docker"),
        patch("vigil_fuse.analyzer_contract._run", side_effect=complete),
    ):
        result = run_analyzer(request, SandboxPolicy(stdout_limit=2048, stderr_limit=512))

    assert result.status == "completed"
    assert calls[0][1].get("stdout_limit_bytes") == 2048
    assert calls[0][1].get("stderr_limit_bytes") == 512
    assert calls[0][1].get("force_host") is True
    assert calls[1][0][1:3] == ["rm", "--force"]


@pytest.mark.parametrize("cleanup_code", [0, 1])
def test_passive_container_cancellation_preserves_status_and_cleanup(
    tmp_path: Path, cleanup_code: int
) -> None:
    request = AnalyzerRequest(
        "oqs-scanner",
        "fixture",
        "sha256:" + "a" * 64,
        ("oqs-scanner", "scan"),
        (tmp_path,),
        authorized=True,
    )
    calls = []

    def cancel(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if command[1] == "run":
            raise AnalyzerCancelledError("cancelled fixture")
        return subprocess.CompletedProcess(command, cleanup_code, "", "")

    with (
        patch("vigil_fuse.analyzer_contract.resolve_host_executable", return_value="docker"),
        patch("vigil_fuse.analyzer_contract._run", side_effect=cancel),
    ):
        result = run_analyzer(request)

    assert result.status == "cancelled"
    assert calls[-1][1:3] == ["rm", "--force"]
    assert ("Container cleanup could not be verified." in result.limitations) == bool(cleanup_code)
