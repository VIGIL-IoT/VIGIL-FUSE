"""Common opt-in execution contract for passive evidence producers."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import subprocess
import uuid

from .analyzer_runtime import (
    AnalyzerCancelledError,
    AnalyzerOutputLimitError,
    _run,
    process_cancellation_event,
    process_execution_policy,
    resolve_host_executable,
)
from .analyzer_sandbox import ContainerPolicy as SandboxPolicy
from .analyzer_sandbox import container_isolation_arguments, validate_image_reference
from .evidence_graph import text
from .path_safety import assert_no_path_aliases

__all__ = (
    "SandboxPolicy",
    "AnalyzerRequest",
    "AnalyzerResult",
    "container_command",
    "run_analyzer",
)


@dataclass(frozen=True)
class AnalyzerRequest:
    tool: str
    tool_version: str
    image: str
    command: tuple[str, ...]
    inputs: tuple[Path, ...]
    authorized: bool = False

    @property
    def target(self) -> Path | None:
        """Use the first read-only mount as the selected analysis target."""
        return self.inputs[0] if self.inputs else None


@dataclass(frozen=True)
class AnalyzerResult:
    tool: str
    tool_version: str
    tool_digest: str
    status: str
    stdout: str = ""
    limitations: tuple[str, ...] = ()


def container_command(
    request: AnalyzerRequest, policy: SandboxPolicy, name: str, runtime: str
) -> list[str]:
    policy.validate()
    if request.authorized is not True:
        raise ValueError("Explicit analyzer execution authorization required")
    text(request.tool)
    text(request.tool_version)
    image = validate_image_reference(request.image)
    if not request.command or len(request.command) > 32 or request.command[0].startswith("-"):
        raise ValueError("Invalid analyzer command")
    if any(
        not isinstance(arg, str) or len(arg) > 32768 or "\x00" in arg for arg in request.command
    ):
        raise ValueError("Invalid analyzer argument")
    if len(request.inputs) > 8:
        raise ValueError("Too many analyzer mounts")
    command = [
        runtime,
        "run",
        "--rm",
        "--pull=never",
        "--name",
        name,
        *container_isolation_arguments(policy),
        "--workdir=/work",
        "--tmpfs",
        f"/work:rw,nosuid,nodev,{'exec' if policy.executable_scratch else 'noexec'},size={policy.temporary_mb}m,mode=1777",
    ]
    for variable in policy.environment:
        command.extend(("--env", variable))
    for index, source in enumerate(request.inputs):
        assert_no_path_aliases(source)
        if source.is_symlink() or not source.exists() or "," in str(source.resolve()):
            raise ValueError("Invalid analyzer input mount")
        command.extend(
            ("--mount", f"type=bind,source={source.resolve()},target=/input{index},readonly")
        )
    command.extend(("--entrypoint", request.command[0], image, *request.command[1:]))
    return command


def run_analyzer(
    request: AnalyzerRequest, policy: SandboxPolicy = SandboxPolicy()
) -> AnalyzerResult:
    """No host fallback, image pulling, writable host mounts, or target execution."""
    runtime = resolve_host_executable("docker", target=request.target)
    name = "fuse-evidence-" + uuid.uuid4().hex
    command = container_command(request, policy, name, runtime or "docker")
    base = (request.tool, request.tool_version, request.image)
    if runtime is None:
        return AnalyzerResult(
            *base, status="unavailable", limitations=("Docker unavailable; no host fallback.",)
        )
    try:
        with process_execution_policy("offline"):
            result = _run(
                command,
                timeout=policy.timeout,
                output_limit_bytes=policy.stdout_limit + policy.stderr_limit,
                stdout_limit_bytes=policy.stdout_limit,
                stderr_limit_bytes=policy.stderr_limit,
                force_host=True,
            )
        if result.returncode != 0:
            outcome = AnalyzerResult(
                *base,
                status="failed",
                limitations=(
                    "Analyzer failed; diagnostics omitted to protect sensitive material.",
                ),
            )
        elif (
            len(result.stdout.encode()) > min(policy.stdout_limit, policy.artifact_size)
            or len(result.stderr.encode()) > policy.stderr_limit
        ):
            outcome = AnalyzerResult(
                *base, status="failed", limitations=("Analyzer output exceeded budget.",)
            )
        else:
            outcome = AnalyzerResult(*base, status="completed", stdout=result.stdout)
    except subprocess.TimeoutExpired:
        outcome = AnalyzerResult(*base, status="timeout", limitations=("Analyzer timeout.",))
    except AnalyzerCancelledError:
        outcome = AnalyzerResult(
            *base, status="cancelled", limitations=("Analyzer execution was cancelled.",)
        )
    except (OSError, AnalyzerOutputLimitError):
        outcome = AnalyzerResult(
            *base,
            status="failed",
            limitations=("Analyzer unavailable or output budget exceeded.",),
        )
    # Killing a Docker client alone does not guarantee container teardown.
    try:
        with process_cancellation_event(None), process_execution_policy("offline"):
            cleanup = _run(
                [runtime, "rm", "--force", name],
                timeout=10,
                output_limit_bytes=4096,
                force_host=True,
            )
        if cleanup.returncode != 0 and outcome.status in {"failed", "timeout", "cancelled"}:
            outcome = replace(
                outcome,
                limitations=(*outcome.limitations, "Container cleanup could not be verified."),
            )
    except (OSError, subprocess.TimeoutExpired, AnalyzerCancelledError, AnalyzerOutputLimitError):
        outcome = replace(
            outcome,
            status="failed",
            stdout="",
            limitations=(
                *outcome.limitations,
                "Container cleanup failed; inspect the Docker runtime.",
            ),
        )
    return outcome
