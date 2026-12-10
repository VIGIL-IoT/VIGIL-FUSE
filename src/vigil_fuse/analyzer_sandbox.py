from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from .path_safety import assert_no_path_aliases

SUPPORTED_ANALYZERS = frozenset({"syft", "osv-scanner", "binwalk", "gitleaks", "trivy", "semgrep"})
_DIGEST_REFERENCE = re.compile(r"(?:^|@)sha256:([0-9a-f]{64})$")


@dataclass(frozen=True)
class ContainerPolicy:
    network: str = "none"
    filesystem: str = "read-only-input"
    devices: tuple[str, ...] = ()
    cpu: int = 1
    memory_mb: int = 2048
    pids: int = 64
    timeout: int = 300
    stdout_limit: int = 8 * 1024 * 1024
    stderr_limit: int = 1024 * 1024
    artifact_size: int = 8 * 1024 * 1024
    temporary_mb: int = 1024
    working_directory: str = "/work"
    environment: tuple[str, ...] = ("HOME=/work", "TMPDIR=/work")
    executable_scratch: bool = False

    def validate(self) -> None:
        if (
            self.network != "none"
            or self.filesystem != "read-only-input"
            or self.devices
            or self.working_directory != "/work"
            or self.environment != ("HOME=/work", "TMPDIR=/work")
            or type(self.executable_scratch) is not bool
        ):
            raise ValueError("Unsupported sandbox policy")
        for value, maximum in (
            (self.cpu, 4),
            (self.memory_mb, 8192),
            (self.pids, 256),
            (self.timeout, 3600),
            (self.stdout_limit, 16 * 1024 * 1024),
            (self.stderr_limit, 2 * 1024 * 1024),
            (self.artifact_size, 16 * 1024 * 1024),
            (self.temporary_mb, 4096),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("Invalid sandbox budget")


@dataclass(frozen=True)
class AnalyzerSandbox:
    """Explicit Docker isolation settings for optional third-party analyzers."""

    runtime: str | None
    images: Mapping[str, str]
    target: Path | None = None
    output_dir: Path | None = None
    allow_osv_network: bool = False

    def image_for(self, analyzer: str) -> str | None:
        return self.images.get(analyzer)

    def unavailable_reason(self, analyzer: str) -> str:
        if self.runtime is None:
            return "Docker is unavailable; no host analyzer fallback was attempted."
        if analyzer not in self.images:
            return (
                f"No digest-pinned Docker image was configured for {analyzer}; "
                "no host analyzer fallback was attempted."
            )
        return f"The configured Docker image for {analyzer} is not available locally."


def validate_image_reference(reference: str) -> str:
    """Accept an immutable registry digest or a local content-addressed image ID."""
    candidate = reference.strip()
    if (
        not candidate
        or candidate.startswith("-")
        or any(character.isspace() or ord(character) < 32 for character in candidate)
        or _DIGEST_REFERENCE.search(candidate) is None
    ):
        raise ValueError(
            "Sandbox images must use an immutable @sha256 digest or a local sha256 image ID"
        )
    return candidate


def container_user() -> str:
    """Use a non-root identity that can read mounted inputs."""
    get_uid = getattr(os, "geteuid", None)
    get_gid = getattr(os, "getegid", None)
    if callable(get_uid) and callable(get_gid):
        uid = int(get_uid())
        gid = int(get_gid())
        if uid == 0:
            raise ValueError("Docker analyzer sandbox refuses to run from a root host account")
        return f"{uid}:{gid}"
    return "65532:65532"


def parse_image_assignments(values: Sequence[str]) -> dict[str, str]:
    images: dict[str, str] = {}
    for value in values:
        analyzer, separator, reference = value.partition("=")
        analyzer = analyzer.strip().casefold()
        if not separator or analyzer not in SUPPORTED_ANALYZERS:
            expected = ", ".join(sorted(SUPPORTED_ANALYZERS))
            raise ValueError(f"Sandbox image must use TOOL=IMAGE with TOOL one of: {expected}")
        if analyzer in images:
            raise ValueError(f"Sandbox image for {analyzer} was specified more than once")
        images[analyzer] = validate_image_reference(reference)
    return images


def container_isolation_arguments(
    policy: ContainerPolicy, *, authorized_network: bool = False
) -> list[str]:
    """Apply one container isolation policy for all external evidence adapters."""
    policy.validate()
    memory = (
        f"{policy.memory_mb // 1024}g" if policy.memory_mb % 1024 == 0 else f"{policy.memory_mb}m"
    )
    return [
        "--network",
        "bridge" if authorized_network else "none",
        "--ipc=private",
        "--cgroupns=private",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges=true",
        f"--pids-limit={policy.pids}",
        f"--memory={memory}",
        f"--memory-swap={memory}",
        f"--cpus={policy.cpu}",
        f"--user={container_user()}",
        "--ulimit",
        "core=0",
    ]


def _container_path(path: Path, root: Path, destination: str) -> str | None:
    try:
        assert_no_path_aliases(path)
        assert_no_path_aliases(root)
        relative = path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    suffix = relative.as_posix()
    return destination if suffix == "." else f"{destination}/{suffix}"


def report_mask_destination(sandbox: AnalyzerSandbox) -> str | None:
    """Return a bounded tmpfs overlay that hides reports nested in the input tree."""
    if sandbox.target is None or sandbox.output_dir is None or not sandbox.target.is_dir():
        return None
    try:
        assert_no_path_aliases(sandbox.target)
        assert_no_path_aliases(sandbox.output_dir, allow_missing=True)
        relative = sandbox.output_dir.resolve().relative_to(sandbox.target.resolve())
    except (OSError, ValueError):
        return None
    if relative == Path("."):
        raise ValueError("Docker analyzer mode cannot use the target root as its report directory")
    relative_posix = relative.as_posix()
    if ":" in relative_posix or "," in relative_posix:
        raise ValueError("Docker report paths cannot contain colon or comma characters")
    return f"/fuse/input/{relative_posix}"


def map_argument(
    argument: str,
    *,
    sandbox: AnalyzerSandbox,
    analyzer: str,
    extra_readonly_mounts: Sequence[Path] = (),
) -> str:
    """Translate mounted host paths to fixed container paths, rejecting escapes."""
    prefix = ""
    candidate = argument
    for marker in ("dir:", "file:", "cyclonedx-json="):
        if argument.startswith(marker):
            prefix = marker
            candidate = argument[len(marker) :]
            break
    else:
        if "=" in argument:
            key, value = argument.split("=", 1)
            if value and Path(value).is_absolute():
                prefix, candidate = f"{key}=", value

    path = Path(candidate)
    if not path.is_absolute():
        return argument

    roots: list[tuple[Path, str]] = [
        (root, f"/fuse/readonly-{index}") for index, root in enumerate(extra_readonly_mounts)
    ]
    mount_target = not (analyzer == "osv-scanner" and extra_readonly_mounts)
    if sandbox.target is not None and mount_target:
        roots.append((sandbox.target, "/fuse/input"))
    for root, destination in roots:
        mapped = _container_path(path, root, destination)
        if mapped is not None:
            return f"{prefix}{mapped}"
    raise ValueError("Sandbox analyzer argument refers to a host path outside mounted inputs")


def build_create_command(
    sandbox: AnalyzerSandbox,
    *,
    analyzer: str,
    command: Sequence[str],
    container_name: str,
    extra_readonly_mounts: Sequence[Path] = (),
) -> list[str]:
    """Build a fail-closed Docker create command with bounded, read-only inputs."""
    if sandbox.runtime is None:
        raise FileNotFoundError("Docker is not available")
    image = sandbox.image_for(analyzer)
    if image is None:
        raise ValueError(f"No sandbox image was configured for {analyzer}")
    validate_image_reference(image)
    if not command or Path(command[0]).stem.casefold() != analyzer:
        raise ValueError(f"Sandbox command does not match configured analyzer {analyzer}")

    mount_target = not (analyzer == "osv-scanner" and extra_readonly_mounts)
    policy = ContainerPolicy(memory_mb=1024, temporary_mb=64)
    result = [
        sandbox.runtime,
        "create",
        "--pull=never",
        "--name",
        container_name,
        *container_isolation_arguments(
            policy, authorized_network=analyzer == "osv-scanner" and sandbox.allow_osv_network
        ),
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
        "--env",
        "HOME=/tmp",
        "--env",
        "TMPDIR=/tmp",
        "--env",
        "GIT_CONFIG_COUNT=1",
        "--env",
        "GIT_CONFIG_KEY_0=safe.directory",
        "--env",
        "GIT_CONFIG_VALUE_0=/fuse/input",
    ]
    if analyzer == "syft":
        result.extend(("--env", "SYFT_CHECK_FOR_APP_UPDATE=false"))
    if sandbox.target is not None and mount_target:
        result.extend(
            (
                "--mount",
                _mount_argument(sandbox.target, "/fuse/input", readonly=True),
            )
        )
    for index, root in enumerate(extra_readonly_mounts):
        result.extend(
            (
                "--mount",
                _mount_argument(root, f"/fuse/readonly-{index}", readonly=True),
            )
        )
    report_mask = report_mask_destination(sandbox) if mount_target else None
    if report_mask is not None:
        result.extend(
            (
                "--tmpfs",
                f"{report_mask}:rw,noexec,nosuid,nodev,size=64m,mode=1777",
            )
        )

    working_directory = "/tmp"
    if sandbox.target is not None and sandbox.target.is_dir() and mount_target:
        working_directory = "/fuse/input"
    result.extend(("--workdir", working_directory, "--entrypoint", command[0], image))
    result.extend(
        map_argument(
            argument,
            sandbox=sandbox,
            analyzer=analyzer,
            extra_readonly_mounts=extra_readonly_mounts,
        )
        for argument in command[1:]
    )
    return result


def _mount_argument(source: Path, destination: str, *, readonly: bool) -> str:
    assert_no_path_aliases(source)
    resolved = source.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Sandbox mount source does not exist: {resolved.name}")
    source_value = str(resolved)
    if "," in source_value:
        raise ValueError("Sandbox mount paths cannot contain commas")
    suffix = ",readonly" if readonly else ""
    return f"type=bind,source={source_value},target={destination}{suffix}"
