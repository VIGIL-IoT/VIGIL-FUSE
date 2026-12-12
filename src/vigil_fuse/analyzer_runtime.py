from __future__ import annotations

import ctypes
import hashlib
import json
import math
import os
import re
import signal
import shutil
import select
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Callable, Iterator, Mapping, Sequence, cast
from ctypes import wintypes

from .analyzer_sandbox import (
    SUPPORTED_ANALYZERS,
    AnalyzerSandbox,
    build_create_command,
    container_user,
    report_mask_destination,
)
from .model import AnalysisArtifact, AnalyzerStatus, Finding, SoftwareComponent
from .path_safety import assert_no_path_aliases
from .scanner_redaction import redact_command_arguments, redact_sensitive_text
from .setup.tool_paths import resolve_managed_tool

ANALYZER_TIMEOUT_SECONDS = 180
PROCESS_HEARTBEAT_INTERVAL_SECONDS = 15
TOOL_VERSION_TIMEOUT_SECONDS = 5
SANDBOX_TOOL_VERSION_TIMEOUT_SECONDS = 30
MAX_ANALYZER_OUTPUT_BYTES = 10 * 1024 * 1024
MAX_SBOM_BYTES = 50 * 1024 * 1024
MAX_BINWALK_REPORT_BYTES = 1024 * 1024
_SENSITIVE_ENVIRONMENT_NAME = re.compile(
    r"(?:^|_)(?:ACCESS[_-]?KEY(?:_ID)?|API[_-]?KEY|AUTH(?:ORIZATION)?|BEARER|"
    r"CREDENTIALS?|KUBECONFIG|NETRC|PASS(?:WORD|WD)?|PRIVATE[_-]?KEY|SECRET|TOKEN)(?:_|$)",
    re.IGNORECASE,
)
_ANALYZER_ENV_ALLOWLIST = "FUSE_ANALYZER_ENV_ALLOWLIST"
_UNTRUSTED_TOOL_ENVIRONMENT_NAMES = frozenset(
    {
        "pythonhome",
        "pythonpath",
        "pythonstartup",
        "java_tool_options",
        "jdk_java_options",
        "node_options",
        "rubyopt",
        "perl5opt",
        "git_dir",
        "git_work_tree",
        "git_index_file",
        "git_common_dir",
        "git_object_directory",
        "git_alternate_object_directories",
        "git_shallow_file",
        "git_namespace",
    }
)
_WINDOWS_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_WINDOWS_JOB_OBJECT_LIMIT_KILL_ON_CLOSE = 0x00002000
_WINDOWS_THREAD_SNAPSHOT_FLAG = 0x00000004
_WINDOWS_THREAD_SUSPEND_RESUME = 0x0002
_WINDOWS_RESUME_THREAD_FAILED = 0xFFFFFFFF
_ACTIVE_ANALYZER_SANDBOX: ContextVar[tuple[AnalyzerSandbox, tuple[Path, ...]] | None] = ContextVar(
    "vigil_fuse_analyzer_sandbox", default=None
)
_PROCESS_RESOURCE_LIMITS: ContextVar[tuple[int, int, int] | None] = ContextVar(
    "vigil_fuse_process_resource_limits", default=None
)
_ANALYZER_TOOL_PATH_OVERRIDES: ContextVar[Mapping[str, str] | None] = ContextVar(
    "vigil_fuse_analyzer_tool_path_overrides", default=None
)


class _WindowsBasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _WindowsIoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _WindowsExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _WindowsBasicLimitInformation),
        ("IoInfo", _WindowsIoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _WindowsThreadEntry32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


@dataclass(frozen=True)
class AdapterResult:
    status: AnalyzerStatus
    findings: tuple[Finding, ...] = ()
    artifacts: tuple[AnalysisArtifact, ...] = ()
    software_components: tuple[SoftwareComponent, ...] = ()
    component_inventory_complete: bool = False
    capability_statuses: tuple[AnalyzerStatus, ...] = ()


@dataclass(frozen=True)
class ProcessStreamMetadata:
    byte_count: int = 0
    sha256: str | None = None
    truncated: bool = False
    redacted_preview: str = ""


@dataclass(frozen=True)
class ProcessExecutionMetadata:
    arguments_redacted: tuple[str, ...]
    executable_path: str
    working_directory_kind: str
    started_at: str
    finished_at: str
    duration_seconds: float
    exit_code: int | None
    status: str
    stdout: ProcessStreamMetadata = ProcessStreamMetadata()
    stderr: ProcessStreamMetadata = ProcessStreamMetadata()
    execution_policy: str = "unspecified"


_PROCESS_EXECUTION_CAPTURE: ContextVar[list[ProcessExecutionMetadata] | None] = ContextVar(
    "vigil_fuse_process_execution_capture", default=None
)
_PROCESS_EXECUTION_POLICY: ContextVar[str | None] = ContextVar(
    "vigil_fuse_process_execution_policy", default=None
)
_PROCESS_ALLOW_SENSITIVE_ENVIRONMENT: ContextVar[bool | None] = ContextVar(
    "vigil_fuse_process_allow_sensitive_environment", default=None
)
_PROCESS_ALLOW_SENSITIVE_OVERRIDES: ContextVar[bool | None] = ContextVar(
    "vigil_fuse_process_allow_sensitive_overrides", default=None
)
_PROCESS_CANCELLATION_EVENT: ContextVar[threading.Event | None] = ContextVar(
    "vigil_fuse_process_cancellation_event", default=None
)
_PROCESS_HEARTBEAT_CALLBACK: ContextVar[Callable[[float, float], None] | None] = ContextVar(
    "vigil_fuse_process_heartbeat_callback", default=None
)


@contextmanager
def capture_process_executions() -> Iterator[list[ProcessExecutionMetadata]]:
    """Capture bounded execution metadata emitted by shared analyzer subprocesses."""
    executions: list[ProcessExecutionMetadata] = []
    token = _PROCESS_EXECUTION_CAPTURE.set(executions)
    try:
        yield executions
    finally:
        _PROCESS_EXECUTION_CAPTURE.reset(token)


@contextmanager
def process_execution_policy(
    profile: str,
    *,
    allow_sensitive_environment: bool | None = None,
    allow_sensitive_overrides: bool | None = None,
) -> Iterator[None]:
    """Attach an execution policy name to subprocess provenance in the current context."""
    if allow_sensitive_environment is not None and type(allow_sensitive_environment) is not bool:
        raise ValueError("Sensitive environment policy must be boolean")
    if allow_sensitive_overrides is not None and type(allow_sensitive_overrides) is not bool:
        raise ValueError("Sensitive environment override policy must be boolean")
    token = _PROCESS_EXECUTION_POLICY.set(profile)
    sensitive_token = _PROCESS_ALLOW_SENSITIVE_ENVIRONMENT.set(allow_sensitive_environment)
    override_token = _PROCESS_ALLOW_SENSITIVE_OVERRIDES.set(allow_sensitive_overrides)
    try:
        yield
    finally:
        _PROCESS_ALLOW_SENSITIVE_ENVIRONMENT.reset(sensitive_token)
        _PROCESS_ALLOW_SENSITIVE_OVERRIDES.reset(override_token)
        _PROCESS_EXECUTION_POLICY.reset(token)


@contextmanager
def process_cancellation_event(event: threading.Event | None) -> Iterator[None]:
    """Propagate one adapter cancellation signal to every shared-runner child."""
    if event is not None and not isinstance(event, threading.Event):
        raise ValueError("Process cancellation event is invalid")
    token = _PROCESS_CANCELLATION_EVENT.set(event)
    try:
        yield
    finally:
        _PROCESS_CANCELLATION_EVENT.reset(token)


@contextmanager
def process_heartbeat_callback(
    callback: Callable[[float, float], None] | None,
) -> Iterator[None]:
    """Report bounded process-alive heartbeats to the active scan event sink."""
    if callback is not None and not callable(callback):
        raise ValueError("Process heartbeat callback is invalid")
    token = _PROCESS_HEARTBEAT_CALLBACK.set(callback)
    try:
        yield
    finally:
        _PROCESS_HEARTBEAT_CALLBACK.reset(token)


def _emit_process_heartbeat(elapsed_seconds: float, timeout_seconds: float) -> None:
    callback = _PROCESS_HEARTBEAT_CALLBACK.get()
    if callback is None:
        return
    try:
        callback(elapsed_seconds, timeout_seconds)
    except Exception:
        # Progress sinks must never change analyzer execution or its result.
        return


@contextmanager
def process_resource_limits(limits: object) -> Iterator[None]:
    """Apply adapter-declared timeout and stream caps to legacy shared-runner calls."""
    timeout = getattr(limits, "timeout_seconds", None)
    stdout_limit = getattr(limits, "stdout_limit_bytes", None)
    stderr_limit = getattr(limits, "stderr_limit_bytes", None)
    if any(
        not isinstance(value, int) or isinstance(value, bool) or value < 1
        for value in (timeout, stdout_limit, stderr_limit)
    ):
        raise ValueError("Process resource limits are invalid")
    token = _PROCESS_RESOURCE_LIMITS.set(
        (cast(int, timeout), cast(int, stdout_limit), cast(int, stderr_limit))
    )
    try:
        yield
    finally:
        _PROCESS_RESOURCE_LIMITS.reset(token)


@contextmanager
def analyzer_tool_path_override(paths: Mapping[str, str]) -> Iterator[None]:
    """Temporarily bind configured tool paths while a registry handler executes."""
    normalized: dict[str, str] = {}
    for name, path in paths.items():
        if not isinstance(name, str) or not name or not isinstance(path, str) or not path:
            raise ValueError("Analyzer executable override is invalid")
        normalized[name.casefold()] = path
    token = _ANALYZER_TOOL_PATH_OVERRIDES.set(normalized)
    try:
        yield
    finally:
        _ANALYZER_TOOL_PATH_OVERRIDES.reset(token)


def inspect_tools(*, target: Path | None = None) -> tuple[tuple[str, str | None, str | None], ...]:
    """Return optional tool availability, executable path, and version for doctor."""
    tools = []
    for display_name, executable_name in (
        ("Syft", "syft"),
        ("OSV-Scanner", "osv-scanner"),
        ("Binwalk", "binwalk"),
        ("Gitleaks", "gitleaks"),
        ("Semgrep", "semgrep"),
        ("CodeQL", "codeql"),
        ("Trivy", "trivy"),
    ):
        executable = resolve_analyzer_executable(executable_name, target=target)
        tools.append((display_name, executable, _tool_version(executable) if executable else None))
    return tuple(tools)


class AnalyzerOutputLimitError(RuntimeError):
    """Raised when a child process exceeds FUSE's bounded output budget."""

    def __init__(
        self,
        message: str,
        *,
        stdout_metadata: ProcessStreamMetadata = ProcessStreamMetadata(truncated=True),
        stderr_metadata: ProcessStreamMetadata = ProcessStreamMetadata(),
    ) -> None:
        super().__init__(message)
        self.stdout_metadata = stdout_metadata
        self.stderr_metadata = stderr_metadata


class AnalyzerCancelledError(subprocess.SubprocessError):
    """Raised after an external analyzer process tree is cancelled and reaped."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        stdout_metadata: ProcessStreamMetadata = ProcessStreamMetadata(),
        stderr_metadata: ProcessStreamMetadata = ProcessStreamMetadata(),
    ) -> None:
        super().__init__("Analyzer execution was cancelled")
        self.cmd = list(command)
        self.stdout_metadata = stdout_metadata
        self.stderr_metadata = stderr_metadata


def _output_metadata(value: str | bytes, *, truncated: bool = False) -> ProcessStreamMetadata:
    raw = value if isinstance(value, bytes) else value.encode("utf-8", errors="replace")
    return ProcessStreamMetadata(
        byte_count=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        truncated=truncated,
        redacted_preview="",
    )


def _record_process_execution(
    command: Sequence[str],
    *,
    started_at: str,
    start_clock: float,
    status: str,
    exit_code: int | None = None,
    cwd: Path | None = None,
    stdout: ProcessStreamMetadata | None = None,
    stderr: ProcessStreamMetadata | None = None,
) -> None:
    capture = _PROCESS_EXECUTION_CAPTURE.get()
    if capture is None:
        return
    try:
        safe_arguments = redact_command_arguments(tuple(command))
    except (TypeError, ValueError):
        safe_arguments = ("[COMMAND METADATA OMITTED]",)
    executable = (shutil.which(command[0]) or command[0]) if command else ""
    finished_at = datetime.now(timezone.utc).isoformat()
    capture.append(
        ProcessExecutionMetadata(
            arguments_redacted=safe_arguments,
            executable_path=executable,
            working_directory_kind="explicit" if cwd is not None else "temporary",
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=max(0.0, time.monotonic() - start_clock),
            exit_code=exit_code,
            status=status,
            stdout=stdout or ProcessStreamMetadata(),
            stderr=stderr or ProcessStreamMetadata(),
            execution_policy=_PROCESS_EXECUTION_POLICY.get() or "unspecified",
        )
    )


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _untrusted_executable_roots(target: Path | None = None) -> tuple[Path, ...] | None:
    """Return the caller directory and selected target as executable trust boundaries."""
    try:
        roots = [Path.cwd().resolve()]
        if target is not None:
            resolved_target = Path(target).expanduser().resolve()
            target_root = resolved_target.parent if resolved_target.is_file() else resolved_target
            if target_root not in roots:
                roots.append(target_root)
    except (OSError, RuntimeError, ValueError):
        return None
    return tuple(roots)


def _executable_is_in_untrusted_tree(executable: str, target: Path | None = None) -> bool:
    try:
        candidate = Path(executable).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return True
    roots = _untrusted_executable_roots(target)
    return roots is None or any(_path_is_within(candidate, root) for root in roots)


def resolve_host_executable(
    name: str,
    *,
    search_path: str | None = None,
    target: Path | None = None,
) -> str | None:
    """Resolve a PATH executable outside the caller directory and selected target."""
    if not name:
        return None

    roots = _untrusted_executable_roots(target)
    if roots is None:
        return None
    try:
        explicit_path = Path(name)
        is_explicit_path = explicit_path.name != name or "/" in name or "\\" in name
    except (OSError, RuntimeError, ValueError):
        return None
    if is_explicit_path:
        try:
            resolved_path = explicit_path.expanduser().resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            return None
        if not resolved_path.is_file() or any(
            _path_is_within(resolved_path, root) for root in roots
        ):
            return None
        if os.name != "nt" and not os.access(resolved_path, os.X_OK):
            return None
        return str(resolved_path)

    path_value = os.environ.get("PATH", os.defpath) if search_path is None else search_path
    for entry in path_value.split(os.pathsep):
        directory_text = entry.strip().strip('"')
        if not directory_text:
            continue
        directory = Path(os.path.expandvars(directory_text)).expanduser()
        if not directory.is_absolute():
            # Relative PATH entries can resolve into a scanned tree when the
            # caller starts in one of its subdirectories.
            continue
        try:
            resolved_directory = directory.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if any(_path_is_within(resolved_directory, root) for root in roots):
            continue

        candidates: tuple[Path, ...]
        if os.name == "nt":
            extensions = tuple(
                extension.strip()
                for extension in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep)
                if extension.strip().startswith(".")
                and "/" not in extension
                and "\\" not in extension
            )
            candidate_names: tuple[str, ...]
            if any(name.casefold().endswith(extension.casefold()) for extension in extensions):
                candidate_names = (name,)
            else:
                candidate_names = tuple(f"{name}{extension}" for extension in extensions)
            candidates = tuple(
                resolved_directory / candidate_name for candidate_name in candidate_names
            )
        else:
            try:
                found_executable = shutil.which(name, path=str(resolved_directory))
            except (OSError, RuntimeError, ValueError):
                continue
            if found_executable is None:
                candidates = ()
            else:
                candidates = (Path(found_executable),)

        for path_candidate in candidates:
            try:
                resolved_candidate = path_candidate.resolve(strict=True)
            except (OSError, RuntimeError, ValueError):
                continue
            if not resolved_candidate.is_file():
                continue
            if os.name != "nt" and not os.access(resolved_candidate, os.X_OK):
                continue
            if any(_path_is_within(resolved_candidate, root) for root in roots):
                continue
            return str(resolved_candidate)
    return None


@contextmanager
def analyzer_sandbox_context(
    sandbox: AnalyzerSandbox,
    *,
    target: Path,
) -> Iterator[None]:
    """Scope Docker isolation to optional third-party analyzer invocations."""
    token = _ACTIVE_ANALYZER_SANDBOX.set(
        (
            AnalyzerSandbox(
                runtime=sandbox.runtime,
                images=sandbox.images,
                target=target.resolve(),
                output_dir=sandbox.output_dir,
                allow_osv_network=sandbox.allow_osv_network,
            ),
            (),
        )
    )
    try:
        yield
    finally:
        _ACTIVE_ANALYZER_SANDBOX.reset(token)


def resolve_analyzer_executable(
    name: str,
    *,
    host_lookup: Any | None = None,
    target: Path | None = None,
) -> str | None:
    """Resolve a host tool or an explicitly configured local image tool."""
    active = _ACTIVE_ANALYZER_SANDBOX.get()
    overrides = _ANALYZER_TOOL_PATH_OVERRIDES.get()
    if active is None and overrides is not None:
        override = overrides.get(name.casefold())
        if override is not None:
            candidate = Path(override).expanduser()
            return (
                str(candidate)
                if candidate.is_file()
                and not candidate.is_symlink()
                and not _executable_is_in_untrusted_tree(str(candidate), target)
                else None
            )
    if active is None:
        executable = (
            resolve_host_executable(name, target=target)
            if host_lookup is None
            else host_lookup(name)
        )
        if executable and not _executable_is_in_untrusted_tree(executable, target):
            return executable
        managed = resolve_managed_tool(name)
        if managed and not _executable_is_in_untrusted_tree(managed, target):
            return managed
        return None
    sandbox, _ = active
    if name not in SUPPORTED_ANALYZERS or sandbox.runtime is None:
        return None
    image = sandbox.image_for(name)
    if image is None:
        return None
    try:
        with process_execution_policy(
            "safe", allow_sensitive_environment=False, allow_sensitive_overrides=False
        ):
            inspected = subprocess.run(
                [
                    sandbox.runtime,
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}}|{{json .Config.Entrypoint}}",
                    image,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                text=True,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
                env=_analyzer_environment([sandbox.runtime], allow_sensitive=False),
            )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if inspected.returncode != 0:
        return None
    _, separator, entrypoint_json = inspected.stdout.strip().partition("|")
    if not separator:
        return None
    try:
        entrypoint = json.loads(entrypoint_json)
    except json.JSONDecodeError:
        return None
    if isinstance(entrypoint, list) and entrypoint and isinstance(entrypoint[0], str):
        executable = entrypoint[0]
        if Path(executable).name.casefold() in {name.casefold(), f"{name.casefold()}.exe"}:
            return executable
    return name


def analyzer_sandbox_active() -> bool:
    """Return whether optional analyzer calls are scoped to Docker mode."""
    return _ACTIVE_ANALYZER_SANDBOX.get() is not None


def analyzer_network_isolated(tool_name: str) -> bool:
    """Report a configured active sandbox whose runtime enforces no network for a tool."""
    active = _ACTIVE_ANALYZER_SANDBOX.get()
    if active is None:
        return False
    sandbox, _ = active
    return bool(
        sandbox.runtime
        and tool_name in sandbox.images
        and not (tool_name == "osv-scanner" and sandbox.allow_osv_network)
    )


def analyzer_unavailable_detail(name: str, host_detail: str) -> str:
    active = _ACTIVE_ANALYZER_SANDBOX.get()
    if active is None:
        return host_detail
    sandbox, _ = active
    return f"Docker sandbox unavailable for {name}: {sandbox.unavailable_reason(name)}"


def analyzer_execution_detail(name: str) -> str | None:
    active = _ACTIVE_ANALYZER_SANDBOX.get()
    if active is None:
        return None
    sandbox, _ = active
    network = (
        "bridge network explicitly enabled"
        if name == "osv-scanner" and sandbox.allow_osv_network
        else "network disabled"
    )
    return (
        f"Docker sandbox: image {sandbox.image_for(name)}, read-only input and root filesystem, "
        f"non-root UID, no Linux capabilities, {network}; limits 1 CPU, 1 GiB memory, "
        "64 processes, 64 MiB temporary storage; report directories are not bind-mounted, and nested report paths are masked."
    )


def _analyzer_environment(command: list[str], *, allow_sensitive: bool = True) -> dict[str, str]:
    """Drop credential, interpreter, and Git control variables from analyzer children.

    Trusted tools can receive exact variables listed as tool-name:VARIABLE
    pairs in FUSE_ANALYZER_ENV_ALLOWLIST, separated by commas. The allowlist
    setting itself is never forwarded. Git's ambient repository and config
    overrides are never forwarded. This is defense in depth, not isolation.
    """
    tool_name = Path(command[0]).stem.casefold() if command else ""
    allowlist = _allowed_sensitive_environment_names(tool_name) if allow_sensitive else set()
    environment = {
        name: value
        for name, value in os.environ.items()
        if name.casefold() != _ANALYZER_ENV_ALLOWLIST.casefold()
        and not name.casefold().startswith("git_")
        and name.casefold() not in _UNTRUSTED_TOOL_ENVIRONMENT_NAMES
        and (not _SENSITIVE_ENVIRONMENT_NAME.search(name) or name.casefold() in allowlist)
    }
    path_value = environment.get("PATH", os.defpath)
    safe_path_entries = []
    for entry in path_value.split(os.pathsep):
        directory = Path(os.path.expandvars(entry.strip().strip('"')))
        if directory.is_absolute():
            safe_path_entries.append(str(directory))
    environment["PATH"] = os.pathsep.join(safe_path_entries)
    return environment


def _allowed_sensitive_environment_names(tool_name: str) -> set[str]:
    allowlist: set[str] = set()
    active_policy = _PROCESS_EXECUTION_POLICY.get()
    if active_policy is not None and _PROCESS_ALLOW_SENSITIVE_ENVIRONMENT.get() is not True:
        return allowlist
    for entry in os.environ.get(_ANALYZER_ENV_ALLOWLIST, "").split(","):
        tool, separator, variable = entry.strip().partition(":")
        if (
            separator
            and tool.casefold() == tool_name
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", variable.strip())
        ):
            allowlist.add(variable.strip().casefold())
    return allowlist


def _isolated_analyzer_environment(command: list[str], root: Path) -> dict[str, str]:
    """Use per-run user, config, cache, and temporary directories for a tool."""
    home = root / "home"
    directories = {
        "HOME": home,
        "USERPROFILE": home,
        "APPDATA": root / "appdata",
        "LOCALAPPDATA": root / "local-appdata",
        "XDG_CONFIG_HOME": root / "config",
        "XDG_CACHE_HOME": root / "cache",
        "XDG_DATA_HOME": root / "data",
        "TMPDIR": root / "tmp",
        "TEMP": root / "tmp",
        "TMP": root / "tmp",
    }
    for directory in set(directories.values()):
        directory.mkdir(parents=True, exist_ok=True)
    environment = _analyzer_environment(command)
    environment.update({name: str(directory) for name, directory in directories.items()})
    if os.name == "nt":
        home_drive, home_path = os.path.splitdrive(str(home))
        environment["HOMEDRIVE"] = home_drive
        environment["HOMEPATH"] = home_path
    return environment


def _windows_kernel32() -> Any:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise OSError("Windows process containment APIs are unavailable")
    kernel32 = win_dll("kernel32", use_last_error=True)
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _windows_last_error() -> int:
    """Return ctypes' saved Windows error code when running on Windows."""
    get_last_error: Any = getattr(ctypes, "get_last_error", None)
    return int(get_last_error()) if callable(get_last_error) else 0


def _create_windows_job() -> int:
    """Create a kill-on-close job for one optional analyzer process tree."""
    kernel32 = _windows_kernel32()
    create_job = kernel32.CreateJobObjectW
    create_job.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    create_job.restype = wintypes.HANDLE
    job_handle = create_job(None, None)
    if not job_handle:
        raise OSError(_windows_last_error(), "Could not create analyzer job object")

    limits = _WindowsExtendedLimitInformation()
    limits.BasicLimitInformation.LimitFlags = _WINDOWS_JOB_OBJECT_LIMIT_KILL_ON_CLOSE
    set_information = kernel32.SetInformationJobObject
    set_information.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    set_information.restype = wintypes.BOOL
    if not set_information(
        job_handle,
        _WINDOWS_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(limits),
        ctypes.sizeof(limits),
    ):
        error = _windows_last_error()
        kernel32.CloseHandle(job_handle)
        raise OSError(error, "Could not configure analyzer job object")
    return int(job_handle)


def _resume_suspended_windows_process(process: subprocess.Popen[bytes]) -> None:
    """Resume the suspended process's initial thread after assigning its job."""
    kernel32 = _windows_kernel32()
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snapshot = kernel32.CreateToolhelp32Snapshot(_WINDOWS_THREAD_SNAPSHOT_FLAG, 0)
    invalid_handle = ctypes.c_void_p(-1).value
    if not snapshot or snapshot == invalid_handle:
        raise OSError(_windows_last_error(), "Could not inspect analyzer process threads")

    try:
        entry = _WindowsThreadEntry32()
        entry.dwSize = ctypes.sizeof(entry)
        thread32_first = kernel32.Thread32First
        thread32_first.argtypes = [wintypes.HANDLE, ctypes.POINTER(_WindowsThreadEntry32)]
        thread32_first.restype = wintypes.BOOL
        thread32_next = kernel32.Thread32Next
        thread32_next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_WindowsThreadEntry32)]
        thread32_next.restype = wintypes.BOOL
        open_thread = kernel32.OpenThread
        open_thread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_thread.restype = wintypes.HANDLE
        resume_thread = kernel32.ResumeThread
        resume_thread.argtypes = [wintypes.HANDLE]
        resume_thread.restype = wintypes.DWORD

        has_entry = thread32_first(snapshot, ctypes.byref(entry))
        while has_entry:
            if entry.th32OwnerProcessID == process.pid:
                thread_handle = open_thread(
                    _WINDOWS_THREAD_SUSPEND_RESUME, False, entry.th32ThreadID
                )
                if not thread_handle:
                    raise OSError(_windows_last_error(), "Could not open analyzer start thread")
                try:
                    if resume_thread(thread_handle) == _WINDOWS_RESUME_THREAD_FAILED:
                        raise OSError(_windows_last_error(), "Could not resume analyzer process")
                    return
                finally:
                    kernel32.CloseHandle(thread_handle)
            has_entry = thread32_next(snapshot, ctypes.byref(entry))
        raise OSError("Could not find the suspended analyzer start thread")
    finally:
        kernel32.CloseHandle(snapshot)


def _assign_windows_job(process: subprocess.Popen[bytes], job_handle: int) -> None:
    """Assign a suspended analyzer before it can create descendant processes."""
    kernel32 = _windows_kernel32()
    assign = kernel32.AssignProcessToJobObject
    assign.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    assign.restype = wintypes.BOOL
    process_handle = getattr(process, "_handle", None)
    if process_handle is None or not assign(job_handle, int(process_handle)):
        raise OSError(_windows_last_error(), "Could not assign analyzer to its job object")
    _resume_suspended_windows_process(process)


def _close_windows_job(job_handle: int) -> None:
    kernel32 = _windows_kernel32()
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle(job_handle)


def _windows_system_directory() -> Path | None:
    """Resolve the actual Windows system directory without consulting PATH."""
    if os.name != "nt":
        return None
    try:
        win_dll = getattr(ctypes, "WinDLL")
        kernel32 = win_dll("kernel32", use_last_error=True)
        get_system_directory = kernel32.GetSystemDirectoryW
        get_system_directory.argtypes = [ctypes.POINTER(ctypes.c_wchar), ctypes.c_uint]
        get_system_directory.restype = ctypes.c_uint
        buffer = ctypes.create_unicode_buffer(32768)
        length = get_system_directory(buffer, len(buffer))
    except (AttributeError, OSError, TypeError, ctypes.ArgumentError):
        return None
    if length == 0 or length >= len(buffer):
        return None
    return Path(buffer.value)


def _terminate_process_tree(
    process: subprocess.Popen[bytes], job_handle: int | None = None
) -> None:
    """Best-effort termination of an analyzer and descendants it started."""
    if os.name == "nt":
        if job_handle is not None:
            kernel32 = _windows_kernel32()
            terminate_job = kernel32.TerminateJobObject
            terminate_job.argtypes = [wintypes.HANDLE, wintypes.UINT]
            terminate_job.restype = wintypes.BOOL
            if terminate_job(job_handle, 1):
                return
        system_directory = _windows_system_directory()
        taskkill = system_directory / "taskkill.exe" if system_directory is not None else None
        if taskkill is not None and taskkill.is_file():
            try:
                completed = subprocess.run(
                    [str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
            else:
                if completed.returncode == 0:
                    return
        try:
            process.kill()
        except OSError:
            pass
        return

    kill_process_group = getattr(os, "killpg", None)
    kill_signal = getattr(signal, "SIGKILL", None)
    if kill_process_group is not None and kill_signal is not None:
        try:
            kill_process_group(process.pid, kill_signal)
            return
        except OSError:
            pass
    try:
        process.kill()
    except OSError:
        pass


def _artifact(path: Path, media_type: str, output_dir: Path) -> AnalysisArtifact:
    assert_no_path_aliases(path)
    data = path.read_bytes()
    return AnalysisArtifact(
        path=path.relative_to(output_dir).as_posix(),
        media_type=media_type,
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _artifact_destination(output_dir: Path, filename: str) -> Path:
    path = output_dir / filename
    assert_no_path_aliases(path, allow_missing=True)
    if path.exists() and not path.is_file():
        raise OSError(f"Analyzer output path is not a regular file: {path.name}")
    return path


def _macos_temp_directory_parent(temp_directory: Path, var_target: Path) -> Path | None:
    var_alias = Path("/var")
    if var_target != Path("/private/var") or not temp_directory.is_relative_to(var_alias):
        return None
    return var_target / temp_directory.relative_to(var_alias)


def _analyzer_temp_directory_parent() -> Path | None:
    if sys.platform != "darwin":
        return None
    var_alias = Path("/var")
    if not var_alias.is_symlink():
        return None
    try:
        var_target = var_alias.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return _macos_temp_directory_parent(Path(tempfile.gettempdir()), var_target)


def _run_impl(
    command: list[str],
    *,
    timeout: float = ANALYZER_TIMEOUT_SECONDS,
    cwd: Path | None = None,
    readonly_mounts: Sequence[Path] = (),
    output_limit_bytes: int = MAX_ANALYZER_OUTPUT_BYTES,
    stdout_limit_bytes: int | None = None,
    stderr_limit_bytes: int | None = None,
    environment_exclude: Sequence[str] = (),
    environment_overrides: Mapping[str, str] | None = None,
    cancellation_event: threading.Event | None = None,
    force_host: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run an optional tool with isolated user paths or an explicit Docker sandbox.

    Host mode limits the child process and its default user paths. Docker mode
    adds read-only input, no-network execution by default, and resource limits.
    `force_host` is reserved for bounded metadata commands, not analyzer tools.
    """
    with tempfile.TemporaryDirectory(
        prefix="vigil-fuse-analyzer-",
        dir=_analyzer_temp_directory_parent(),
        ignore_cleanup_errors=True,
    ) as temporary:
        root = Path(temporary)
        assert_no_path_aliases(root)
        environment = _isolated_analyzer_environment(command, root)
        overrides = environment_overrides or {}
        has_sensitive_overrides = any(
            isinstance(name, str) and _SENSITIVE_ENVIRONMENT_NAME.search(name) for name in overrides
        )
        if has_sensitive_overrides and _PROCESS_EXECUTION_POLICY.get() is not None:
            if _PROCESS_ALLOW_SENSITIVE_ENVIRONMENT.get() is not True:
                raise PermissionError(
                    "Sensitive process environment is blocked by execution policy"
                )
            if _PROCESS_ALLOW_SENSITIVE_OVERRIDES.get() is not True:
                raise PermissionError("Sensitive process environment overrides are not authorized")
        for name, value in overrides.items():
            if (
                not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name)
                or not isinstance(value, str)
                or len(value) > 8192
                or "\x00" in value
            ):
                raise ValueError("Analyzer environment override is invalid")
            environment[name] = value
        excluded_names = {name.casefold() for name in environment_exclude}
        if excluded_names:
            environment = {
                name: value
                for name, value in environment.items()
                if name.casefold() not in excluded_names
            }
        active = None if force_host else _ACTIVE_ANALYZER_SANDBOX.get()
        if active is not None:
            sandbox, context_mounts = active
            return _run_in_docker(
                command,
                sandbox=sandbox,
                environment=environment,
                timeout=timeout,
                temporary_root=root,
                readonly_mounts=(*context_mounts, *readonly_mounts),
                output_limit_bytes=output_limit_bytes,
                stdout_limit_bytes=stdout_limit_bytes,
                stderr_limit_bytes=stderr_limit_bytes,
                cancellation_event=cancellation_event,
            )
        return _run_with_environment(
            command,
            environment=environment,
            timeout=timeout,
            cwd=cwd if cwd is not None else root,
            output_limit_bytes=output_limit_bytes,
            stdout_limit_bytes=stdout_limit_bytes,
            stderr_limit_bytes=stderr_limit_bytes,
            cancellation_event=cancellation_event,
        )


def _run(
    command: list[str],
    *,
    timeout: float = ANALYZER_TIMEOUT_SECONDS,
    cwd: Path | None = None,
    readonly_mounts: Sequence[Path] = (),
    output_limit_bytes: int = MAX_ANALYZER_OUTPUT_BYTES,
    stdout_limit_bytes: int | None = None,
    stderr_limit_bytes: int | None = None,
    environment_exclude: Sequence[str] = (),
    environment_overrides: Mapping[str, str] | None = None,
    cancellation_event: threading.Event | None = None,
    force_host: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run a bounded optional analyzer and record only sanitized lifecycle metadata."""
    started_at = datetime.now(timezone.utc).isoformat()
    start_clock = time.monotonic()
    effective_cancellation_event = (
        cancellation_event if cancellation_event is not None else _PROCESS_CANCELLATION_EVENT.get()
    )
    configured_limits = _PROCESS_RESOURCE_LIMITS.get()
    if configured_limits is not None:
        timeout = min(timeout, configured_limits[0])
        stdout_limit_bytes = min(stdout_limit_bytes or output_limit_bytes, configured_limits[1])
        stderr_limit_bytes = min(stderr_limit_bytes or output_limit_bytes, configured_limits[2])
        output_limit_bytes = min(output_limit_bytes, configured_limits[1] + configured_limits[2])
    try:
        completed = _run_impl(
            command,
            timeout=timeout,
            cwd=cwd,
            readonly_mounts=readonly_mounts,
            output_limit_bytes=output_limit_bytes,
            stdout_limit_bytes=stdout_limit_bytes,
            stderr_limit_bytes=stderr_limit_bytes,
            environment_exclude=environment_exclude,
            environment_overrides=environment_overrides,
            cancellation_event=effective_cancellation_event,
            force_host=force_host,
        )
    except AnalyzerOutputLimitError as error:
        _record_process_execution(
            command,
            started_at=started_at,
            start_clock=start_clock,
            status="output_limit",
            cwd=cwd,
            stdout=error.stdout_metadata,
            stderr=error.stderr_metadata,
        )
        raise
    except AnalyzerCancelledError as error:
        _record_process_execution(
            command,
            started_at=started_at,
            start_clock=start_clock,
            status="cancelled",
            cwd=cwd,
            stdout=error.stdout_metadata,
            stderr=error.stderr_metadata,
        )
        raise
    except subprocess.TimeoutExpired as error:
        _record_process_execution(
            command,
            started_at=started_at,
            start_clock=start_clock,
            status="timeout",
            cwd=cwd,
            stdout=getattr(error, "stdout_metadata", None),
            stderr=getattr(error, "stderr_metadata", None),
        )
        raise
    except OSError:
        _record_process_execution(
            command,
            started_at=started_at,
            start_clock=start_clock,
            status="unavailable",
            cwd=cwd,
        )
        raise
    _record_process_execution(
        command,
        started_at=started_at,
        start_clock=start_clock,
        status="completed",
        exit_code=completed.returncode,
        cwd=cwd,
        stdout=_output_metadata(completed.stdout or ""),
        stderr=_output_metadata(completed.stderr or ""),
    )
    return completed


def _run_in_docker(
    command: list[str],
    *,
    sandbox: AnalyzerSandbox,
    environment: dict[str, str],
    timeout: float,
    temporary_root: Path,
    readonly_mounts: Sequence[Path],
    output_limit_bytes: int = MAX_ANALYZER_OUTPUT_BYTES,
    stdout_limit_bytes: int | None = None,
    stderr_limit_bytes: int | None = None,
    cancellation_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    if not command:
        raise OSError("Docker sandbox received an empty analyzer command")
    analyzer = Path(command[0]).stem.casefold()
    if analyzer not in SUPPORTED_ANALYZERS:
        raise OSError("Docker sandbox does not support this analyzer command")
    if resolve_analyzer_executable(analyzer) is None:
        raise OSError(sandbox.unavailable_reason(analyzer))
    if not _docker_rootless_limits_supported(sandbox, environment, temporary_root):
        raise OSError(
            "Docker rootless mode requires cgroup v2 with the systemd cgroup driver "
            "for analyzer resource limits"
        )

    container_name = f"vigil-fuse-analyzer-{uuid.uuid4().hex}"
    create_command = build_create_command(
        sandbox,
        analyzer=analyzer,
        command=command,
        container_name=container_name,
        extra_readonly_mounts=readonly_mounts,
    )
    container_created = False
    try:
        create_result = subprocess.run(
            create_command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=environment,
            cwd=temporary_root,
            check=False,
            timeout=20,
        )
        if create_result.returncode != 0:
            raise OSError("Docker could not create the isolated analyzer container")
        container_created = True
        if not _container_configuration_isolated(
            sandbox, analyzer, container_name, readonly_mounts
        ):
            raise OSError("Docker did not apply all required analyzer isolation settings")
        completed = _run_with_environment(
            [sandbox.runtime or "docker", "start", "--attach", container_name],
            environment=environment,
            timeout=timeout,
            cwd=temporary_root,
            output_limit_bytes=output_limit_bytes,
            stdout_limit_bytes=stdout_limit_bytes,
            stderr_limit_bytes=stderr_limit_bytes,
            cancellation_event=cancellation_event,
        )
        return subprocess.CompletedProcess(
            command,
            completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
    finally:
        if sandbox.runtime is not None:
            try:
                cleanup = subprocess.run(
                    [sandbox.runtime, "rm", "--force", container_name],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=environment,
                    cwd=temporary_root,
                    check=False,
                    timeout=15,
                )
                if container_created and cleanup.returncode != 0:
                    raise OSError("Docker did not remove the analyzer sandbox container")
            except (OSError, subprocess.TimeoutExpired):
                if container_created:
                    raise OSError("Docker could not clean up the analyzer sandbox container")


def _docker_rootless_limits_supported(
    sandbox: AnalyzerSandbox,
    environment: dict[str, str],
    temporary_root: Path,
) -> bool:
    if sandbox.runtime is None:
        return False
    try:
        result = subprocess.run(
            [
                sandbox.runtime,
                "info",
                "--format",
                "{{json .SecurityOptions}}|{{.CgroupVersion}}|{{.CgroupDriver}}",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=environment,
            cwd=temporary_root,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    try:
        security_json, cgroup_version, cgroup_driver = result.stdout.strip().split("|", 2)
        security_options = json.loads(security_json)
    except (ValueError, json.JSONDecodeError):
        return False
    if not isinstance(security_options, list):
        return False
    rootless = any("rootless" in str(option).casefold() for option in security_options)
    return not rootless or (cgroup_version == "2" and cgroup_driver == "systemd")


def _container_configuration_isolated(
    sandbox: AnalyzerSandbox,
    analyzer: str,
    container_name: str,
    readonly_mounts: Sequence[Path],
) -> bool:
    if sandbox.runtime is None:
        return False
    try:
        inspected = subprocess.run(
            [sandbox.runtime, "inspect", "--format", "{{json .}}", container_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if inspected.returncode != 0:
        return False
    try:
        details = json.loads(inspected.stdout)
    except (json.JSONDecodeError, TypeError):
        return False
    if not isinstance(details, dict):
        return False
    host = details.get("HostConfig", {})
    config = details.get("Config", {})
    if not isinstance(host, dict) or not isinstance(config, dict):
        return False
    expected_network = (
        "bridge" if analyzer == "osv-scanner" and sandbox.allow_osv_network else "none"
    )
    security_options = host.get("SecurityOpt") or []
    capabilities = {str(value).upper() for value in (host.get("CapDrop") or [])}
    pid_mode = host.get("PidMode")
    expected_tmpfs = {"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"}
    try:
        report_mask = report_mask_destination(sandbox)
    except ValueError:
        return False
    if report_mask is not None:
        expected_tmpfs[report_mask] = "rw,noexec,nosuid,nodev,size=64m,mode=1777"
    if not isinstance(security_options, list) or not isinstance(host.get("Tmpfs"), dict):
        return False
    try:
        expected_user = container_user()
    except ValueError:
        return False
    if not (
        host.get("NetworkMode") == expected_network
        and host.get("ReadonlyRootfs") is True
        and "ALL" in capabilities
        and any(str(value).casefold() == "no-new-privileges=true" for value in security_options)
        and not any("seccomp=unconfined" in str(value).casefold() for value in security_options)
        and host.get("PidsLimit") == 64
        and host.get("Memory") == 1024 * 1024 * 1024
        and host.get("MemorySwap") == 1024 * 1024 * 1024
        and host.get("NanoCpus") == 1_000_000_000
        and config.get("User") == expected_user
        and host.get("Privileged") is False
        and isinstance(pid_mode, str)
        and pid_mode in {"", "private"}
        and host.get("IpcMode") == "private"
        and host.get("CgroupnsMode") == "private"
        and not host.get("Devices")
        and not host.get("DeviceRequests")
        and host.get("Tmpfs") == expected_tmpfs
    ):
        return False

    expected_mounts: dict[str, bool] = {}
    if sandbox.target is not None:
        expected_mounts["/fuse/input"] = False
    expected_mounts.update(
        {f"/fuse/readonly-{index}": False for index, _ in enumerate(readonly_mounts)}
    )
    raw_mounts = details.get("Mounts")
    if not isinstance(raw_mounts, list):
        return False
    if any(
        not isinstance(mount, dict)
        or not isinstance(mount.get("Destination"), str)
        or not isinstance(mount.get("RW"), bool)
        for mount in raw_mounts
    ):
        return False
    actual_mounts = {mount.get("Destination"): mount.get("RW") for mount in raw_mounts}
    return len(actual_mounts) == len(raw_mounts) == len(expected_mounts) and (
        actual_mounts == expected_mounts
    )


def _run_with_environment(
    command: list[str],
    *,
    environment: dict[str, str],
    timeout: float = ANALYZER_TIMEOUT_SECONDS,
    cwd: Path | None = None,
    output_limit_bytes: int = MAX_ANALYZER_OUTPUT_BYTES,
    stdout_limit_bytes: int | None = None,
    stderr_limit_bytes: int | None = None,
    cancellation_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    if (
        type(timeout) not in {int, float}
        or not math.isfinite(timeout)
        or timeout <= 0
        or type(output_limit_bytes) is not int
        or output_limit_bytes < 1
        or (
            stdout_limit_bytes is not None
            and (type(stdout_limit_bytes) is not int or stdout_limit_bytes < 1)
        )
        or (
            stderr_limit_bytes is not None
            and (type(stderr_limit_bytes) is not int or stderr_limit_bytes < 1)
        )
    ):
        raise ValueError("Analyzer resource limit must be positive")
    per_stream_limits = {
        "stdout": stdout_limit_bytes or output_limit_bytes,
        "stderr": stderr_limit_bytes or output_limit_bytes,
    }
    job_handle: int | None = None
    if os.name == "nt":
        job_handle = _create_windows_job()
        process: subprocess.Popen[bytes] | None = None
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=environment,
                creationflags=getattr(subprocess, "CREATE_SUSPENDED", 0x00000004),
            )
            _assign_windows_job(process, job_handle)
        except BaseException:
            if process is not None:
                try:
                    process.kill()
                    process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            _close_windows_job(job_handle)
            raise
        assert process is not None
    else:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=environment,
            start_new_session=True,
        )
    process_started = time.monotonic()
    deadline = process_started + timeout
    last_heartbeat = process_started
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    observed = {"stdout": 0, "stderr": 0}
    truncated = {"stdout": False, "stderr": False}
    total = 0
    lock = threading.Lock()
    exceeded = threading.Event()
    drain_timed_out = threading.Event()

    def drain(name: str, stream: IO[bytes]) -> None:
        nonlocal total
        if os.name != "nt":
            descriptor = stream.fileno()
            set_blocking = getattr(os, "set_blocking", None)
            if set_blocking is None:
                raise OSError("Nonblocking pipe reads are unavailable")
            set_blocking(descriptor, False)
        while True:
            if os.name != "nt":
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    drain_timed_out.set()
                    return
                try:
                    chunk = os.read(descriptor, 64 * 1024)
                except BlockingIOError:
                    select.select([descriptor], [], [], min(0.05, remaining_time))
                    continue
            else:
                chunk = stream.read(64 * 1024)
            if not chunk:
                return
            terminate_tree = False
            with lock:
                remaining_stream = max(0, per_stream_limits[name] - len(captured[name]))
                remaining_total = max(0, output_limit_bytes - total)
                keep = min(len(chunk), remaining_stream, remaining_total)
                captured[name].extend(chunk[:keep])
                observed[name] += len(chunk)
                total += len(chunk)
                if keep < len(chunk):
                    truncated[name] = True
                if keep < len(chunk) and not exceeded.is_set():
                    exceeded.set()
                    terminate_tree = True
            if terminate_tree:
                _terminate_process_tree(process, job_handle)

    assert process.stdout is not None and process.stderr is not None
    readers = [
        threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
        threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    cancelled = False
    returncode: int | None = None
    while returncode is None:
        if cancellation_event is not None and cancellation_event.is_set():
            cancelled = True
            _terminate_process_tree(process, job_handle)
            process.wait()
            returncode = process.returncode if process.returncode is not None else -1
            break
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            timed_out = True
            _terminate_process_tree(process, job_handle)
            process.wait()
            returncode = process.returncode if process.returncode is not None else -1
            break
        if (
            _PROCESS_HEARTBEAT_CALLBACK.get() is not None
            and now - last_heartbeat >= PROCESS_HEARTBEAT_INTERVAL_SECONDS
        ):
            _emit_process_heartbeat(now - process_started, timeout)
            last_heartbeat = now
        try:
            returncode = process.wait(timeout=min(0.05, remaining))
        except subprocess.TimeoutExpired:
            continue

    if job_handle is not None:
        _close_windows_job(job_handle)
        job_handle = None
    elif any(reader.is_alive() for reader in readers):
        _terminate_process_tree(process)

    for reader in readers:
        reader.join(timeout=max(0, deadline - time.monotonic()))
    if any(reader.is_alive() for reader in readers):
        timed_out = True
        _terminate_process_tree(process, job_handle)
        for reader in readers:
            reader.join(timeout=0.25)
    if not any(reader.is_alive() for reader in readers):
        process.stdout.close()
        process.stderr.close()
    stdout_metadata = _output_metadata(bytes(captured["stdout"]), truncated=truncated["stdout"])
    stderr_metadata = _output_metadata(bytes(captured["stderr"]), truncated=truncated["stderr"])
    if exceeded.is_set():
        raise AnalyzerOutputLimitError(
            "Analyzer output exceeded the configured limit",
            stdout_metadata=stdout_metadata,
            stderr_metadata=stderr_metadata,
        )
    if cancelled:
        raise AnalyzerCancelledError(
            command,
            stdout_metadata=stdout_metadata,
            stderr_metadata=stderr_metadata,
        )
    if timed_out or drain_timed_out.is_set():
        timeout_error = subprocess.TimeoutExpired(command, timeout)
        timeout_error.stdout_metadata = stdout_metadata  # type: ignore[attr-defined]
        timeout_error.stderr_metadata = stderr_metadata  # type: ignore[attr-defined]
        raise timeout_error
    return subprocess.CompletedProcess(
        command,
        returncode,
        stdout=bytes(captured["stdout"]).decode("utf-8", errors="replace"),
        stderr=bytes(captured["stderr"]).decode("utf-8", errors="replace"),
    )


def _tool_version(
    executable: str,
    *,
    environment_overrides: Mapping[str, str] | None = None,
    timeout_seconds: int | None = None,
) -> str | None:
    if timeout_seconds is None:
        timeout = (
            SANDBOX_TOOL_VERSION_TIMEOUT_SECONDS
            if analyzer_sandbox_active()
            else TOOL_VERSION_TIMEOUT_SECONDS
        )
    else:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int)
            or not 1 <= timeout_seconds <= SANDBOX_TOOL_VERSION_TIMEOUT_SECONDS
        ):
            raise ValueError("Tool version timeout must be between 1 and 30 seconds")
        timeout = timeout_seconds
    try:
        completed = _run(
            [executable, "--version"],
            timeout=timeout,
            environment_overrides=environment_overrides,
        )
    except (OSError, subprocess.TimeoutExpired, AnalyzerOutputLimitError):
        return None
    if completed.returncode != 0:
        return None
    lines = (completed.stdout or completed.stderr).strip().splitlines()
    return redact_sensitive_text(lines[0][:120], max_chars=120) if lines else None


def inspect_tool_version(
    executable: str,
    *,
    environment_overrides: Mapping[str, str] | None = None,
    timeout_seconds: int | None = None,
) -> str | None:
    """Return one bounded version line for an optional external tool."""
    return _tool_version(
        executable,
        environment_overrides=environment_overrides,
        timeout_seconds=timeout_seconds,
    )


def run_bounded_host_tool(
    command: Sequence[str],
    *,
    timeout: int,
    output_limit_bytes: int,
    cwd: Path | None = None,
    environment_overrides: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a host-only optional parser without bypassing an explicitly selected sandbox."""
    if analyzer_sandbox_active():
        raise OSError("The selected analyzer sandbox is not configured for this tool")
    return _run(
        list(command),
        timeout=timeout,
        cwd=cwd,
        output_limit_bytes=output_limit_bytes,
        environment_overrides=environment_overrides,
    )


def _output_exclude_pattern(target: Path, output_dir: Path) -> str | None:
    if not target.is_dir():
        return None
    try:
        relative = output_dir.resolve().relative_to(target.resolve())
    except ValueError:
        return None
    if relative == Path("."):
        return None
    return relative.as_posix().rstrip("/") + "/**"
