"""Synthetic authorization state-machine checking with an optional local SPIN build."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Literal

MAX_SPIN_TIMEOUT_SECONDS = 20
MAX_SPIN_OUTPUT_BYTES = 64 * 1024

SpinStatus = Literal[
    "COUNTEREXAMPLE",
    "SAFE_WITHIN_MODEL",
    "TIMEOUT",
    "ERROR",
    "UNSUPPORTED",
]

_PROMELA_MODEL = """/* Synthetic model only. It is not generated from RTL. */
mtype = { LOCKED, AUTHENTICATED, DEBUG_ALLOWED };

mtype auth_state = LOCKED;
bool authentication_succeeded = false;

active proctype authorization_fsm() {
    do
    :: auth_state == LOCKED ->
        if
        :: atomic {
            authentication_succeeded = true;
            auth_state = AUTHENTICATED;
        }
        :: auth_state = DEBUG_ALLOWED
        fi
    :: auth_state == AUTHENTICATED -> auth_state = DEBUG_ALLOWED
    :: auth_state == DEBUG_ALLOWED ->
        assert(authentication_succeeded);
        break
    od
}
"""


@dataclass(frozen=True)
class SpinExecution:
    """Bounded local SPIN and generated verifier provenance."""

    status: SpinStatus
    model_sha256: str
    spin_version: str | None
    compiler_name: str | None
    compiler_version: str | None
    elapsed_seconds: float
    diagnostic_code: str | None = None


def synthetic_authorization_model() -> str:
    """Return the fixed three-state example with an intentional unauthenticated path."""
    return _PROMELA_MODEL


def _tool_version(executable: str, args: tuple[str, ...]) -> str | None:
    from .analyzer_runtime import MAX_ANALYZER_OUTPUT_BYTES, run_bounded_host_tool

    try:
        completed = run_bounded_host_tool(
            [executable, *args],
            timeout=5,
            output_limit_bytes=min(MAX_ANALYZER_OUTPUT_BYTES, 2048),
        )
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return None
    lines = (completed.stdout or completed.stderr).strip().splitlines()
    return lines[0][:120] if completed.returncode == 0 and lines else None


def run_synthetic_spin_check(*, timeout_seconds: int = 10) -> SpinExecution:
    """Build and execute only FUSE's fixed Promela verifier in a temporary directory."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SPIN_TIMEOUT_SECONDS:
        raise ValueError(f"SPIN timeout must be from 1 to {MAX_SPIN_TIMEOUT_SECONDS} seconds")
    from .analyzer_runtime import (
        AnalyzerOutputLimitError,
        resolve_host_executable,
        run_bounded_host_tool,
    )
    from .path_safety import safe_write_text

    model = synthetic_authorization_model()
    model_sha256 = hashlib.sha256(model.encode("utf-8")).hexdigest()
    spin = resolve_host_executable("spin")
    if spin is None:
        return SpinExecution("UNSUPPORTED", model_sha256, None, None, None, 0.0, "spin-not-found")
    spin_version = _tool_version(spin, ("-V",))
    compiler = None
    compiler_name = None
    for name in ("gcc", "clang", "cl"):
        candidate = resolve_host_executable(name)
        if candidate is not None:
            compiler, compiler_name = candidate, name
            break
    if compiler is None or compiler_name is None:
        return SpinExecution(
            "UNSUPPORTED",
            model_sha256,
            spin_version,
            None,
            None,
            0.0,
            "c-compiler-not-found",
        )
    compiler_version = _tool_version(compiler, ("--version",)) if compiler_name != "cl" else None
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="vigil-fuse-spin-") as temporary:
            working_directory = Path(temporary)
            safe_write_text(working_directory / "authorization.pml", model)
            spin_result = run_bounded_host_tool(
                [spin, "-a", "authorization.pml"],
                timeout=timeout_seconds,
                output_limit_bytes=MAX_SPIN_OUTPUT_BYTES,
                cwd=working_directory,
            )
            if spin_result.returncode != 0 or not (working_directory / "pan.c").is_file():
                return SpinExecution(
                    "ERROR",
                    model_sha256,
                    spin_version,
                    compiler_name,
                    compiler_version,
                    time.monotonic() - started,
                    "spin-generation-failed",
                )
            compile_command = (
                [compiler, "/nologo", "/O2", "/Fe:pan.exe", "pan.c"]
                if compiler_name == "cl"
                else [compiler, "-O2", "-o", "pan.exe", "pan.c"]
            )
            compile_result = run_bounded_host_tool(
                compile_command,
                timeout=timeout_seconds,
                output_limit_bytes=MAX_SPIN_OUTPUT_BYTES,
                cwd=working_directory,
            )
            verifier = working_directory / "pan.exe"
            if compile_result.returncode != 0 or not verifier.is_file():
                return SpinExecution(
                    "ERROR",
                    model_sha256,
                    spin_version,
                    compiler_name,
                    compiler_version,
                    time.monotonic() - started,
                    "verifier-build-failed",
                )
            check = run_bounded_host_tool(
                [str(verifier), "-m10000"],
                timeout=timeout_seconds,
                output_limit_bytes=MAX_SPIN_OUTPUT_BYTES,
                cwd=working_directory,
            )
            output = check.stdout + "\n" + check.stderr
            if "assertion violated" in output.casefold() or "errors: 1" in output.casefold():
                status: SpinStatus = "COUNTEREXAMPLE"
                diagnostic = None
            elif check.returncode == 0 and "errors: 0" in output.casefold():
                status = "SAFE_WITHIN_MODEL"
                diagnostic = None
            else:
                status = "ERROR"
                diagnostic = "verifier-response-invalid"
            return SpinExecution(
                status,
                model_sha256,
                spin_version,
                compiler_name,
                compiler_version,
                time.monotonic() - started,
                diagnostic,
            )
    except subprocess.TimeoutExpired:
        return SpinExecution(
            "TIMEOUT",
            model_sha256,
            spin_version,
            compiler_name,
            compiler_version,
            time.monotonic() - started,
            "spin-timeout",
        )
    except AnalyzerOutputLimitError:
        return SpinExecution(
            "ERROR",
            model_sha256,
            spin_version,
            compiler_name,
            compiler_version,
            time.monotonic() - started,
            "spin-output-limit",
        )
    except (OSError, RuntimeError, ValueError):
        return SpinExecution(
            "ERROR",
            model_sha256,
            spin_version,
            compiler_name,
            compiler_version,
            time.monotonic() - started,
            "spin-invocation-failed",
        )


def build_promela_artifact(execution: SpinExecution) -> dict[str, object]:
    """Create a compact artifact describing the fixed demonstration model."""
    return {
        "schema_version": "fuse-promela-validation-1",
        "status": execution.status,
        "model": "synthetic-three-state-authorization-fsm",
        "model_sha256": execution.model_sha256,
        "assumptions": [
            "The model is authored as a synthetic demonstration and is not derived from RTL.",
            "The locked state permits both successful authentication and an intentionally unsafe debug transition.",
            "DEBUG_ALLOWED is checked with an assertion requiring prior successful authentication.",
        ],
        "spin_version": execution.spin_version,
        "c_compiler": {
            "name": execution.compiler_name,
            "version": execution.compiler_version,
        },
        "elapsed_seconds": round(execution.elapsed_seconds, 6),
        "diagnostic_code": execution.diagnostic_code,
        "interpretation": {
            "COUNTEREXAMPLE": "SPIN found an assertion violation in the synthetic model.",
            "SAFE_WITHIN_MODEL": "The assertion held for the complete finite synthetic state space.",
            "TIMEOUT": "The model check exceeded its configured time limit.",
            "ERROR": "SPIN, compiler, verifier, or output validation failed.",
            "UNSUPPORTED": "SPIN or a C compiler is unavailable for this optional check.",
        }[execution.status],
    }
