"""Explicit reviewed runtime plans, using the shared Docker evidence sandbox."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
from importlib.resources import files
import json
from pathlib import Path
import re
import subprocess
import time
from typing import Any

from .analyzer_contract import AnalyzerRequest, SandboxPolicy, run_analyzer
from .analyzer_runtime import AnalyzerOutputLimitError, _run, resolve_host_executable
from .analyzer_sandbox import validate_image_reference
from .evidence_graph import canonical, object_fields, relative_path
from .firmware_rootfs import digest
from .path_safety import assert_no_path_aliases, is_path_alias, safe_write_text
from .reasoning.validation import strict_json
from .runtime_evidence import TOOLS, ingest_runtime

STATES = frozenset(
    {
        "NOT_RUN",
        "UNAVAILABLE",
        "BUILD_FAILED",
        "EXECUTION_FAILED",
        "EXECUTED_NO_RELEVANT_OBSERVATION",
        "RUNTIME_OBSERVED",
        "REPRODUCED",
    }
)


def source_digest(root: Path) -> str:
    """Hash a small reviewed source tree; reject aliases, special files and huge inputs."""
    assert_no_path_aliases(root)
    if not root.is_dir():
        raise ValueError("Runtime source must be a directory")
    total = 0
    entries: list[list[str]] = []
    for path in sorted(root.rglob("*")):
        if ".git" in path.relative_to(root).parts:
            continue
        if is_path_alias(path):
            raise ValueError("Runtime source aliases are forbidden")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("Runtime source must contain regular files only")
        total += path.stat().st_size
        if total > 256 * 1024 * 1024 or len(entries) >= 20000:
            raise ValueError("Runtime source budget exceeded")
        entries.append(
            [path.relative_to(root).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest()]
        )
    return hashlib.sha256(canonical(entries).encode()).hexdigest()


@dataclass(frozen=True)
class FuzzBudget:
    seed: int
    runs: int
    seconds: int
    corpus: str
    corpus_sha256: str

    def validate(self, policy: SandboxPolicy) -> None:
        for n, maximum in (
            (self.seed, 2147483647),
            (self.runs, 10000000),
            (self.seconds, policy.timeout - 1),
        ):
            if type(n) is not int or not 1 <= n <= maximum:
                raise ValueError("Invalid libFuzzer budget")
        relative_path(self.corpus)
        digest(self.corpus_sha256)


@dataclass(frozen=True)
class ExecutionPlan:
    source_revision: str
    source_sha256: str
    image: str
    tool_version: str
    build: tuple[tuple[str, ...], ...]
    command: tuple[str, ...]
    binary: str
    sanitizers: tuple[str, ...]
    mode: str = "tests"
    expected_error: str | None = None
    reproducer: str | None = None
    repetitions: int = 1
    artifacts: tuple[str, ...] = ()
    coverage: str | None = None
    fuzz: FuzzBudget | None = None
    policy: SandboxPolicy = field(default_factory=lambda: SandboxPolicy(executable_scratch=True))

    def validate(self) -> None:
        self.policy.validate()
        if not self.policy.executable_scratch:
            raise ValueError("Runtime plan requires explicitly executable scratch")
        validate_image_reference(self.image)
        digest(self.source_sha256)
        if not re.fullmatch(r"[a-f0-9]{40}|fixture:[a-f0-9]{64}", self.source_revision):
            raise ValueError("Expected a pinned source revision or fixture identity")
        if not re.fullmatch(r"[A-Za-z0-9_.+ -]{1,120}", self.tool_version):
            raise ValueError("Invalid tool version label")
        if self.mode not in {"tests", "reproducer", "sanitizer", "libfuzzer"}:
            raise ValueError("Unsupported runtime mode")
        if type(self.repetitions) is not int or not 1 <= self.repetitions <= 3:
            raise ValueError("Runtime repetitions must be 1..3")
        if not self.sanitizers or not set(self.sanitizers) <= TOOLS.keys():
            raise ValueError("Unsupported sanitizers")
        if "TSan" in self.sanitizers and set(self.sanitizers) & {"ASan", "MSan", "LSan"}:
            raise ValueError("Incompatible sanitizer combination")
        if "MSan" in self.sanitizers and "ASan" in self.sanitizers:
            raise ValueError("Incompatible sanitizer combination")
        if len(self.build) > 16:
            raise ValueError("Build command limit")
        for command in (*self.build, self.command):
            if (
                not command
                or len(command) > 128
                or command[0].startswith("-")
                or any(
                    not isinstance(arg, str) or len(arg) > 8192 or "\x00" in arg for arg in command
                )
            ):
                raise ValueError("Invalid reviewed runtime command")
        relative_path(self.binary)
        if len(self.artifacts) > 16:
            raise ValueError("Runtime artifact limit")
        for name in (*self.artifacts, *((self.coverage,) if self.coverage else ())):
            relative_path(name)
        if self.reproducer:
            relative_path(self.reproducer)
        if self.expected_error is not None and not re.fullmatch(
            r"[a-z][a-z0-9-]{0,100}", self.expected_error
        ):
            raise ValueError("Invalid expected sanitizer condition")
        if (self.mode == "libfuzzer") != (self.fuzz is not None):
            raise ValueError("libFuzzer requires an explicit existing harness and budget")
        if self.fuzz:
            self.fuzz.validate(self.policy)
            if self.command != ("/work/" + self.binary,):
                raise ValueError("libFuzzer arguments are controlled by the budget adapter")

    def document(self) -> dict[str, Any]:
        return {"schema_version": "dynamic_execution_plan_v1", **asdict(self)}

    @classmethod
    def from_document(cls, value: dict[str, Any]) -> ExecutionPlan:
        row = dict(value)
        if row.pop("schema_version", None) != "dynamic_execution_plan_v1":
            raise ValueError("Unsupported execution plan schema")
        policy = row.pop("policy", {})
        for key in ("environment", "devices"):
            if key in policy:
                policy[key] = tuple(policy[key])
        row["build"] = tuple(tuple(cmd) for cmd in row["build"])
        for key in ("command", "sanitizers", "artifacts"):
            if key in row:
                row[key] = tuple(row[key])
        if row.get("fuzz") is not None:
            row["fuzz"] = FuzzBudget(**row["fuzz"])
        try:
            result = cls(**row, policy=SandboxPolicy(**policy))
            result.validate()
        except TypeError as exc:
            raise ValueError("Invalid execution plan fields") from exc
        return result


def execute_plan(plan: ExecutionPlan, source: Path, *, authorized: bool = False) -> dict[str, Any]:
    """Target commands only reach Docker after exact operator authorization and identity checks."""
    plan.validate()
    plan_hash = hashlib.sha256(canonical(plan.document()).encode()).hexdigest()
    output: dict[str, Any] = {
        "schema_version": "dynamic_evidence_v1",
        "state": "NOT_RUN",
        "plan_sha256": plan_hash,
        "source_revision": plan.source_revision,
        "source_sha256": plan.source_sha256,
        "image": plan.image,
        "observations": [],
        "runs": [],
        "artifact_hashes": {},
        "reproducer_sha256": None,
        "runtime_seconds": 0.0,
        "coverage": {"status": "not_analyzed", "sha256": None},
        "limitations": [
            "No observation is not proof of absence; runtime failure is not confirmed exploitation."
        ],
    }
    if authorized is not True:
        output["limitations"].append(
            "Explicit operator authorization required; no execution attempted."
        )
        return output
    if source_digest(source) != plan.source_sha256:
        raise ValueError("Runtime source content does not match reviewed plan")
    if plan.reproducer:
        path = source / plan.reproducer
        assert_no_path_aliases(path)
        if not path.is_file() or path.stat().st_size > plan.policy.artifact_size:
            raise ValueError("Invalid reproducer")
        output["reproducer_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    if plan.fuzz:
        if source_digest(source / plan.fuzz.corpus) != plan.fuzz.corpus_sha256:
            raise ValueError("Fuzz corpus does not match reviewed plan")
    runtime = resolve_host_executable("docker", target=source)
    if runtime is None:
        output.update(state="UNAVAILABLE")
        output["limitations"].append("Docker unavailable; no host fallback.")
        return output
    try:
        inspected = _run(
            [runtime, "image", "inspect", plan.image, "--format", "{{.Id}}"],
            timeout=10,
            output_limit_bytes=4096,
        )
        if inspected.returncode != 0:
            raise OSError("Image unavailable")
    except (OSError, subprocess.TimeoutExpired, AnalyzerOutputLimitError):
        output.update(state="UNAVAILABLE")
        output["limitations"].append("Digest-pinned image unavailable locally; no pull attempted.")
        return output
    runner = files("vigil_fuse").joinpath("resources/dynamic_runner.py").read_text(encoding="utf-8")
    request = AnalyzerRequest(
        "dynamic-evidence",
        plan.tool_version,
        plan.image,
        ("python3", "-c", runner, json.dumps(plan.document(), separators=(",", ":"))),
        (source,),
        authorized=True,
    )
    started = time.monotonic()
    result = run_analyzer(request, plan.policy)
    output["runtime_seconds"] = round(time.monotonic() - started, 6)
    output["limitations"].extend(result.limitations)
    if result.status != "completed":
        output["state"] = "UNAVAILABLE" if result.status == "unavailable" else "EXECUTION_FAILED"
        output["completeness"] = result.status
        return output
    try:
        payload = strict_json(result.stdout.encode(), plan.policy.artifact_size)
        object_fields(
            payload,
            {
                "build_exit",
                "binary_sha256",
                "runs",
                "artifacts",
                "tool_version",
                "output_truncated",
            },
        )
        build_exit = payload["build_exit"]
        if type(build_exit) is not int or not -255 <= build_exit <= 255:
            raise ValueError("Invalid build exit")
        if build_exit:
            output.update(state="BUILD_FAILED", build_exit=build_exit)
            return output
        binary = digest(payload["binary_sha256"])
        output["binary_sha256"] = binary
        # The image is operator-reviewed, but its runtime output is still untrusted.
        version = payload["tool_version"]
        if not isinstance(version, str) or not re.fullmatch(
            r"[A-Za-z0-9_.+ ():/-]{1,160}", version
        ):
            version = plan.tool_version
        output["tool_version"] = version
        rows = payload["runs"]
        if not isinstance(rows, list) or len(rows) != plan.repetitions:
            raise ValueError("Invalid runtime trial count")
        signatures = []
        observed: list[dict[str, Any]] = []
        for index, row in enumerate(rows):
            object_fields(row, {"exit_code", "log", "seconds", "fuzz"})
            if type(row["exit_code"]) is not int or not -255 <= row["exit_code"] <= 255:
                raise ValueError("Invalid runtime exit")
            if (
                type(row["seconds"]) not in {int, float}
                or not 0 <= row["seconds"] <= plan.policy.timeout
            ):
                raise ValueError("Invalid runtime duration")
            if not isinstance(row["log"], str):
                raise ValueError("Invalid runtime log")
            raw = row["log"].encode("utf-8")
            if len(raw) > min(plan.policy.artifact_size, 4 * 1024 * 1024):
                raise ValueError("Runtime log budget")
            trial = []
            for tool in plan.sanitizers:
                trial.extend(
                    ingest_runtime(
                        raw,
                        {
                            "tool": tool,
                            "tool_version": version,
                            "binary_sha256": binary,
                            "artifact_reference": f"sha256:{hashlib.sha256(raw).hexdigest()}",
                            "source_root": "/input0",
                            "reproducer_reference": "sha256:" + output["reproducer_sha256"]
                            if output["reproducer_sha256"]
                            else None,
                        },
                    )["observations"]
                )
            signature = sorted(
                {
                    (r["tool"], r["error_class"], json.dumps(r["source_location"], sort_keys=True))
                    for r in trial
                }
            )
            signatures.append(signature)
            observed.extend(trial)
            fuzz = row["fuzz"]
            if not isinstance(fuzz, dict) or not set(fuzz) <= {
                "executions",
                "coverage",
                "features",
                "crash_artifacts",
                "unique_signatures",
            }:
                raise ValueError("Invalid fuzz telemetry")
            if any(type(v) is not int or not 0 <= v <= 10**12 for v in fuzz.values()):
                raise ValueError("Invalid fuzz metric")
            output["runs"].append(
                {
                    "trial": index,
                    "exit_code": row["exit_code"],
                    "seconds": row["seconds"],
                    "log_sha256": hashlib.sha256(raw).hexdigest(),
                    "fuzz": fuzz,
                }
            )
        if not isinstance(payload["artifacts"], dict) or len(payload["artifacts"]) > 17:
            raise ValueError("Artifact manifest limit")
        for name, sha in payload["artifacts"].items():
            if name not in (*plan.artifacts, plan.coverage):
                raise ValueError("Unrequested artifact")
            output["artifact_hashes"][name] = digest(sha)
        output["observations"] = observed
        output["completeness"] = (
            "partial" if payload["output_truncated"] is not False else "completed"
        )
        output["state"] = (
            "RUNTIME_OBSERVED"
            if observed
            else (
                "EXECUTION_FAILED"
                if any(r["exit_code"] for r in rows)
                else "EXECUTED_NO_RELEVANT_OBSERVATION"
            )
        )
        if (
            observed
            and plan.expected_error
            and plan.repetitions >= 2
            and all(sig == signatures[0] for sig in signatures)
            and all(any(item[1] == plan.expected_error for item in sig) for sig in signatures)
            and output["completeness"] == "completed"
        ):
            output["state"] = "REPRODUCED"
        if plan.coverage and plan.coverage in output["artifact_hashes"]:
            output["coverage"] = {
                "status": "captured",
                "sha256": output["artifact_hashes"][plan.coverage],
            }
        if plan.fuzz:
            output["fuzz"] = {
                "engine": "libFuzzer",
                **asdict(plan.fuzz),
                "ground_truth_vulnerabilities": None,
            }
    except (ValueError, TypeError, KeyError, UnicodeError):
        output.update(state="EXECUTION_FAILED", observations=[], runs=[], artifact_hashes={})
        output["limitations"].append(
            "Invalid or oversized container evidence; raw output discarded."
        )
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("--authorize-execution", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    plan = ExecutionPlan.from_document(strict_json(args.plan.read_bytes(), 65536))
    result = execute_plan(plan, args.source, authorized=args.authorize_execution)
    safe_write_text(args.output, json.dumps(result, indent=2, allow_nan=False) + "\n")
    return 0 if result["state"] not in {"BUILD_FAILED", "EXECUTION_FAILED"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
