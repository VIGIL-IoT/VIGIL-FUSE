"""Container-only runtime adapter. Never import or execute this file on the host."""

import hashlib
import json
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import time


def main() -> None:
    plan = json.loads(sys.argv[1])
    budget = plan["policy"]["artifact_size"]
    # Bound on-disk logs as well as the pipe captured by the host sandbox.
    getattr(resource, "setrlimit")(getattr(resource, "RLIMIT_FSIZE"), (budget, budget))
    output = {
        "build_exit": 0,
        "binary_sha256": None,
        "runs": [],
        "artifacts": {},
        "tool_version": plan["tool_version"],
        "output_truncated": False,
    }
    for command in plan["build"]:
        with open("/work/build.log", "wb") as log:
            result = subprocess.run(command, stdout=log, stderr=log, check=False)
        if result.returncode:
            output["build_exit"] = result.returncode
            print(json.dumps(output))
            return
    binary = Path("/work") / plan["binary"]
    if not binary.is_file() or binary.is_symlink():
        raise ValueError("Reviewed binary missing")
    output["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    with open("/work/version.log", "wb") as log:
        try:
            subprocess.run(["clang", "--version"], stdout=log, stderr=log, check=False, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
    version = Path("/work/version.log").read_bytes()[:512].decode(errors="replace").splitlines()
    if version:
        output["tool_version"] = version[0][:160]
    for index in range(plan["repetitions"]):
        command = plan["command"]
        fuzz = plan["fuzz"]
        if fuzz:
            corpus = Path("/work") / ("corpus-" + str(index))
            shutil.copytree(Path("/input0") / fuzz["corpus"], corpus)
            artifact_dir = Path("/work") / ("crashes-" + str(index))
            artifact_dir.mkdir()
            command = [
                *command,
                str(corpus),
                "-seed=" + str(fuzz["seed"]),
                "-runs=" + str(fuzz["runs"]),
                "-max_total_time=" + str(fuzz["seconds"]),
                "-rss_limit_mb=" + str(plan["policy"]["memory_mb"]),
                "-timeout=" + str(min(10, fuzz["seconds"])),
                "-artifact_prefix=" + str(artifact_dir) + "/",
                "-print_final_stats=1",
            ]
        started = time.monotonic()
        with open("/work/run.log", "wb") as log:
            result = subprocess.run(command, stdout=log, stderr=log, check=False)
        with open("/work/run.log", "rb") as log:
            raw = log.read(budget + 1)
        output["output_truncated"] |= len(raw) >= budget
        text = raw[:budget].decode(errors="replace")
        telemetry = {}
        if fuzz:
            for field, pattern in (
                ("executions", r"stat::number_of_executed_units:\s*(\d+)"),
                ("coverage", r"cov:\s*(\d+)"),
                ("features", r"ft:\s*(\d+)"),
            ):
                matches = re.findall(pattern, text)
                if matches:
                    telemetry[field] = int(matches[-1])
            crashes = [p for p in artifact_dir.iterdir() if p.is_file() and not p.is_symlink()]
            telemetry["crash_artifacts"] = len(crashes)
            # Artifact deduplication is not bug deduplication.
            telemetry["unique_signatures"] = len(
                {hashlib.sha256(p.read_bytes()).hexdigest() for p in crashes}
            )
        output["runs"].append(
            {
                "exit_code": result.returncode,
                "log": text,
                "seconds": time.monotonic() - started,
                "fuzz": telemetry,
            }
        )
    total = 0
    names = plan["artifacts"] + ([plan["coverage"]] if plan["coverage"] else [])
    for name in names:
        path = Path("/work") / name
        if (
            path.is_file()
            and not path.is_symlink()
            and path.resolve().is_relative_to(Path("/work"))
        ):
            total += path.stat().st_size
            if total > budget:
                output["output_truncated"] = True
                break
            output["artifacts"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
    print(json.dumps(output))


if __name__ == "__main__":
    main()
