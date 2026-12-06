#!/usr/bin/env python3
"""Measure bounded crypto inventory time and Python-tracked allocations."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import statistics
import sys
import time
import tracemalloc

from vigil_fuse.crypto_expansion import scan_source_tree


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--max-files", type=int, default=20_000)
    parser.add_argument("--max-total-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()
    if not 1 <= args.repeat <= 20:
        parser.error("--repeat must be between 1 and 20")

    runs = []
    for _ in range(args.repeat):
        start = time.perf_counter()
        report = scan_source_tree(
            args.target,
            max_files=args.max_files,
            max_total_bytes=args.max_total_bytes,
            max_seconds=args.timeout,
        )
        elapsed = time.perf_counter() - start
        runs.append(
            {
                "elapsed_seconds": round(elapsed, 6),
                "files_scanned": report["scope"]["files_scanned"],
                "bytes_scanned": report["scope"]["bytes_read"],
                "scope_complete": report["scope"]["complete"],
                "observations": report["summary"]["observation_count"],
                "findings": report["summary"]["finding_count"],
            }
        )

    tracemalloc.start()
    memory_report = scan_source_tree(
        args.target,
        max_files=args.max_files,
        max_total_bytes=args.max_total_bytes,
        max_seconds=args.timeout,
    )
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    output = {
        "benchmark": "vigil-fuse-crypto-inventory",
        "benchmark_version": 1,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "target_label": args.target.name or ".",
        "configuration": {
            "repeat": args.repeat,
            "max_files": args.max_files,
            "max_total_bytes": args.max_total_bytes,
            "timeout_seconds": args.timeout,
        },
        "runs": runs,
        "memory_probe": {
            "python_peak_allocated_bytes": peak_bytes,
            "files_scanned": memory_report["scope"]["files_scanned"],
            "bytes_scanned": memory_report["scope"]["bytes_read"],
            "scope_complete": memory_report["scope"]["complete"],
        },
        "median_elapsed_seconds": round(
            statistics.median(run["elapsed_seconds"] for run in runs), 6
        ),
    }
    json.dump(output, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
