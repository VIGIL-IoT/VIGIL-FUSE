"""Compare FUSE's native RTL tokenizer with the optional ANTLR adapter."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any

from vigil_fuse.parse_resilience import ParseResult
from vigil_fuse.parsers.antlr.systemverilog import adapter
from vigil_fuse.rtl_analysis import (
    RTL_SUFFIXES,
    _RTL_MAX_TOKENS,
    _RTL_MAX_UNITS,
    _module_units,
    _parse_unit,
    _rtl_file_ir_units,
    _rtl_unit_ir,
    _tokenize,
)

MAX_FILES = 200
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TIMEOUT_SECONDS = adapter._MAX_PARSE_SECONDS_PER_FILE
METRICS = (
    "units",
    "modules",
    "ports",
    "signals",
    "assignments",
    "conditions",
    "processes",
    "instances",
    "source_locations",
    "syntax_errors",
    "security_evidence",
)
_SKIPPED_DIRECTORIES = {".git", ".venv", "build", "dist", "node_modules"}


def _empty_metrics() -> dict[str, int]:
    return {name: 0 for name in METRICS}


def _extract_metrics(raw_units: list[dict[str, object]], path: str) -> dict[str, int]:
    counts: Counter[str] = Counter()
    locations: set[tuple[str, int, int]] = set()
    for raw in raw_units:
        parsed, _, events, _ = _parse_unit(raw, path, "SystemVerilog")
        counts["units"] += 1
        if parsed.get("kind") == "module":
            counts["modules"] += 1
        unit_ir = _rtl_unit_ir(raw, parsed, events, path)
        if unit_ir is None:
            continue
        for fact in unit_ir.facts:
            locations.add((fact.location.path, fact.location.line, fact.location.column))
            if fact.kind == "port":
                counts["ports"] += 1
            elif fact.kind == "signal":
                counts["signals"] += 1
            elif fact.kind == "assignment":
                counts["assignments"] += 1
            elif fact.kind in {"condition", "case"}:
                counts["conditions"] += 1
            elif fact.kind == "process":
                counts["processes"] += 1
            elif fact.kind == "instance":
                counts["instances"] += 1
        counts["security_evidence"] += len(unit_ir.evidence)
    counts["source_locations"] = len(locations)
    return {name: counts[name] for name in METRICS}


def compare_source(
    source: str, path: str, *, timeout_seconds: float = MAX_TIMEOUT_SECONDS
) -> dict[str, Any]:
    """Parse one bounded source string through both paths and return observed counts."""
    started = time.perf_counter()
    native_tokens = _tokenize(source)
    native_reason = "native tokenizer does not establish complete grammar coverage"
    if len(native_tokens) > _RTL_MAX_TOKENS:
        native_tokens = native_tokens[:_RTL_MAX_TOKENS]
        native_reason = "native token limit reached"
    native_units, native_omitted = _module_units(native_tokens, _RTL_MAX_UNITS)
    native_metrics = _extract_metrics(native_units, path)
    native_elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    if native_omitted:
        native_reason = "native RTL unit limit reached"
    elif native_elapsed_ms > timeout_seconds * 1000:
        native_reason = "native pass exceeded deadline; tokenizer execution is non-preemptive"
    native = {
        "parser": "native-tokenizer+FUSE-extractor",
        "status": "partial",
        "reason": native_reason,
        "units_omitted": native_omitted,
        "metrics": native_metrics,
        "elapsed_ms": native_elapsed_ms,
    }

    started = time.perf_counter()
    parsed: ParseResult[Any] = adapter.parse_systemverilog(
        source,
        path,
        deadline=time.monotonic() + timeout_seconds,
    )
    antlr_metrics = _empty_metrics()
    units_omitted = 0
    if parsed.value is not None:
        raw_units, units_omitted = _rtl_file_ir_units(parsed.value, _RTL_MAX_UNITS)
        antlr_metrics = _extract_metrics(raw_units, path)
    antlr_metrics["syntax_errors"] = sum(
        item.error_count for item in parsed.diagnostics if item.reason == "syntax-error"
    )
    antlr_status = "partial" if units_omitted and parsed.status == "full" else parsed.status
    antlr = {
        "parser": parsed.parser,
        "status": antlr_status,
        "diagnostics": [item.to_report_dict() for item in parsed.diagnostics],
        "diagnostics_omitted": parsed.diagnostics_omitted,
        "units_omitted": units_omitted,
        "metrics": antlr_metrics,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }
    return {"path": path, "native": native, "antlr": antlr}


def _source_paths(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix.casefold() in RTL_SUFFIXES and not root.is_symlink() else []
    paths: list[Path] = []
    for directory, subdirectories, filenames in os.walk(root, followlinks=False):
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name.casefold() not in _SKIPPED_DIRECTORIES
            and not (Path(directory) / name).is_symlink()
        )
        for name in sorted(filenames, key=str.casefold):
            candidate = Path(directory) / name
            if candidate.suffix.casefold() in RTL_SUFFIXES and not candidate.is_symlink():
                paths.append(candidate)
    return sorted(paths, key=lambda item: item.relative_to(root).as_posix().casefold())


def _summarize(
    rows: list[dict[str, Any]], parser_key: str, *, omitted_files: int
) -> dict[str, Any]:
    statuses: Counter[str] = Counter()
    totals: Counter[str] = Counter()
    elapsed_ms = 0.0
    for row in rows:
        result = row[parser_key]
        statuses[result["status"]] += 1
        elapsed_ms += result["elapsed_ms"]
        totals.update(result["metrics"])
    return {
        "files": len(rows),
        "omitted_files": omitted_files,
        "coverage": dict(sorted(statuses.items())),
        "metrics": {name: totals[name] for name in METRICS},
        "elapsed_ms": round(elapsed_ms, 3),
    }


def compare_corpus(
    corpus: Path,
    *,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
    timeout_seconds: float = MAX_TIMEOUT_SECONDS,
    repository: str | None = None,
    revision: str | None = None,
) -> dict[str, Any]:
    """Compare at most the requested RTL files without following symlinks or executing them."""
    if not 1 <= max_files <= MAX_FILES:
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    if not 1 <= max_file_bytes <= MAX_FILE_BYTES:
        raise ValueError(f"max_file_bytes must be between 1 and {MAX_FILE_BYTES}")
    if not 0.01 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout_seconds must be between 0.01 and {MAX_TIMEOUT_SECONDS}")
    if revision is not None and not re.fullmatch(r"[0-9a-fA-F]{7,64}", revision):
        raise ValueError("revision must be a hexadecimal Git revision")
    if corpus.is_symlink():
        raise ValueError("corpus root must not be a symbolic link")
    root = corpus.resolve(strict=True)
    candidates = _source_paths(root)
    selected = candidates[:max_files]
    omitted_files = max(0, len(candidates) - len(selected))
    rows: list[dict[str, Any]] = []
    for candidate in selected:
        path = candidate.name if root.is_file() else candidate.relative_to(root).as_posix()
        with candidate.open("rb") as stream:
            payload = stream.read(max_file_bytes + 1)
        if len(payload) > max_file_bytes:
            metrics = _empty_metrics()
            rows.append(
                {
                    "path": path,
                    "sha256": None,
                    "bytes": None,
                    "bytes_read": len(payload),
                    "native": {
                        "parser": "native-tokenizer+FUSE-extractor",
                        "status": "partial",
                        "reason": "file byte limit reached",
                        "metrics": dict(metrics),
                        "elapsed_ms": 0.0,
                    },
                    "antlr": {
                        "parser": adapter.PARSER_NAME,
                        "status": "partial",
                        "diagnostics": [],
                        "reason": "file byte limit reached",
                        "metrics": dict(metrics),
                        "elapsed_ms": 0.0,
                    },
                }
            )
            continue
        if len(path) > 512:
            metrics = _empty_metrics()
            rows.append(
                {
                    "path": path[:512],
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "bytes": len(payload),
                    "native": {
                        "parser": "native-tokenizer+FUSE-extractor",
                        "status": "partial",
                        "reason": "root-relative path exceeds the RTL IR limit",
                        "metrics": dict(metrics),
                        "elapsed_ms": 0.0,
                    },
                    "antlr": {
                        "parser": adapter.PARSER_NAME,
                        "status": "partial",
                        "reason": "root-relative path exceeds the RTL IR limit",
                        "diagnostics": [],
                        "metrics": dict(metrics),
                        "elapsed_ms": 0.0,
                    },
                }
            )
            continue
        digest = hashlib.sha256(payload).hexdigest()
        try:
            text = payload.decode("utf-8")
            invalid_encoding = False
        except UnicodeDecodeError:
            text = payload.decode("utf-8", errors="replace")
            invalid_encoding = True
        result = compare_source(text, path, timeout_seconds=timeout_seconds)
        result["sha256"] = digest
        result["bytes"] = len(payload)
        if invalid_encoding:
            for key in ("native", "antlr"):
                if result[key]["status"] == "full":
                    result[key]["status"] = "partial"
                result[key]["reason"] = "invalid UTF-8 bytes were replaced during decoding"
        rows.append(result)
    return {
        "schema_version": "1.0",
        "corpus": root.name,
        "repository": repository,
        "revision": revision,
        "selected_files": len(rows),
        "omitted_files": omitted_files,
        "limits": {
            "max_files": max_files,
            "max_file_bytes": max_file_bytes,
            "timeout_seconds": timeout_seconds,
        },
        "summary": {
            "native": _summarize(rows, "native", omitted_files=omitted_files),
            "antlr": _summarize(rows, "antlr", omitted_files=omitted_files),
        },
        "files": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="RTL source directory or single RTL file")
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    parser.add_argument("--max-file-bytes", type=int, default=MAX_FILE_BYTES)
    parser.add_argument("--timeout-seconds", type=float, default=MAX_TIMEOUT_SECONDS)
    parser.add_argument("--repository", help="repository URL or project identifier for provenance")
    parser.add_argument("--revision", help="pinned hexadecimal Git revision for provenance")
    args = parser.parse_args(argv)
    if not 1 <= args.max_files <= MAX_FILES:
        parser.error(f"--max-files must be between 1 and {MAX_FILES}")
    if not 1 <= args.max_file_bytes <= MAX_FILE_BYTES:
        parser.error(f"--max-file-bytes must be between 1 and {MAX_FILE_BYTES}")
    if not 0.01 <= args.timeout_seconds <= MAX_TIMEOUT_SECONDS:
        parser.error(f"--timeout-seconds must be between 0.01 and {MAX_TIMEOUT_SECONDS}")
    comparison = compare_corpus(
        args.corpus,
        max_files=args.max_files,
        max_file_bytes=args.max_file_bytes,
        timeout_seconds=args.timeout_seconds,
        repository=args.repository,
        revision=args.revision,
    )
    print(json.dumps(comparison, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
