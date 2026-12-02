#!/usr/bin/env python3
"""Passively recheck MATLAB rules on frozen repositories without executing target code."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path, PureWindowsPath
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vigil_fuse.model import SourceFile  # noqa: E402
from vigil_fuse.rules.base import RuleScanOutput  # noqa: E402
from vigil_fuse.rules.matlab_security import MAT001, MAT002  # noqa: E402

MANIFEST = (
    ROOT / "reports" / "evaluation-program" / "0.7-matlab-rule-precision" / "source-corpus-v1.json"
)
SOURCE_TOKENS = re.compile(r"\b(input|getenv)\s*\(", re.IGNORECASE)
SINK_TOKENS = {
    MAT001.id: re.compile(r"\b(system|unix|dos)\s*\(", re.IGNORECASE),
    MAT002.id: re.compile(r"\b(eval|evalin)\s*\(", re.IGNORECASE),
}
RULES = (MAT001, MAT002)
MAX_FILE_BYTES = 2 * 1024 * 1024


def _git(checkout: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(checkout), *args],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode:
        raise ValueError("Could not verify a frozen repository checkout")
    return result.stdout.strip()


def _verify_checkout(checkout: Path, expected_sha: str) -> None:
    if not checkout.is_dir() or _git(checkout, "rev-parse", "HEAD") != expected_sha:
        raise ValueError("Repository checkout does not match its pinned commit")
    if _git(checkout, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Repository checkout is not clean")


def _resolve_checkout(root: Path, checkout_directory: str) -> Path:
    if not isinstance(checkout_directory, str) or not checkout_directory.strip():
        raise ValueError("checkout directory must remain inside checkout root")
    windows_path = PureWindowsPath(checkout_directory)
    parts = checkout_directory.replace("\\", "/").split("/")
    if (
        Path(checkout_directory).is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or any(part in {"", ".", ".."} for part in parts)
    ):
        raise ValueError("checkout directory must remain inside checkout root")
    try:
        resolved_root = root.resolve(strict=True)
        checkout = (resolved_root / Path(*parts)).resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise ValueError("checkout directory must remain inside checkout root") from error
    if checkout == resolved_root or not checkout.is_relative_to(resolved_root):
        raise ValueError("checkout directory must remain inside checkout root")
    return checkout


def _read_matlab_file(path: Path, checkout_root: Path) -> str | None:
    try:
        resolved = path.resolve(strict=True)
        if path.is_symlink() or not resolved.is_relative_to(checkout_root):
            return None
        with resolved.open("rb") as source_file:
            raw = source_file.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            return None
        return raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _scan_repository(checkout: Path, expected_sha: str) -> dict[str, Any]:
    _verify_checkout(checkout, expected_sha)
    checkout_root = checkout.resolve()
    tracked = _git(checkout, "ls-files", "--", "*.m").splitlines()
    selected: dict[str, int] = {rule.id: 0 for rule in RULES}
    source_files: dict[str, int] = {rule.id: 0 for rule in RULES}
    source_occurrences: dict[str, Counter[str]] = {rule.id: Counter() for rule in RULES}
    sink_occurrences: dict[str, Counter[str]] = {rule.id: Counter() for rule in RULES}
    statuses: dict[str, Counter[str]] = {rule.id: Counter() for rule in RULES}
    finding_fingerprints: dict[str, list[str]] = {rule.id: [] for rule in RULES}
    unreadable_or_oversized = 0

    for relative_path in tracked:
        path = checkout / Path(relative_path)
        text = _read_matlab_file(path, checkout_root)
        if text is None:
            unreadable_or_oversized += 1
            continue
        source_matches = SOURCE_TOKENS.findall(text)
        for rule in RULES:
            sinks = SINK_TOKENS[rule.id].findall(text)
            if not sinks:
                continue
            selected[rule.id] += 1
            if source_matches:
                source_files[rule.id] += 1
                source_occurrences[rule.id].update(item.lower() for item in source_matches)
            sink_occurrences[rule.id].update(item.lower() for item in sinks)
            result = rule.scan(SourceFile(path=relative_path, text=text, encoding="utf-8"))
            if not isinstance(result, RuleScanOutput):
                raise TypeError("MATLAB rule did not return parser coverage")
            statuses[rule.id][result.parse_result.status] += 1
            finding_fingerprints[rule.id].extend(item.fingerprint for item in result.findings)

    rules: dict[str, Any] = {}
    for rule in RULES:
        fingerprints = sorted(finding_fingerprints[rule.id])
        rules[rule.id] = {
            "sink_candidate_files": selected[rule.id],
            "candidate_files_with_source_tokens": source_files[rule.id],
            "source_token_occurrences": dict(sorted(source_occurrences[rule.id].items())),
            "sink_token_occurrences": dict(sorted(sink_occurrences[rule.id].items())),
            "parse_states": dict(sorted(statuses[rule.id].items())),
            "finding_count": len(fingerprints),
            "finding_fingerprints_sha256": hashlib.sha256(
                json.dumps(fingerprints, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
        }
    return {"unreadable_or_oversized_m_files": unreadable_or_oversized, "rules": rules}


def _semantic_hash(value: dict[str, Any]) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--passes", type=int, default=2)
    arguments = parser.parse_args()
    if arguments.passes < 2:
        raise SystemExit("At least two passes are required for this determinism check")

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    repositories = []
    for item in manifest["repositories"]:
        try:
            checkout = _resolve_checkout(arguments.checkout_root, item["checkout_directory"])
        except (KeyError, TypeError, ValueError, OSError, RuntimeError) as error:
            parser.error(f"invalid checkout directory: {error}")
        runs = []
        for pass_number in range(1, arguments.passes + 1):
            started = time.perf_counter()
            result = _scan_repository(checkout, item["commit_sha"])
            runs.append(
                {
                    "pass": pass_number,
                    **result,
                    "elapsed_seconds": round(time.perf_counter() - started, 3),
                }
            )
            print(f"SCANNED {item['repository']} pass={pass_number}", flush=True)
        hashes = [
            _semantic_hash({k: v for k, v in run.items() if k not in {"elapsed_seconds", "pass"}})
            for run in runs
        ]
        repositories.append(
            {
                "repository": item["repository"],
                "commit_sha": item["commit_sha"],
                "repeat_semantic_match": len(set(hashes)) == 1,
                "runs": runs,
            }
        )

    payload = {
        "schema_version": "fuse_matlab_precision_sample_v1",
        "manifest_version": manifest["schema_version"],
        "scanner_base_commit": _git(ROOT, "rev-parse", "HEAD"),
        "rule_source_sha256": hashlib.sha256(
            (ROOT / "src" / "vigil_fuse" / "rules" / "matlab_security.py").read_bytes()
        ).hexdigest(),
        "runner_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
        "analysis": "MAT-001 and MAT-002 over tracked .m files with lexical sink-token candidates",
        "candidate_filter_note": "Comments and literals can create lexical candidates; final rule results use the MATLAB parser.",
        "file_read_limit_bytes": MAX_FILE_BYTES,
        "unreadable_file_note": "Symlinked, oversized, and non-UTF-8 MATLAB files are counted and skipped.",
        "target_code_executed": False,
        "network_accessed": False,
        "passes": arguments.passes,
        "repositories_attempted": len(repositories),
        "repositories_completed": len(repositories),
        "semantic_mismatches": sum(not item["repeat_semantic_match"] for item in repositories),
        "repositories": repositories,
    }
    output = arguments.output if arguments.output.is_absolute() else ROOT / arguments.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "repositories": len(repositories),
                "semantic_mismatches": payload["semantic_mismatches"],
            },
            sort_keys=True,
        )
    )
    return 0 if payload["semantic_mismatches"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
