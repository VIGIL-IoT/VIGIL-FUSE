#!/usr/bin/env python3
"""Record or verify bounded, passive FUSE scans for the public scenario demo."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CURATION_PATH = ROOT / "reports" / "fuse-in-action" / "curation.json"
RECORDS_PATH = ROOT / "reports" / "fuse-in-action" / "recorded"
ALLOWED_PROFILES = {"generic", "esp-idf", "zephyr", "embedded-linux", "rtl"}
ALLOWED_SWITCHES = {
    "--no-network",
    "--no-sbom",
    "--no-vulnerabilities",
    "--no-firmware",
    "--no-ghidra",
    "--no-git-history",
    "--vulnerabilities",
}
ALLOWED_VALUE_OPTIONS = {
    "--build-dir",
    "--hardware-bom",
    "--hardware-netlist",
    "--platformio-config",
    "--platformio-env",
    "--compile-commands",
    "--rtl-parser",
    "--zephyr-hardening-report",
    "--vex",
    "--product-purl",
}
SOURCE_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".ini",
    ".json",
    ".m",
    ".md",
    ".net",
    ".py",
    ".sv",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
}
SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)\b\s*[:=]\s*)(['\"])(.*?)\2"
)
PRIVATE_KEY_LINE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
KNOWN_SECRET = re.compile(
    r"(?i)(?:\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9_]{20,}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{12,}\b)"
)


class RecordingError(RuntimeError):
    pass


def canonical_json(value: Any) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def git_commit(path: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return result.stdout.strip()


def sanitize_source_line(value: str) -> str:
    if PRIVATE_KEY_LINE.search(value):
        return "[PRIVATE KEY MATERIAL REDACTED]"
    value = SECRET_ASSIGNMENT.sub(r'\1"[REDACTED]"', value)
    return KNOWN_SECRET.sub("[REDACTED]", value)


def source_language(path: str) -> str:
    suffix = Path(path).suffix.lower()
    return {
        ".c": "C",
        ".cc": "C++",
        ".cpp": "C++",
        ".h": "C header",
        ".hpp": "C++ header",
        ".ini": "INI",
        ".json": "JSON",
        ".m": "MATLAB",
        ".md": "Markdown",
        ".net": "KiCad netlist",
        ".py": "Python",
        ".sv": "SystemVerilog",
        ".toml": "TOML",
        ".txt": "Text",
        ".yaml": "YAML",
        ".yml": "GitHub Actions YAML",
    }.get(suffix, "Text")


def safe_fixture_file(fixture_root: Path, relative: str) -> Path | None:
    candidate = fixture_root / relative
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(fixture_root.resolve(strict=True))
    except (OSError, ValueError):
        return None
    current = fixture_root.resolve(strict=True)
    for part in Path(relative).parts:
        current = current / part
        if current.is_symlink():
            return None
    if not resolved.is_file() or resolved.stat().st_size > 64 * 1024:
        return None
    if resolved.suffix.lower() not in SOURCE_SUFFIXES:
        return None
    return resolved


def fixture_paths(
    case: dict[str, Any], fixture_root: Path, findings: list[dict[str, Any]]
) -> list[tuple[str, set[int]]]:
    selected: dict[str, set[int]] = {}
    for finding in findings:
        location = finding.get("location") or {}
        path = location.get("file")
        if not isinstance(path, str):
            continue
        selected.setdefault(path, set()).add(int(location.get("start_line") or 0))

    if not selected:
        for item in case.get("fixture_files") or []:
            path = item.get("path") if isinstance(item, dict) else item
            if isinstance(path, str):
                selected.setdefault(path, set())
            if len(selected) >= 2:
                break

    output: list[tuple[str, set[int]]] = []
    for relative, lines in selected.items():
        if safe_fixture_file(fixture_root, relative) is not None:
            output.append((relative.replace("\\", "/"), lines))
        if len(output) >= 3:
            break
    return output


def capture_source(
    case: dict[str, Any], fixture_root: Path, findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    excerpts: list[dict[str, Any]] = []
    for relative, target_lines in fixture_paths(case, fixture_root, findings):
        path = safe_fixture_file(fixture_root, relative)
        if path is None:
            continue
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
        valid_targets = {line for line in target_lines if 1 <= line <= len(content)}
        if valid_targets:
            wanted: set[int] = set()
            for target in valid_targets:
                wanted.update(range(max(1, target - 3), min(len(content), target + 3) + 1))
        else:
            wanted = set(range(1, min(len(content), 30) + 1))
        excerpt_lines = [
            {"line": number, "text": sanitize_source_line(content[number - 1])}
            for number in sorted(wanted)[:40]
        ]
        excerpts.append(
            {
                "path": relative,
                "language": source_language(relative),
                "lines": excerpt_lines,
                "highlighted_lines": sorted(valid_targets),
            }
        )
    return excerpts


def stable_projection(report: dict[str, Any]) -> dict[str, Any]:
    summary = report.get("summary") or {}
    coverage = report.get("coverage") or {}
    support = coverage.get("support") or {}
    inventory = coverage.get("input_inventory") or {}
    analyzers = coverage.get("analyzers") or report.get("analyzers") or []
    context_fields = (
        "github_actions",
        "build_context",
        "hardware_inventory",
        "hardware_netlist",
        "hardware_bom",
        "product_context",
        "project_context",
    )
    return {
        "summary": {
            key: summary.get(key)
            for key in (
                "files_discovered",
                "files_selected",
                "files_filtered",
                "files_scanned",
                "files_skipped",
                "analysis_performed",
                "finding_count",
                "severity_counts",
            )
        },
        "coverage": {
            "discovery_complete": coverage.get("discovery_complete"),
            "limits_reached": coverage.get("limits_reached"),
            "support": {
                key: support.get(key)
                for key in ("capability_id", "label", "status", "scope", "limitations")
            },
            "input_inventory": {
                key: inventory.get(key)
                for key in ("complete", "unsupported_file_count", "unsupported_file_types")
            },
        },
        "analyzers": [
            {key: analyzer.get(key) for key in ("name", "status", "version", "findings", "detail")}
            for analyzer in analyzers
            if isinstance(analyzer, dict)
        ],
        "findings": report.get("findings") or [],
        "context": {key: report.get(key) for key in context_fields if key in report},
    }


def validate_scan_arguments(args: list[str]) -> None:
    index = 0
    while index < len(args):
        token = args[index]
        if token in ALLOWED_SWITCHES:
            index += 1
            continue
        if token in ALLOWED_VALUE_OPTIONS:
            if index + 1 >= len(args) or args[index + 1].startswith("--"):
                raise RecordingError(f"Missing value for safe scan option {token}.")
            index += 2
            continue
        raise RecordingError(f"Corpus scan option is not allowed in the passive recorder: {token}")
    if "--no-network" not in args:
        raise RecordingError("Every recorded FUSE run must use --no-network.")


def run_case(
    case: dict[str, Any],
    manifest: dict[str, Any],
    corpus_root: Path,
    report_directory: Path,
    python: str,
    env: dict[str, str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    invocation = case.get("invocation") or {}
    if invocation.get("command") != "scan":
        raise RecordingError(f"{case['case_id']} does not use the passive scan command.")
    profile = invocation.get("profile")
    if profile not in ALLOWED_PROFILES:
        raise RecordingError(f"{case['case_id']} uses an unsupported scan profile.")
    scan_args = invocation.get("args") or []
    validate_scan_arguments(scan_args)

    fixture_root = (corpus_root / case["fixture"]).resolve(strict=True)
    target_relative = case.get("target") or "."
    target_path = (fixture_root / target_relative).resolve(strict=True)
    try:
        target_path.relative_to(fixture_root)
    except ValueError as error:
        raise RecordingError(f"{case['case_id']} target escapes its fixture directory.") from error

    command = [
        python,
        "-m",
        "vigil_fuse",
        "scan",
        str(target_path),
        "--profile",
        profile,
        *scan_args,
        "--target-label",
        f"VIGIL-FUSE controlled corpus {case['case_id']}",
        "--output-dir",
        str(report_directory),
    ]
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        check=False,
    )
    report_path = report_directory / "findings.json"
    if not report_path.is_file():
        excerpt = result.stderr[-800:] or result.stdout[-800:]
        raise RecordingError(f"{case['case_id']} produced no canonical JSON report: {excerpt}")
    report = load_json(report_path)
    findings = report.get("findings") or []
    actual_counts: dict[str, int] = {}
    for finding in findings:
        rule_id = finding.get("rule_id")
        if isinstance(rule_id, str):
            actual_counts[rule_id] = actual_counts.get(rule_id, 0) + 1
    expected_counts = case.get("expected", {}).get("findings_by_rule") or {}
    if actual_counts != expected_counts:
        raise RecordingError(
            f"FUSE IN ACTION DATA REFRESH REQUIRED: {case['case_id']} expected "
            f"{expected_counts}, observed {actual_counts}."
        )
    expected_exit = case.get("expected", {}).get("exit_code")
    if expected_exit is not None and result.returncode != expected_exit:
        raise RecordingError(
            f"FUSE IN ACTION DATA REFRESH REQUIRED: {case['case_id']} expected exit "
            f"{expected_exit}, observed {result.returncode}."
        )

    source = capture_source(case, fixture_root, findings)
    projection = stable_projection(report)
    return report, {
        "case_id": case["case_id"],
        "expected_signal": case.get("expected_signal"),
        "findings_by_rule": actual_counts,
        "exit_code": result.returncode,
        "semantic_sha256": sha256(canonical_json(projection)),
        "source_sha256": sha256(canonical_json(source)),
        "artifacts": {
            name: sha256((report_directory / name).read_bytes())
            for name in (
                "findings.json",
                "findings.sarif",
                "findings.txt",
                "FUSE_SCAN_PROVENANCE.json",
            )
            if (report_directory / name).is_file()
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "check"))
    parser.add_argument("--corpus-root", type=Path, required=True)
    parser.add_argument("--fuse-source", type=Path)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--case-id", action="append", dest="case_ids")
    options = parser.parse_args()

    try:
        corpus_root = options.corpus_root.resolve(strict=True)
        manifest = load_json(corpus_root / "CORPUS_MANIFEST.json")
        curation = load_json(CURATION_PATH)
        if curation.get("schema_version") != "fuse_in_action_curation_v1":
            raise RecordingError("Unsupported FUSE in Action curation schema.")
        selected_ids = options.case_ids or [item["case_id"] for item in curation["cases"]]
        if len(set(selected_ids)) != len(selected_ids):
            raise RecordingError("Duplicate case ID in selection.")
        manifest_cases = {case["case_id"]: case for case in manifest.get("cases", [])}
        curated_cases = {case["case_id"]: case for case in curation["cases"]}
        if not set(selected_ids) <= set(curated_cases):
            raise RecordingError("Only explicitly curated cases may be recorded.")

        fuse_source = options.fuse_source.resolve(strict=True) if options.fuse_source else ROOT
        fuse_commit = git_commit(fuse_source)
        corpus_commit = git_commit(corpus_root)
        if corpus_commit != manifest["origin"].get("corpus_sha", corpus_commit):
            declared_sha = manifest["origin"].get("corpus_sha")
            if declared_sha and corpus_commit != declared_sha:
                raise RecordingError(
                    "Checked-out corpus commit does not match its manifest provenance."
                )
        expected_scanner_sha = manifest["origin"].get("main_sha")
        if (
            options.mode == "record"
            and expected_scanner_sha
            and fuse_commit != expected_scanner_sha
        ):
            raise RecordingError(
                f"Recording requires the pinned FUSE commit {expected_scanner_sha}; got {fuse_commit}."
            )

        env = os.environ.copy()
        source_path = fuse_source / "src"
        existing_pythonpath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = os.pathsep.join(
            value for value in (str(source_path), existing_pythonpath) if value
        )

        failures: list[str] = []
        for case_id in selected_ids:
            case = manifest_cases.get(case_id)
            if case is None:
                raise RecordingError(f"Curated case {case_id} is missing from the corpus manifest.")
            if options.mode == "record":
                out_dir = RECORDS_PATH / case_id
                out_dir.mkdir(parents=True, exist_ok=True)
            else:
                with tempfile.TemporaryDirectory(prefix="fuse-in-action-check-") as temporary:
                    out_dir = Path(temporary)
                    _, observed = run_case(
                        case, manifest, corpus_root, out_dir, options.python, env
                    )
                    expected_path = RECORDS_PATH / case_id / "record.json"
                    expected = load_json(expected_path)
                    if observed["semantic_sha256"] != expected.get("semantic_sha256"):
                        failures.append(
                            f"{case_id}: recorded semantic result differs from the current FUSE scan."
                        )
                    if observed["findings_by_rule"] != expected.get("findings_by_rule"):
                        failures.append(
                            f"{case_id}: recorded rule counts differ from the current FUSE scan."
                        )
                if failures and failures[-1].startswith(case_id + ":"):
                    continue
                print(f"verified {case_id}")
                continue

            report, observed = run_case(case, manifest, corpus_root, out_dir, options.python, env)
            source = capture_source(
                case,
                (corpus_root / case["fixture"]).resolve(strict=True),
                report.get("findings") or [],
            )
            (out_dir / "source.json").write_bytes(canonical_json(source))
            record = {
                "schema_version": "fuse_in_action_record_v1",
                "case_id": case_id,
                "fuse_version": report.get("scan", {}).get("fuse_version")
                or next(
                    (
                        item.get("version")
                        for item in (report.get("coverage", {}).get("analyzers") or [])
                        if item.get("name") == "fuse-native"
                    ),
                    manifest["origin"].get("fuse_version"),
                ),
                "fuse_sha": fuse_commit,
                "corpus_version": manifest.get("corpus_version"),
                "corpus_sha": corpus_commit,
                **observed,
            }
            (out_dir / "record.json").write_bytes(canonical_json(record))
            print(
                f"recorded {case_id}: exit={record['exit_code']} rules={record['findings_by_rule']}"
            )

        if failures:
            raise RecordingError("FUSE IN ACTION DATA REFRESH REQUIRED: " + " ".join(failures))
        if options.mode == "record":
            records = [
                load_json(RECORDS_PATH / case_id / "record.json") for case_id in selected_ids
            ]
            versions = {item.get("fuse_version") for item in records}
            commits = {item.get("fuse_sha") for item in records}
            if len(versions) != 1 or len(commits) != 1:
                raise RecordingError("Recorded cases do not share one FUSE version and commit.")
            provenance = {
                "schema_version": "fuse_in_action_snapshot_v1",
                "corpus_branch": "validation/vulnerable-corpus",
                "corpus_version": manifest.get("corpus_version"),
                "corpus_sha": corpus_commit,
                "corpus_manifest_sha256": sha256(
                    (corpus_root / "CORPUS_MANIFEST.json").read_bytes()
                ),
                "fuse_version": next(iter(versions)),
                "fuse_sha": next(iter(commits)),
                "recorded_case_ids": selected_ids,
                "scan_boundary": {
                    "command": "vigil-fuse scan",
                    "network": "disabled with --no-network",
                    "fixture_execution": "not performed",
                    "project_builds": "not performed",
                    "result_authority": "canonical FUSE JSON and SARIF outputs",
                },
            }
            (RECORDS_PATH.parent / "provenance.json").write_bytes(canonical_json(provenance))
        return 0
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, RecordingError) as error:
        print(f"{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
