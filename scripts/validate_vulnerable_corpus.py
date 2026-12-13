from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE = str(ROOT / "src")

from vulnerable_corpus_support import (  # noqa: E402
    DEFAULT_CORPUS_BRANCH,
    current_inventory,
    load_corpus,
    optional_tool_availability,
    open_corpus_snapshot,
)

DEFAULT_TIMEOUT_SECONDS = 120
MAX_PROCESS_OUTPUT_BYTES = 10 * 1024 * 1024


def _git_value(*args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(ROOT), *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip()


def _safe_version(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._+-]+", "_", value)[:80] or "unknown"


def _sanitize_text(value: str, roots: list[Path]) -> str:
    sanitized = value
    for index, root in enumerate(roots):
        for form in {str(root), root.as_posix()}:
            if form:
                sanitized = sanitized.replace(form, f"<local-path-{index + 1}>")
    return sanitized


def _subprocess_environment(*, installed_package: bool = False) -> dict[str, str]:
    environment = {**os.environ, "PYTHONUNBUFFERED": "1"}
    source = str(ROOT / "src")
    current_pythonpath = environment.get("PYTHONPATH")
    if installed_package:
        source_key = os.path.normcase(str(Path(source).resolve()))
        remaining = [
            path
            for path in (current_pythonpath or "").split(os.pathsep)
            if path and os.path.normcase(str(Path(path).resolve())) != source_key
        ]
        if remaining:
            environment["PYTHONPATH"] = os.pathsep.join(remaining)
        else:
            environment.pop("PYTHONPATH", None)
    else:
        environment["PYTHONPATH"] = os.pathsep.join(
            path for path in (source, current_pythonpath) if path
        )
    return environment


def _read_dot_path(document: Any, dotted_path: str) -> tuple[bool, Any]:
    current = document
    for part in dotted_path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return False, None
            current = current[part]
        elif isinstance(current, list) and re.fullmatch(r"(?:0|[1-9][0-9]*)", part):
            index = int(part)
            if index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _select_expected(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    expected = dict(case["expected"])
    variants = expected.pop("variants", [])
    tool_states: dict[str, str] = {}
    for variant in variants:
        conditions = variant["when_tools"]
        matched = True
        for tool, required_state in conditions.items():
            if tool not in tool_states:
                tool_states[tool] = optional_tool_availability(tool)
            actual_state = tool_states[tool]
            matched = matched and actual_state == required_state
        if not matched:
            continue
        for key, value in variant["overrides"].items():
            if key in {"analyzer_statuses", "report_fields"}:
                expected[key] = {**expected[key], **value}
            else:
                expected[key] = value
    return expected, tool_states


def _normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    location = finding.get("location")
    location = location if isinstance(location, dict) else {}
    return {
        "rule_id": finding.get("rule_id"),
        "rule_version": finding.get("rule_version"),
        "analyzer": finding.get("analyzer"),
        "category": finding.get("category"),
        "file": location.get("file"),
        "start_line": location.get("start_line"),
        "applicability": finding.get("applicability"),
        "validation_method": finding.get("validation_method"),
        "evidence_nonempty": bool(finding.get("evidence")),
    }


def _finding_sort_key(finding: dict[str, Any]) -> tuple[str, str, int, str]:
    line = finding.get("start_line")
    return (
        str(finding.get("rule_id") or ""),
        str(finding.get("file") or ""),
        line if isinstance(line, int) else -1,
        str(finding.get("analyzer") or ""),
    )


def _analyzer_statuses(report: dict[str, Any]) -> dict[str, str]:
    coverage = report.get("coverage")
    analyzers = coverage.get("analyzers") if isinstance(coverage, dict) else None
    if not isinstance(analyzers, list):
        return {}
    statuses: dict[str, str] = {}
    for item in analyzers:
        if not isinstance(item, dict):
            continue
        name, status = item.get("name"), item.get("status")
        if isinstance(name, str) and isinstance(status, str):
            if name in statuses:
                raise ValueError(f"Duplicate analyzer status record: {name}")
            statuses[name] = status
    return statuses


def compare_case_result(
    case: dict[str, Any],
    report: dict[str, Any] | None,
    *,
    exit_code: int,
    output_files: set[str] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    expected = case["expected"]
    failures: list[str] = []
    if exit_code != expected["exit_code"]:
        failures.append(f"exit code expected {expected['exit_code']}, observed {exit_code}")
    observed: dict[str, Any] = {"exit_code": exit_code}
    if report is None:
        failures.append("no machine-readable report was produced")
        return failures, observed

    raw_findings = report.get("findings", [])
    if not isinstance(raw_findings, list) or any(
        not isinstance(item, dict) for item in raw_findings
    ):
        failures.append("report findings must be an array of objects")
        raw_findings = []
    findings = sorted((_normalize_finding(item) for item in raw_findings), key=_finding_sort_key)
    counts = dict(sorted(Counter(item["rule_id"] for item in findings).items()))
    observed["findings_by_rule"] = counts
    observed["findings"] = findings
    if counts != expected["findings_by_rule"]:
        failures.append(
            f"finding counts expected {expected['findings_by_rule']}, observed {counts}"
        )
    expected_findings = sorted(expected["findings"], key=_finding_sort_key)
    if findings != expected_findings:
        failures.append("normalized finding records differ from the manifest")

    command = case["invocation"]["command"]
    coverage = report.get("coverage")
    support = coverage.get("support") if isinstance(coverage, dict) else None
    if command == "scan":
        if not isinstance(support, dict):
            failures.append("scan report is missing coverage.support")
        else:
            observed["capability_id"] = support.get("capability_id")
            observed["capability_status"] = support.get("status")
            if support.get("capability_id") != expected["capability_id"]:
                failures.append(
                    f"support capability expected {expected['capability_id']}, "
                    f"observed {support.get('capability_id')}"
                )
            if support.get("status") != expected["capability_status"]:
                failures.append(
                    f"support status expected {expected['capability_status']}, "
                    f"observed {support.get('status')}"
                )
        if isinstance(coverage, dict):
            discovery = coverage.get("discovery_complete")
            inventory = coverage.get("input_inventory")
            input_complete = inventory.get("complete") if isinstance(inventory, dict) else None
            observed["discovery_complete"] = discovery
            observed["input_inventory_complete"] = input_complete
            if discovery != expected["discovery_complete"]:
                failures.append(
                    f"discovery completeness expected {expected['discovery_complete']}, observed {discovery}"
                )
            if input_complete != expected["input_inventory_complete"]:
                failures.append(
                    f"input inventory completeness expected {expected['input_inventory_complete']}, "
                    f"observed {input_complete}"
                )
    else:
        observed["capability_status"] = report.get("status")
        if report.get("status") != expected["capability_status"]:
            failures.append(
                f"command status expected {expected['capability_status']}, "
                f"observed {report.get('status')}"
            )
        observed["discovery_complete"] = None
        observed["input_inventory_complete"] = None
        if (
            expected["discovery_complete"] is not None
            or expected["input_inventory_complete"] is not None
        ):
            failures.append(
                "frontier command expectations must leave scan completeness fields null"
            )

    analyzer_statuses = _analyzer_statuses(report)
    observed["analyzer_statuses"] = analyzer_statuses
    for name, expected_status in expected["analyzer_statuses"].items():
        if analyzer_statuses.get(name) != expected_status:
            failures.append(
                f"analyzer {name} expected {expected_status}, observed {analyzer_statuses.get(name)}"
            )

    observed_fields: dict[str, Any] = {}
    for dotted_path, expected_value in expected["report_fields"].items():
        found, value = _read_dot_path(report, dotted_path)
        observed_fields[dotted_path] = value if found else None
        if not found or value != expected_value:
            failures.append(
                f"report field {dotted_path} expected {expected_value!r}, observed {value!r}"
            )
    observed["report_fields"] = observed_fields

    present_files = output_files or set()
    missing_artifacts = sorted(set(expected["artifacts_present"]) - present_files)
    if missing_artifacts:
        failures.append(f"required output artifacts are missing: {missing_artifacts}")
    observed["artifacts_present"] = sorted(present_files)
    return failures, observed


def _command_for_case(case: dict[str, Any], fixture_root: Path, output_dir: Path) -> list[str]:
    invocation = case["invocation"]
    command = invocation["command"]
    target_value = case["target"]
    target = (
        fixture_root if target_value == "." else fixture_root.joinpath(*target_value.split("/"))
    )
    if command == "scan":
        arguments = [*invocation["args"]]
        if "--format" not in arguments:
            arguments.extend(["--format", "json"])
        arguments.extend(["--output-dir", str(output_dir)])
        return [
            sys.executable,
            "-m",
            "vigil_fuse",
            "scan",
            str(target),
            "--profile",
            invocation["profile"],
            *arguments,
        ]
    return [sys.executable, "-m", "vigil_fuse", command, str(target), *invocation["args"]]


def run_case(
    case: dict[str, Any],
    corpus_root: Path,
    *,
    timeout_seconds: int,
    installed_package: bool = False,
) -> dict[str, Any]:
    fixture_root = corpus_root.joinpath(*case["fixture"].split("/"))
    output_temp = tempfile.TemporaryDirectory(prefix="fuse-corpus-case-")
    output_dir = Path(output_temp.name) / "reports"
    output_dir.mkdir()
    command = _command_for_case(case, fixture_root, output_dir)
    result: dict[str, Any] = {
        "case_id": case["case_id"],
        "case_type": case["case_type"],
        "capability": case["capability"],
        "expected_signal": case["expected_signal"],
        "invocation": {
            "command": case["invocation"]["command"],
            "profile": case["invocation"]["profile"],
            "target": case["target"],
            "args": case["invocation"]["args"],
        },
        "status": "FAIL",
        "exit_code": None,
        "failures": [],
    }
    expected, tool_availability = _select_expected(case)
    case_for_compare = {**case, "expected": expected}
    result["tool_availability"] = tool_availability
    try:
        process = subprocess.run(
            command,
            cwd=fixture_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
            env=_subprocess_environment(installed_package=installed_package),
        )
        result["exit_code"] = process.returncode
        if (
            len(process.stdout.encode("utf-8")) + len(process.stderr.encode("utf-8"))
            > MAX_PROCESS_OUTPUT_BYTES
        ):
            result["failures"].append("process output exceeded the 10 MiB limit")
        command_kind = case["invocation"]["command"]
        report: dict[str, Any] | None = None
        output_files: set[str] = set()
        if command_kind == "scan":
            report_path = output_dir / "findings.json"
            if report_path.is_file():
                report_bytes = report_path.read_bytes()
                if len(report_bytes) > MAX_PROCESS_OUTPUT_BYTES:
                    result["failures"].append("findings.json exceeded the 10 MiB limit")
                else:
                    report = json.loads(report_bytes)
                    if not isinstance(report, dict):
                        report = None
                output_files = {path.name for path in output_dir.iterdir() if path.is_file()}
        else:
            try:
                parsed = json.loads(process.stdout)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                report = parsed
        failures, observed = compare_case_result(
            case_for_compare,
            report,
            exit_code=process.returncode,
            output_files=output_files,
        )
        result["failures"].extend(failures)
        result["observed"] = observed
        if result["failures"]:
            result["stderr_tail"] = _sanitize_text(
                process.stderr[-1500:], [ROOT, corpus_root, Path(output_temp.name)]
            )
        else:
            result["status"] = "PASS"
    except subprocess.TimeoutExpired as error:
        result["failures"].append(f"case exceeded {timeout_seconds} seconds")
        roots = [ROOT, corpus_root, Path(output_temp.name)]
        result["stdout_tail"] = _sanitize_text(str(error.stdout or "")[-1500:], roots)
        result["stderr_tail"] = _sanitize_text(str(error.stderr or "")[-1500:], roots)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        result["failures"].append(
            _sanitize_text(
                f"runner error: {type(error).__name__}: {error}",
                [ROOT, corpus_root, Path(output_temp.name)],
            )
        )
    finally:
        output_temp.cleanup()
    return result


def _case_counts(cases: list[dict[str, Any]]) -> dict[str, int]:
    return dict(sorted(Counter(case["case_type"] for case in cases).items()))


def _render_markdown(report: dict[str, Any]) -> str:
    cases = report["cases"]
    lines = [
        "# FUSE vulnerable corpus validation",
        "",
        f"Status: **{report['status']}**",
        "",
        f"FUSE version: `{report['fuse_version']}`",
        f"FUSE package mode: `{report['fuse_package_mode']}`",
        f"FUSE commit: `{report['fuse_commit'] or 'unavailable'}`",
        f"Corpus version: `{report['corpus_version']}`",
        f"Corpus commit: `{report['corpus_commit'] or 'unavailable'}`",
        f"Manifest SHA-256: `{report['manifest_sha256']}`",
        f"Corpus working tree clean: `{report['corpus_worktree_clean']}`",
        "",
        "This is a controlled regression result. It is not a field precision or recall measurement.",
        "",
        "## Case counts",
        "",
        "| Case type | Passed | Total |",
        "| --- | ---: | ---: |",
    ]
    counts = report["case_counts"]
    for case_type in sorted(counts):
        case_results = [item for item in cases if item["case_type"] == case_type]
        passed = sum(item["status"] == "PASS" for item in case_results)
        lines.append(f"| {case_type} | {passed} | {counts[case_type]} |")
    lines.extend(
        [
            "",
            f"Cases passed: {report['cases_passed']}/{report['cases_run']}",
            f"Cases failed: {report['cases_failed']}",
            f"Cases skipped by selection: {report['cases_skipped']}",
            f"Expected unavailable optional stages: {report['optional_unavailable']}",
            "",
            "## Failures",
            "",
        ]
    )
    failures = [case for case in cases if case["status"] != "PASS"]
    if not failures:
        lines.append("None.")
    else:
        for case in failures:
            lines.append(f"- `{case['case_id']}`: {'; '.join(case['failures'])}")
    lines.append("")
    return "\n".join(lines)


def _write_outputs(output_dir: Path, report: dict[str, Any], *, snapshot: bool) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    snapshot_target: Path | None = None
    if snapshot:
        version = _safe_version(str(report["fuse_version"]))
        commit = report["fuse_commit"] or "unknown"
        snapshots = output_dir / "snapshots"
        snapshots.mkdir(parents=True, exist_ok=True)
        snapshot_target = snapshots / f"{version}-{commit[:12]}.json"
        report["snapshot_path"] = snapshot_target.relative_to(output_dir).as_posix()
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    (output_dir / "current.json").write_text(encoded, encoding="utf-8")
    (output_dir / "current.md").write_text(_render_markdown(report), encoding="utf-8")
    if snapshot_target is not None:
        if snapshot_target.exists():
            if snapshot_target.read_text(encoding="utf-8") != encoded:
                raise FileExistsError(
                    f"Refusing to overwrite a different corpus snapshot: {snapshot_target.name}"
                )
        else:
            snapshot_target.write_text(encoded, encoding="utf-8")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate current FUSE against the protected synthetic corpus."
    )
    parser.add_argument(
        "--corpus-path", type=Path, help="existing local corpus checkout; avoids fetching"
    )
    parser.add_argument("--corpus-branch", default=DEFAULT_CORPUS_BRANCH)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "reports" / "vulnerable-corpus")
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument(
        "--installed-package",
        action="store_true",
        help="run scans and inventory checks against the installed vigil-fuse package",
    )
    parser.add_argument(
        "--case", action="append", dest="case_ids", help="run one case ID; repeatable"
    )
    parser.add_argument(
        "--snapshot", action="store_true", help="preserve an immutable report snapshot"
    )
    return parser.parse_args()


def _remove_source_from_import_path() -> None:
    source_key = os.path.normcase(str(Path(SOURCE).resolve()))
    sys.path[:] = [
        path
        for path in sys.path
        if not path or os.path.normcase(str(Path(path).resolve())) != source_key
    ]


def _load_fuse_inventory(installed_package: bool) -> tuple[dict[str, Any], str]:
    inventory = current_inventory(prefer_installed=installed_package)
    from vigil_fuse import __version__

    return inventory, __version__


def main() -> int:
    args = _parse_args()
    if not 1 <= args.timeout_seconds <= 600:
        print("timeout-seconds must be between 1 and 600", file=sys.stderr)
        return 2
    if args.installed_package:
        _remove_source_from_import_path()
    try:
        with open_corpus_snapshot(args.corpus_path, branch=args.corpus_branch) as snapshot:
            manifest, manifest_sha = load_corpus(snapshot.root)
            resolved_output = args.output_dir.resolve(strict=False)
            if resolved_output.is_relative_to(snapshot.root.resolve()):
                raise ValueError("Output directory must be outside the corpus checkout")
            all_cases = manifest["cases"]
            selected_ids = set(args.case_ids or [])
            known_ids = {case["case_id"] for case in all_cases}
            unknown_ids = selected_ids - known_ids
            if unknown_ids:
                raise ValueError(f"Unknown selected case IDs: {sorted(unknown_ids)}")
            selected_cases = [
                case for case in all_cases if not selected_ids or case["case_id"] in selected_ids
            ]
            results = [
                run_case(
                    case,
                    snapshot.root,
                    timeout_seconds=args.timeout_seconds,
                    installed_package=args.installed_package,
                )
                for case in selected_cases
            ]
            inventory, __version__ = _load_fuse_inventory(args.installed_package)

            current_rules = inventory["rules"]
            represented_rules = {
                case["rule_id"] for case in all_cases if case.get("rule_id") is not None
            }
            passed = sum(item["status"] == "PASS" for item in results)
            failed = len(results) - passed
            optional_unavailable = sum(
                item["status"] == "PASS"
                and any(
                    status == "unavailable"
                    for status in item.get("observed", {}).get("analyzer_statuses", {}).values()
                )
                for item in results
            )
            report: dict[str, Any] = {
                "schema_version": "1.0",
                "status": (
                    "FAIL" if failed else "PASS" if len(results) == len(all_cases) else "PARTIAL"
                ),
                "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "fuse_version": __version__,
                "fuse_commit": _git_value("rev-parse", "HEAD"),
                "fuse_package_mode": "installed" if args.installed_package else "source-checkout",
                "corpus_branch": args.corpus_branch,
                "corpus_version": manifest["corpus_version"],
                "corpus_commit": snapshot.commit,
                "corpus_worktree_clean": snapshot.dirty,
                "corpus_dirty_paths": list(snapshot.dirty_paths),
                "manifest_sha256": manifest_sha,
                "native_rules_discovered": len(current_rules),
                "native_rules_represented": len(represented_rules & set(current_rules)),
                "case_counts": _case_counts(all_cases),
                "cases_total": len(all_cases),
                "cases_run": len(results),
                "cases_passed": passed,
                "cases_failed": failed,
                "cases_skipped": len(all_cases) - len(results),
                "optional_unavailable": optional_unavailable,
                "cases": results,
            }
            if args.snapshot and report["status"] != "PASS":
                raise ValueError(
                    "Only a complete passing corpus run can be preserved as a snapshot"
                )
            _write_outputs(args.output_dir, report, snapshot=args.snapshot)
            print(
                f"{report['status']}: {passed}/{len(results)} selected cases passed; "
                f"{len(all_cases) - len(results)} skipped; {optional_unavailable} cases include "
                "expected unavailable optional stages."
            )
            print(
                f"FUSE {__version__}; corpus {manifest['corpus_version']} at {snapshot.commit or 'unknown'}"
            )
            print(f"Manifest SHA-256: {manifest_sha}")
            print(f"Reports: {args.output_dir / 'current.json'} and current.md")
            for result in results:
                if result["status"] != "PASS":
                    print(f"FAIL {result['case_id']}: {'; '.join(result['failures'])}")
            return 0 if report["status"] != "FAIL" else 1
    except (
        ImportError,
        OSError,
        RuntimeError,
        ValueError,
        json.JSONDecodeError,
        subprocess.SubprocessError,
    ) as error:
        print(f"Corpus validation could not run: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
