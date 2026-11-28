#!/usr/bin/env python3
"""Evaluate the bounded, deterministic security coverage fixtures."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vigil_fuse.path_safety import safe_write_text  # noqa: E402
from vigil_fuse.reasoning.validation import strict_json  # noqa: E402
from vigil_fuse.security_coverage import (  # noqa: E402
    adjudication_to_case,
    compare_coverage_reports,
    evaluate_security_coverage,
    render_coverage_dashboard,
    render_coverage_matrix,
)

REGISTRY = ROOT / "benchmarks" / "security-coverage" / "registry.json"
CASES = ROOT / "benchmarks" / "security-coverage" / "cases.json"
FALSE_POSITIVES = ROOT / "benchmarks" / "security-coverage" / "false-positives.json"
FALSE_NEGATIVES = ROOT / "benchmarks" / "security-coverage" / "false-negatives.json"
DEFAULT_REPORT = ROOT / "reports" / "security-coverage" / "current.json"
DEFAULT_MATRIX = ROOT / "docs" / "vulnerability-coverage-matrix.md"
DEFAULT_DASHBOARD = ROOT / "docs" / "security-coverage-dashboard.md"
MAX_INPUT_BYTES = 8 * 1024 * 1024


def _read_object(path: Path) -> dict[str, Any]:
    return strict_json(path.read_bytes(), MAX_INPUT_BYTES)


def _write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    safe_write_text(path, value)


def _generated(
    *,
    report_path: Path,
    matrix_path: Path,
    dashboard_path: Path,
    previous_path: Path | None,
) -> tuple[dict[str, Any], dict[str, str]]:
    registry = _read_object(REGISTRY)
    cases = _read_object(CASES)
    false_positives = _read_object(FALSE_POSITIVES)
    false_negatives = _read_object(FALSE_NEGATIVES)
    report = evaluate_security_coverage(
        registry,
        cases,
        ROOT,
        false_positives=false_positives,
        false_negatives=false_negatives,
    )
    if previous_path is not None:
        report["comparison"] = compare_coverage_reports(_read_object(previous_path), report)
    outputs = {
        str(report_path): json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        str(matrix_path): render_coverage_matrix(registry),
        str(dashboard_path): render_coverage_dashboard(report),
    }
    return report, outputs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="write generated report and Markdown")
    mode.add_argument("--check", action="store_true", help="fail if generated files are stale")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--dashboard", type=Path, default=DEFAULT_DASHBOARD)
    parser.add_argument("--previous", type=Path, help="previous coverage JSON snapshot to compare")
    parser.add_argument("--json", action="store_true", help="print the machine-readable report")
    parser.add_argument(
        "--adjudication", type=Path, help="convert one completed human adjudication"
    )
    parser.add_argument(
        "--adjudication-output", type=Path, help="write a reviewed regression draft"
    )
    args = parser.parse_args()

    try:
        if args.adjudication is not None:
            if args.adjudication_output is None or args.write or args.check:
                raise ValueError("Adjudication conversion requires --adjudication-output only")
            converted = adjudication_to_case(_read_object(args.adjudication))
            _write(
                args.adjudication_output,
                json.dumps(converted, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            )
            print(f"Regression draft written to {args.adjudication_output}")
            print("Review the case and registry_update before adding it to the regression corpus.")
            return 0
        if args.adjudication_output is not None:
            raise ValueError("--adjudication-output requires --adjudication")

        report_path = args.report if args.report.is_absolute() else ROOT / args.report
        matrix_path = args.matrix if args.matrix.is_absolute() else ROOT / args.matrix
        dashboard_path = args.dashboard if args.dashboard.is_absolute() else ROOT / args.dashboard
        previous_path = args.previous
        if previous_path is not None and not previous_path.is_absolute():
            previous_path = ROOT / previous_path
        report, outputs = _generated(
            report_path=report_path,
            matrix_path=matrix_path,
            dashboard_path=dashboard_path,
            previous_path=previous_path,
        )
        if args.write:
            for path, contents in outputs.items():
                _write(Path(path), contents)
            print(
                f"Wrote {report['summary']['case_count']} coverage cases; "
                f"{report['summary']['failed']} failed, "
                f"{report['summary']['unsupported_cases']} unsupported, "
                f"{report['summary']['not_analyzed_cases']} not analyzed."
            )
            return 0
        if args.check:
            stale = [
                path
                for path, contents in outputs.items()
                if not Path(path).is_file() or Path(path).read_text(encoding="utf-8") != contents
            ]
            if stale:
                print("Generated security coverage files are stale:", file=sys.stderr)
                print("\n".join(stale), file=sys.stderr)
                return 1
            print(
                f"Security coverage check passed: {report['summary']['case_count']} cases, "
                f"{report['summary']['passed']} passed, "
                f"{report['summary']['unsupported_cases']} explicitly unsupported."
            )
            return 0
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(render_coverage_dashboard(report), end="")
        return 0
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as error:
        print(f"Security coverage evaluation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
