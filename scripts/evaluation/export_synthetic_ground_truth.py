from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = ROOT / "reports" / "evaluation-program" / "0.7-ground-truth"
DATASET_VERSION = "0.7-ground-truth-v2"
BASELINE_MAIN_SHA = "835216d88fdf4bc50718b10cbfb99cfae9e532b0"


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path.name}")
    return value


def _sha256_lf_normalized(path: Path) -> str:
    content = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(content).hexdigest()


def _label(case: dict[str, Any], result: dict[str, Any]) -> str:
    outcome = result.get("outcome")
    expected = case.get("expected_signal")
    observed = result.get("observed_signal")
    if outcome == "unsupported" or observed == "unsupported":
        return "UNSUPPORTED"
    if outcome == "abstained" or expected == "unknown":
        return "AMBIGUOUS"
    if expected == "finding" and observed == "finding":
        return "TRUE_POSITIVE"
    if expected == "no_finding" and observed == "no_finding":
        return "TRUE_NEGATIVE"
    if expected == "no_finding" and observed == "finding":
        return "FALSE_POSITIVE"
    if expected == "finding" and observed == "no_finding":
        return "FALSE_NEGATIVE"
    return "INSUFFICIENT_EVIDENCE"


def build_outputs() -> tuple[dict[str, Any], dict[str, Any]]:
    benchmark = _read(ROOT / "benchmarks" / "security-coverage" / "cases.json")
    report = _read(ROOT / "reports" / "security-coverage" / "current.json")
    cases = benchmark.get("cases")
    results = report.get("cases")
    if not isinstance(cases, list) or not isinstance(results, list):
        raise ValueError("Synthetic benchmark inputs must contain case arrays")
    results_by_id = {str(item.get("case_id")): item for item in results}
    if len(results_by_id) != len(results) or {item.get("case_id") for item in cases} != set(
        results_by_id
    ):
        raise ValueError("The checked-in coverage report does not match the benchmark cases")

    supported: list[dict[str, Any]] = []
    unsupported: list[dict[str, Any]] = []
    for case in cases:
        result = results_by_id[str(case["case_id"])]
        item = {
            "case_id": case["case_id"],
            "coverage_id": case["coverage_id"],
            "fixture": case["fixture"],
            "language": case["language"],
            "split": case["split"],
            "ground_truth_provenance": case["ground_truth_provenance"],
            "ground_truth_confidence": case["ground_truth_confidence"],
            "expected_signal": case["expected_signal"],
            "expected_rule_ids": case["expected_rule_ids"],
            "expected_vulnerability_interpretation": case["expected_vulnerability_interpretation"],
            "expected_applicability": case["expected_applicability"],
            "observed_signal": result["observed_signal"],
            "observed_rule_ids": result["observed_rule_ids"],
            "evaluation_outcome": result["outcome"],
            "coverage_status": result["coverage_status"],
            "label": _label(case, result),
            "label_scope": "controlled synthetic detection behavior; not field precision or exploitability",
        }
        if item["label"] in {"UNSUPPORTED", "AMBIGUOUS", "INSUFFICIENT_EVIDENCE"}:
            unsupported.append(item)
        else:
            supported.append(item)

    supported_output = {
        "schema_version": "fuse_synthetic_ground_truth_v1",
        "dataset_version": DATASET_VERSION,
        "baseline_main_sha": BASELINE_MAIN_SHA,
        "source_dataset": "benchmarks/security-coverage/cases.json",
        "source_dataset_sha256": _sha256_lf_normalized(
            ROOT / "benchmarks" / "security-coverage" / "cases.json"
        ),
        "source_evaluation": "reports/security-coverage/current.json",
        "source_evaluation_sha256": _sha256_lf_normalized(
            ROOT / "reports" / "security-coverage" / "current.json"
        ),
        "scanner_rule_versions": report.get("rule_versions", {}),
        "status": "controlled_synthetic_cases_only",
        "warning": "Fixture labels validate the declared detection contract only. They do not estimate real repository precision, recall, exploitability, or production reachability.",
        "label_counts": {
            label: sum(item["label"] == label for item in supported)
            for label in ("TRUE_POSITIVE", "FALSE_POSITIVE", "TRUE_NEGATIVE", "FALSE_NEGATIVE")
        },
        "cases": supported,
    }
    unsupported_output = {
        "schema_version": "fuse_unsupported_cases_v1",
        "dataset_version": DATASET_VERSION,
        "baseline_main_sha": BASELINE_MAIN_SHA,
        "source_evaluation_sha256": supported_output["source_evaluation_sha256"],
        "status": "separate_from_supported_synthetic_controls",
        "warning": "Unsupported or ambiguous cases are excluded from true-negative counts and accuracy calculations.",
        "cases": unsupported,
    }
    return supported_output, unsupported_output


def main() -> int:
    supported, unsupported = build_outputs()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "synthetic-cases-v2.json").write_text(
        json.dumps(supported, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (OUTPUT_DIR / "unsupported-cases-v2.json").write_text(
        json.dumps(unsupported, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        json.dumps(
            {
                "supported_cases": len(supported["cases"]),
                "labels": supported["label_counts"],
                "unsupported_or_ambiguous_cases": len(unsupported["cases"]),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
