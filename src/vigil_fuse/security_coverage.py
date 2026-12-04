"""Explicit vulnerability coverage, controlled benchmark, and gap reporting."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from . import __version__
from .model import SourceFile
from .path_safety import assert_no_path_aliases, resolve_inside_directory
from .rules.registry import RULES

REGISTRY_SCHEMA = "security_coverage_registry_v1"
CASES_SCHEMA = "security_benchmark_cases_v1"
REPORT_SCHEMA = "security_coverage_report_v1"
REGISTRY_STATUSES = frozenset(
    {
        "SUPPORTED",
        "PARTIAL",
        "EXPERIMENTAL",
        "NOT_SUPPORTED",
        "REQUIRES_EXTERNAL_ANALYZER",
        "REQUIRES_RUNTIME_EVIDENCE",
    }
)
EXPECTED_SIGNALS = frozenset({"finding", "no_finding", "unknown"})
ADJUDICATIONS = frozenset(
    {
        "TRUE_POSITIVE",
        "FALSE_POSITIVE",
        "EXPECTED_SIGNAL_NOT_VULNERABILITY",
        "INSUFFICIENT_EVIDENCE",
        "FALSE_NEGATIVE",
        "OUT_OF_SCOPE",
    }
)
MAX_CASES = 2000
MAX_FIXTURE_BYTES = 1024 * 1024
CASE_FIELDS = frozenset(
    {
        "case_id",
        "coverage_id",
        "fixture",
        "source_path",
        "target_symbol",
        "language",
        "expected_signal",
        "expected_rule_ids",
        "expected_vulnerability_interpretation",
        "expected_applicability",
        "expected_evidence",
        "build_context",
        "production_test_context",
        "required_method",
        "ground_truth_provenance",
        "ground_truth_confidence",
        "split",
    }
)

_RULE_BY_ID = {rule.id: rule for rule in RULES}


def _is_text_list(value: object, *, allow_empty: bool = True) -> bool:
    return (
        isinstance(value, list)
        and (allow_empty or bool(value))
        and all(isinstance(item, str) and item.strip() for item in value)
    )


def _relative_metadata_path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        raise ValueError(f"Invalid {label}")
    posix = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if (
        posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or ".." in posix.parts
        or ".." in windows.parts
        or any(ord(char) < 32 for char in value)
    ):
        raise ValueError(f"Unsafe {label}")
    return value


def validate_registry(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"schema_version", "entries"}:
        raise ValueError("Coverage registry needs schema_version and entries")
    if value["schema_version"] != REGISTRY_SCHEMA:
        raise ValueError("Unsupported security coverage registry version")
    entries = value["entries"]
    if not isinstance(entries, list) or not entries or len(entries) > 500:
        raise ValueError("Coverage registry needs a bounded non-empty entries list")
    seen: set[str] = set()
    for entry in entries:
        required = {
            "id",
            "name",
            "cwe_ids",
            "status",
            "analyzer",
            "rule_ids",
            "rule_versions",
            "languages",
            "required_evidence",
            "limitations",
            "positive_fixtures",
            "negative_fixtures",
            "benchmark_cases",
            "maturity_level",
            "maturity_basis",
        }
        if not isinstance(entry, dict) or set(entry) != required:
            raise ValueError("Coverage entry has missing or unknown fields")
        identifier = entry["id"]
        if not isinstance(identifier, str) or not identifier or identifier in seen:
            raise ValueError("Coverage entry IDs must be unique non-empty strings")
        seen.add(identifier)
        if not isinstance(entry["status"], str) or entry["status"] not in REGISTRY_STATUSES:
            raise ValueError(f"Invalid coverage status for {identifier}")
        if not isinstance(entry["name"], str) or not entry["name"].strip():
            raise ValueError(f"Invalid coverage name for {identifier}")
        if not isinstance(entry["analyzer"], str) or not entry["analyzer"].strip():
            raise ValueError(f"Invalid analyzer for {identifier}")
        for key in (
            "cwe_ids",
            "rule_ids",
            "languages",
            "required_evidence",
            "limitations",
            "positive_fixtures",
            "negative_fixtures",
            "benchmark_cases",
        ):
            if not _is_text_list(entry[key]):
                raise ValueError(f"Invalid {key} in coverage entry {identifier}")
        for key in ("positive_fixtures", "negative_fixtures"):
            for fixture in entry[key]:
                _relative_metadata_path(fixture, key)
        if type(entry["maturity_level"]) is not int or not 0 <= entry["maturity_level"] <= 5:
            raise ValueError(f"Invalid detector maturity for {identifier}")
        if not isinstance(entry["maturity_basis"], str) or not entry["maturity_basis"].strip():
            raise ValueError(f"Invalid maturity basis for {identifier}")
        versions = entry["rule_versions"]
        if not isinstance(versions, dict) or set(versions) != set(entry["rule_ids"]):
            raise ValueError(f"Rule versions do not match rule IDs for {identifier}")
        for rule_id, version in versions.items():
            rule = _RULE_BY_ID.get(rule_id)
            if rule is None:
                raise ValueError(f"Unknown FUSE rule ID in coverage registry: {rule_id}")
            if version != rule.version:
                raise ValueError(f"Coverage registry version for {rule_id} is stale")
        if entry["status"] == "NOT_SUPPORTED" and entry["rule_ids"]:
            raise ValueError(f"Unsupported coverage class {identifier} cannot claim native rules")
        if entry["status"] == "NOT_SUPPORTED" and entry["maturity_level"] != 0:
            raise ValueError(f"Unsupported coverage class {identifier} must have maturity level 0")
    return value


def validate_cases(value: object, registry: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "schema_version",
        "dataset_id",
        "description",
        "cases",
    }:
        raise ValueError("Benchmark cases need schema_version, dataset_id, description, and cases")
    if value["schema_version"] != CASES_SCHEMA:
        raise ValueError("Unsupported security benchmark case version")
    for key in ("dataset_id", "description"):
        if not isinstance(value[key], str) or not value[key].strip() or len(value[key]) > 2000:
            raise ValueError(f"Invalid benchmark {key}")
    registry_ids = {entry["id"] for entry in registry["entries"]}
    registry_by_id = {entry["id"]: entry for entry in registry["entries"]}
    cases = value["cases"]
    if not isinstance(cases, list) or len(cases) > MAX_CASES:
        raise ValueError("Benchmark cases exceed the case limit")
    seen: set[str] = set()
    required = {
        "case_id",
        "coverage_id",
        "fixture",
        "source_path",
        "target_symbol",
        "language",
        "expected_signal",
        "expected_rule_ids",
        "expected_vulnerability_interpretation",
        "expected_applicability",
        "expected_evidence",
        "build_context",
        "production_test_context",
        "required_method",
        "ground_truth_provenance",
        "ground_truth_confidence",
        "split",
    }
    for case in cases:
        if not isinstance(case, dict) or set(case) != required:
            raise ValueError("Benchmark case has missing or unknown fields")
        case_id = case["case_id"]
        if not isinstance(case_id, str) or not case_id or case_id in seen:
            raise ValueError("Benchmark case IDs must be unique non-empty strings")
        seen.add(case_id)
        if not isinstance(case["coverage_id"], str) or case["coverage_id"] not in registry_ids:
            raise ValueError(f"Unknown coverage ID in benchmark case {case_id}")
        if case_id not in registry_by_id[case["coverage_id"]]["benchmark_cases"]:
            raise ValueError(f"Coverage registry does not list benchmark case {case_id}")
        if (
            not isinstance(case["expected_signal"], str)
            or case["expected_signal"] not in EXPECTED_SIGNALS
        ):
            raise ValueError(f"Invalid expected_signal in {case_id}")
        if not isinstance(case["expected_vulnerability_interpretation"], str) or case[
            "expected_vulnerability_interpretation"
        ] not in {
            "SUPPORTED",
            "UNSUPPORTED",
            "UNKNOWN",
        }:
            raise ValueError(f"Invalid vulnerability interpretation in {case_id}")
        if not isinstance(case["expected_applicability"], str) or case[
            "expected_applicability"
        ] not in {
            "applicable",
            "not_applicable",
            "unknown",
        }:
            raise ValueError(f"Invalid expected applicability in {case_id}")
        if not _is_text_list(case["expected_rule_ids"]) or len(case["expected_rule_ids"]) != len(
            set(case["expected_rule_ids"])
        ):
            raise ValueError(f"Invalid expected rule IDs in {case_id}")
        if any(rule_id not in _RULE_BY_ID for rule_id in case["expected_rule_ids"]):
            raise ValueError(f"Unknown rule ID in benchmark case {case_id}")
        coverage = registry_by_id[case["coverage_id"]]
        if any(rule_id not in coverage["rule_ids"] for rule_id in case["expected_rule_ids"]):
            raise ValueError(f"Benchmark case {case_id} expects a rule outside its coverage class")
        if not _is_text_list(case["expected_evidence"], allow_empty=False):
            raise ValueError(f"Invalid expected_evidence in {case_id}")
        for key in (
            "source_path",
            "language",
            "required_method",
            "ground_truth_provenance",
            "ground_truth_confidence",
            "split",
        ):
            if not isinstance(case[key], str) or not case[key].strip():
                raise ValueError(f"Invalid {key} in {case_id}")
        _relative_metadata_path(case["fixture"], f"fixture in {case_id}")
        _relative_metadata_path(case["source_path"], f"source_path in {case_id}")
        if case["target_symbol"] is not None and not isinstance(case["target_symbol"], str):
            raise ValueError(f"Invalid target_symbol in {case_id}")
        if not isinstance(case["build_context"], str) or not isinstance(
            case["production_test_context"], str
        ):
            raise ValueError(f"Invalid context fields in {case_id}")
        if not isinstance(case["ground_truth_confidence"], str) or case[
            "ground_truth_confidence"
        ] not in {"high", "medium", "low", "unknown"}:
            raise ValueError(f"Invalid ground-truth confidence in {case_id}")
        if not isinstance(case["split"], str) or case["split"] not in {
            "regression",
            "development",
            "benchmark",
            "holdout",
        }:
            raise ValueError(f"Invalid benchmark split in {case_id}")
        if case["expected_signal"] == "finding" and case["language"] in coverage["languages"]:
            if not case["expected_rule_ids"]:
                raise ValueError(f"Supported positive case {case_id} needs an expected rule ID")
    return value


def validate_outcome_corpora(
    false_positives: object,
    false_negatives: object,
    registry: dict[str, Any],
    cases: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    case_by_id = {case["case_id"]: case for case in cases["cases"]}
    registry_by_id = {entry["id"]: entry for entry in registry["entries"]}
    fp_required = {
        "id",
        "regression_case_id",
        "coverage_id",
        "pattern",
        "detector_rule_ids",
        "why_detector_triggered",
        "why_vulnerability_interpretation_unsupported",
        "evidence_that_disproves_vulnerability_interpretation",
        "expected_behavior",
        "fixture",
        "build_fixture",
        "ground_truth_provenance",
        "ground_truth_confidence",
    }
    fn_required = {
        "id",
        "regression_case_id",
        "coverage_id",
        "vulnerability_class",
        "language",
        "missing_evidence",
        "why_existing_detector_missed",
        "signal_that_would_be_necessary",
        "static_detection_realistically_possible",
        "required_capability",
        "fixture",
        "ground_truth_provenance",
        "ground_truth_confidence",
    }

    def check_top(value: object, version: str) -> dict[str, Any]:
        if not isinstance(value, dict) or set(value) != {"schema_version", "description", "cases"}:
            raise ValueError("Outcome corpus needs schema_version, description, and cases")
        if value["schema_version"] != version:
            raise ValueError(f"Unsupported outcome corpus version: expected {version}")
        if not isinstance(value["description"], str) or not value["description"].strip():
            raise ValueError("Outcome corpus description is required")
        if not isinstance(value["cases"], list) or len(value["cases"]) > MAX_CASES:
            raise ValueError("Outcome corpus case list is invalid or oversized")
        return value

    fp = check_top(false_positives, "security_false_positive_corpus_v1")
    fn = check_top(false_negatives, "security_false_negative_corpus_v1")
    for corpus, required, label in (
        (fp, fp_required, "false-positive"),
        (fn, fn_required, "false-negative"),
    ):
        seen: set[str] = set()
        for item in corpus["cases"]:
            if not isinstance(item, dict) or set(item) != required:
                raise ValueError(f"{label} corpus case has missing or unknown fields")
            identifier = item["id"]
            if not isinstance(identifier, str) or not identifier or identifier in seen:
                raise ValueError(f"{label} corpus IDs must be unique non-empty strings")
            seen.add(identifier)
            regression_id = item["regression_case_id"]
            coverage_id = item["coverage_id"]
            if not isinstance(regression_id, str) or regression_id not in case_by_id:
                raise ValueError(
                    f"{label} corpus references unknown regression case {regression_id}"
                )
            if (
                not isinstance(coverage_id, str)
                or coverage_id not in registry_by_id
                or case_by_id[regression_id]["coverage_id"] != coverage_id
            ):
                raise ValueError(f"{label} corpus coverage ID does not match its regression case")
            _relative_metadata_path(item["fixture"], f"{label} fixture")
            if not isinstance(item["ground_truth_confidence"], str) or item[
                "ground_truth_confidence"
            ] not in {"high", "medium", "low", "unknown"}:
                raise ValueError(f"Invalid {label} ground-truth confidence")
            if (
                not isinstance(item["ground_truth_provenance"], str)
                or not item["ground_truth_provenance"].strip()
            ):
                raise ValueError(f"{label} ground-truth provenance is required")
            for key in required - {
                "id",
                "regression_case_id",
                "coverage_id",
                "detector_rule_ids",
                "evidence_that_disproves_vulnerability_interpretation",
                "missing_evidence",
                "fixture",
                "build_fixture",
                "ground_truth_confidence",
                "ground_truth_provenance",
            }:
                if not isinstance(item[key], str) or not item[key].strip():
                    raise ValueError(f"Invalid {label} corpus field {key}")
            if "build_fixture" in item:
                _relative_metadata_path(item["build_fixture"], "false-positive build fixture")
            for key in (
                "detector_rule_ids",
                "evidence_that_disproves_vulnerability_interpretation",
                "missing_evidence",
            ):
                if key in item and not _is_text_list(item[key], allow_empty=False):
                    raise ValueError(f"Invalid {label} corpus list {key}")
            if "detector_rule_ids" in item:
                if any(
                    rule_id not in registry_by_id[coverage_id]["rule_ids"]
                    for rule_id in item["detector_rule_ids"]
                ):
                    raise ValueError(
                        "False-positive corpus references a rule outside its coverage class"
                    )
                if (
                    case_by_id[regression_id]["expected_vulnerability_interpretation"]
                    != "UNSUPPORTED"
                ):
                    raise ValueError(
                        "False-positive regression case must preserve unsupported interpretation"
                    )
            if (
                label == "false-negative"
                and case_by_id[regression_id]["expected_signal"] != "finding"
            ):
                raise ValueError("False-negative regression case must describe an expected finding")
    return fp, fn


def evaluate_security_coverage(
    registry_value: object,
    cases_value: object,
    fixture_root: Path,
    *,
    false_positives: object | None = None,
    false_negatives: object | None = None,
) -> dict[str, Any]:
    registry = validate_registry(registry_value)
    cases = validate_cases(cases_value, registry)
    fp_corpus: dict[str, Any] = {"cases": []}
    fn_corpus: dict[str, Any] = {"cases": []}
    if false_positives is not None or false_negatives is not None:
        if false_positives is None or false_negatives is None:
            raise ValueError(
                "Both false-positive and false-negative corpora must be supplied together"
            )
        fp_corpus, fn_corpus = validate_outcome_corpora(
            false_positives, false_negatives, registry, cases
        )
    assert_no_path_aliases(fixture_root)
    root = fixture_root.resolve(strict=True)
    registry_by_id = {entry["id"]: entry for entry in registry["entries"]}
    observations: list[dict[str, Any]] = []
    false_positive_case_ids: list[str] = []
    false_negative_case_ids: list[str] = []
    abstentions: list[str] = []
    unsupported_cases: list[str] = []
    not_analyzed_cases: list[str] = []
    partial_cases: list[str] = []

    for case in cases["cases"]:
        supplied = case["fixture"]
        windows_path = PureWindowsPath(supplied)
        posix_path = PurePosixPath(supplied)
        if (
            posix_path.is_absolute()
            or windows_path.is_absolute()
            or windows_path.drive
            or ".." in posix_path.parts
            or ".." in windows_path.parts
        ):
            raise ValueError(f"Unsafe fixture path in {case['case_id']}")
        path, _ = resolve_inside_directory(root, Path(supplied))
        info = path.stat()
        if info.st_size > MAX_FIXTURE_BYTES:
            raise ValueError(f"Fixture too large in {case['case_id']}")
        raw = path.read_bytes()
        if b"\x00" in raw:
            raise ValueError(
                f"Binary fixture cannot be evaluated as native source: {case['case_id']}"
            )
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError(f"Fixture is not UTF-8 in {case['case_id']}") from error
        source = SourceFile(case["source_path"], text)
        coverage = registry_by_id[case["coverage_id"]]
        observed: set[str] = set()
        findings_by_rule: dict[str, int] = {}
        analysis_status = "supported"
        if case["language"] not in coverage["languages"]:
            analysis_status = "unsupported"
        elif coverage["status"] == "NOT_SUPPORTED":
            analysis_status = "unsupported"
        elif coverage["status"] in {"REQUIRES_EXTERNAL_ANALYZER", "REQUIRES_RUNTIME_EVIDENCE"}:
            analysis_status = "not_analyzed"
        for rule_id in coverage["rule_ids"] if analysis_status == "supported" else []:
            rule = _RULE_BY_ID[rule_id]
            if not rule.may_scan(source):
                continue
            findings = list(rule.scan(source))
            if findings:
                observed.add(rule.id)
                findings_by_rule[rule.id] = len(findings)
        expected_rules = set(case["expected_rule_ids"])
        if analysis_status == "unsupported":
            outcome = "unsupported"
            unsupported_cases.append(case["case_id"])
        elif analysis_status == "not_analyzed":
            outcome = "not_analyzed"
            not_analyzed_cases.append(case["case_id"])
        elif case["expected_signal"] == "unknown":
            outcome = "abstained"
            abstentions.append(case["case_id"])
        elif case["expected_signal"] == "finding":
            predicted = bool(expected_rules & observed)
            if predicted:
                outcome = "pass"
            else:
                outcome = "fail"
                false_negative_case_ids.append(case["case_id"])
        elif case["expected_signal"] == "no_finding":
            if observed:
                outcome = "fail"
                false_positive_case_ids.append(case["case_id"])
            else:
                outcome = "pass"

        if coverage["status"] in {"PARTIAL", "EXPERIMENTAL", "REQUIRES_EXTERNAL_ANALYZER"}:
            partial_cases.append(case["case_id"])
        observations.append(
            {
                "case_id": case["case_id"],
                "coverage_id": case["coverage_id"],
                "coverage_status": coverage["status"],
                "maturity_level": coverage["maturity_level"],
                "expected_signal": case["expected_signal"],
                "expected_vulnerability_interpretation": case[
                    "expected_vulnerability_interpretation"
                ],
                "expected_applicability": case["expected_applicability"],
                "detector_rule_versions": {
                    rule_id: coverage["rule_versions"].get(rule_id)
                    for rule_id in coverage["rule_ids"]
                },
                "observed_signal": (
                    ("finding" if observed else "no_finding")
                    if analysis_status == "supported"
                    else analysis_status
                ),
                "expected_rule_ids": sorted(expected_rules),
                "observed_rule_ids": sorted(observed),
                "findings_by_rule": findings_by_rule,
                "outcome": outcome,
                "ground_truth_provenance": case["ground_truth_provenance"],
                "ground_truth_confidence": case["ground_truth_confidence"],
                "limitations": [
                    "Controlled source fixture evaluated against native deterministic rules only.",
                    "A finding is a static signal and does not establish exploitability or deployment.",
                ],
            }
        )

    classes: list[dict[str, Any]] = []
    by_class: dict[str, list[dict[str, Any]]] = {}
    for observation in observations:
        by_class.setdefault(observation["coverage_id"], []).append(observation)
    for entry in registry["entries"]:
        class_cases = by_class.get(entry["id"], [])
        classes.append(
            {
                "coverage_id": entry["id"],
                "status": entry["status"],
                "maturity_level": entry["maturity_level"],
                "case_count": len(class_cases),
                "passed": sum(item["outcome"] == "pass" for item in class_cases),
                "failed": sum(item["outcome"] == "fail" for item in class_cases),
                "abstained": sum(item["outcome"] == "abstained" for item in class_cases),
            }
        )
    failed = sum(item["outcome"] == "fail" for item in observations)
    return {
        "schema_version": REPORT_SCHEMA,
        "tool": {"name": "FUSE security coverage evaluator", "version": __version__},
        "registry_schema": registry["schema_version"],
        "dataset_id": cases["dataset_id"],
        "dataset_sha256": hashlib.sha256(
            json.dumps(cases, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "registry_sha256": hashlib.sha256(
            json.dumps(registry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "rule_versions": {
            rule_id: _RULE_BY_ID[rule_id].version
            for rule_id in sorted(
                {rule_id for entry in registry["entries"] for rule_id in entry["rule_ids"]}
            )
        },
        "evaluation_scope": "native deterministic rules over bounded controlled source fixtures only",
        "curated_false_positive_case_ids": [item["id"] for item in fp_corpus["cases"]],
        "curated_false_negative_case_ids": [item["id"] for item in fn_corpus["cases"]],
        "comparison": {
            "status": "baseline_unavailable",
            "comparable": False,
            "interpretation": "No previous coverage snapshot was supplied; coverage changes are unknown.",
        },
        "interpretation": (
            "Architecture and controlled fixture telemetry. It does not measure field accuracy, "
            "precision, recall, exploitability, or comprehensive repository coverage."
        ),
        "summary": {
            "case_count": len(observations),
            "passed": sum(item["outcome"] == "pass" for item in observations),
            "failed": failed,
            "false_positives": len(false_positive_case_ids),
            "false_negatives": len(false_negative_case_ids),
            "abstentions": len(abstentions),
            "unsupported_cases": len(unsupported_cases),
            "not_analyzed_cases": len(not_analyzed_cases),
            "partial_cases": len(partial_cases),
        },
        "false_positive_case_ids": false_positive_case_ids,
        "false_negative_case_ids": false_negative_case_ids,
        "abstained_case_ids": abstentions,
        "unsupported_case_ids": unsupported_cases,
        "not_analyzed_case_ids": not_analyzed_cases,
        "partial_case_ids": partial_cases,
        "classes": classes,
        "cases": observations,
    }


def render_coverage_matrix(registry_value: object) -> str:
    registry = validate_registry(registry_value)
    lines = [
        "# Vulnerability coverage matrix",
        "",
        "Generated from `benchmarks/security-coverage/registry.json` by `scripts/evaluate_security_coverage.py`.",
        "Status and maturity describe evidence implemented in FUSE; they are not accuracy guarantees.",
        "",
        "| Vulnerability class | CWE | Status | Maturity | Analyzer and rule IDs | Languages | Benchmark cases |",
        "| --- | --- | --- | ---: | --- | --- | --- |",
    ]
    for entry in registry["entries"]:
        cwes = ", ".join(entry["cwe_ids"]) or "Not mapped"
        rules = ", ".join(entry["rule_ids"]) or entry["analyzer"]
        languages = ", ".join(entry["languages"]) or "Not supported"
        cases = ", ".join(entry["benchmark_cases"]) or "No controlled case"
        cells = [
            entry["name"],
            cwes,
            entry["status"],
            str(entry["maturity_level"]),
            rules,
            languages,
            cases,
        ]
        lines.append("| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |")
    lines.extend(
        [
            "",
            "Detector maturity: 0 none; 1 syntactic signal; 2 context-aware signal; 3 semantic evidence; 4 build or reachability correlation; 5 validated across independent corpus.",
            "",
            "Optional analyzer absence, partial analysis, unsupported input, and no finding remain distinct states.",
            "",
            "Parser coverage is reported separately from vulnerability findings. Current shared per-file outcomes cover selected Python AST rules, ESP-IDF YAML lock analysis, RTL analysis, and explicit KiCad XML netlists. C/C++ Clang observations retain their own analyzer status; Dockerfile and GitHub Actions checks are bounded line recognizers, not full parsers. See [parser resilience](parser-resilience.md) for the supported and strict-only boundaries.",
            "",
        ]
    )
    return "\n".join(lines)


def render_coverage_dashboard(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# FUSE security coverage evaluation",
        "",
        f"Dataset: `{report['dataset_id']}`; FUSE `{report['tool']['version']}`.",
        "Synthetic and controlled fixtures only. This is engineering telemetry, not a field-accuracy claim.",
        "",
        "| Cases | Pass | Fail | False positive | False negative | Abstain | Unsupported | Not analyzed | Partial |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        "| {case_count} | {passed} | {failed} | {false_positives} | {false_negatives} | {abstentions} | {unsupported_cases} | {not_analyzed_cases} | {partial_cases} |".format(
            **summary
        ),
        "",
        "| Class | Status | Maturity | Cases | Pass | Fail | Abstain |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in report["classes"]:
        lines.append(
            f"| {item['coverage_id']} | {item['status']} | {item['maturity_level']} | {item['case_count']} | {item['passed']} | {item['failed']} | {item['abstained']} |"
        )
    comparison = report.get("comparison")
    lines.extend(["", "## Coverage changes"])
    if not isinstance(comparison, dict) or comparison.get("status") != "compared":
        lines.append("No previous coverage snapshot was supplied; changes remain unknown.")
    else:
        lines.append(
            "Comparison is "
            + (
                "comparable."
                if comparison.get("comparable") is True
                else "limited because registry or dataset provenance changed."
            )
        )
        lines.extend(
            [
                f"New classes: {', '.join(comparison['new_coverage_classes']) or 'none'}.",
                f"Removed classes: {', '.join(comparison['removed_coverage_classes']) or 'none'}.",
                f"Newly supported classes: {', '.join(comparison['newly_supported']) or 'none'}.",
                f"Newly supported cases: {', '.join(comparison['newly_supported_case_ids']) or 'none'}.",
                f"Regression cases: {', '.join(comparison['regression_case_ids']) or 'none'}.",
                f"Rule-version changes: {', '.join(item['rule_id'] for item in comparison['rule_version_changes']) or 'none'}.",
            ]
        )
        if comparison.get("case_applicability_changes"):
            lines.append(f"Applicability changes: {len(comparison['case_applicability_changes'])}.")
        lines.append(comparison["interpretation"])
    lines.extend(
        [
            "",
            f"Curated false-positive interpretation controls: {len(report.get('curated_false_positive_case_ids', []))}.",
            f"Known false-negative or unsupported-gap cases: {len(report.get('curated_false_negative_case_ids', []))}.",
            "",
            "A missing native signal for an unsupported language is reported as unsupported, not as a clean result.",
        ]
    )
    lines.extend(
        [
            "",
            report["interpretation"],
            "",
            "## Tiered research evaluation",
            "",
            "Controlled synthetic, internal regression, historical real-world, and live public repository results are kept separate in the [tiered evaluation dashboard](evaluation-program-dashboard.md).",
            "",
        ]
    )
    return "\n".join(lines)


def compare_coverage_reports(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    before_classes = {item["coverage_id"]: item for item in previous.get("classes", [])}
    after_classes = {item["coverage_id"]: item for item in current.get("classes", [])}
    status_changes = [
        {
            "coverage_id": key,
            "from": before_classes[key]["status"],
            "to": after_classes[key]["status"],
        }
        for key in sorted(before_classes.keys() & after_classes.keys())
        if before_classes[key]["status"] != after_classes[key]["status"]
    ]
    maturity_changes = [
        {
            "coverage_id": key,
            "from": before_classes[key]["maturity_level"],
            "to": after_classes[key]["maturity_level"],
        }
        for key in sorted(before_classes.keys() & after_classes.keys())
        if before_classes[key]["maturity_level"] != after_classes[key]["maturity_level"]
    ]
    previous_cases = {item["case_id"]: item for item in previous.get("cases", [])}
    current_cases = {item["case_id"]: item for item in current.get("cases", [])}
    regressions = [
        case_id
        for case_id in sorted(previous_cases.keys() & current_cases.keys())
        if previous_cases[case_id]["outcome"] == "pass"
        and current_cases[case_id]["outcome"] == "fail"
    ]
    previous_rules = previous.get("rule_versions", {})
    current_rules = current.get("rule_versions", {})
    if not isinstance(previous_rules, dict):
        previous_rules = {}
    if not isinstance(current_rules, dict):
        current_rules = {}
    newly_supported_case_ids = [
        case_id
        for case_id in sorted(previous_cases.keys() & current_cases.keys())
        if previous_cases[case_id]["outcome"] != "pass"
        and current_cases[case_id]["outcome"] == "pass"
    ]
    case_applicability_changes = [
        {
            "case_id": case_id,
            "from": previous_cases[case_id].get("expected_applicability"),
            "to": current_cases[case_id].get("expected_applicability"),
        }
        for case_id in sorted(previous_cases.keys() & current_cases.keys())
        if previous_cases[case_id].get("expected_applicability")
        != current_cases[case_id].get("expected_applicability")
    ]
    comparable_dataset = previous.get("dataset_sha256") == current.get("dataset_sha256")
    comparable_registry = previous.get("registry_sha256") == current.get("registry_sha256")
    return {
        "status": "compared",
        "comparable": comparable_dataset and comparable_registry,
        "previous_tool": previous.get("tool"),
        "current_tool": current.get("tool"),
        "new_coverage_classes": sorted(after_classes.keys() - before_classes.keys()),
        "removed_coverage_classes": sorted(before_classes.keys() - after_classes.keys()),
        "status_changes": status_changes,
        "maturity_changes": maturity_changes,
        "newly_supported": sorted(
            [
                key
                for key in after_classes.keys() - before_classes.keys()
                if after_classes[key]["status"] == "SUPPORTED"
            ]
            + [item["coverage_id"] for item in status_changes if item["to"] == "SUPPORTED"]
        ),
        "newly_supported_case_ids": newly_supported_case_ids,
        "case_applicability_changes": case_applicability_changes,
        "rule_version_changes": [
            {"rule_id": key, "from": previous_rules.get(key), "to": current_rules.get(key)}
            for key in sorted(previous_rules.keys() | current_rules.keys())
            if previous_rules.get(key) != current_rules.get(key)
        ],
        "comparable_dataset": comparable_dataset,
        "comparable_registry": comparable_registry,
        "regression_case_ids": regressions,
        "case_result_changes": [
            {
                "case_id": case_id,
                "from": previous_cases[case_id]["outcome"],
                "to": current_cases[case_id]["outcome"],
            }
            for case_id in sorted(previous_cases.keys() & current_cases.keys())
            if previous_cases[case_id]["outcome"] != current_cases[case_id]["outcome"]
        ],
        "interpretation": "Snapshot comparison is meaningful only with comparable fixture, configuration, and analyzer provenance. Dataset or registry changes are reported and may invalidate direct comparisons.",
    }


def adjudication_to_case(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"schema_version", "case", "adjudication"}:
        raise ValueError("Adjudication needs schema_version, case, and adjudication")
    if value["schema_version"] != "security_adjudication_v1":
        raise ValueError("Unsupported adjudication schema")
    adjudication = value["adjudication"]
    case = value["case"]
    if not isinstance(adjudication, dict) or set(adjudication) != {
        "status",
        "disposition",
        "reviewer",
        "reviewed_at",
        "rationale",
        "evidence",
        "ground_truth_confidence",
    }:
        raise ValueError("Adjudication record has missing or unknown fields")
    if (
        adjudication["status"] != "ADJUDICATED"
        or not isinstance(adjudication["disposition"], str)
        or adjudication["disposition"] not in ADJUDICATIONS
    ):
        raise ValueError("Only completed human adjudications can become regression cases")
    if not isinstance(case, dict) or set(case) != CASE_FIELDS:
        raise ValueError("Adjudicated case must use the complete benchmark case format")
    if not isinstance(case["case_id"], str) or not case["case_id"].strip():
        raise ValueError("Adjudicated case ID is required")
    if not _is_text_list(case["expected_evidence"], allow_empty=False):
        raise ValueError("Adjudicated case must include existing expected evidence")
    for key in ("reviewer", "reviewed_at", "rationale"):
        if not isinstance(adjudication[key], str) or not adjudication[key].strip():
            raise ValueError(f"Adjudication {key} is required")
    try:
        datetime.fromisoformat(adjudication["reviewed_at"].replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("Adjudication reviewed_at must be an ISO-8601 timestamp") from error
    if not _is_text_list(adjudication["evidence"], allow_empty=False):
        raise ValueError("Adjudication evidence is required")
    if not isinstance(adjudication["ground_truth_confidence"], str) or adjudication[
        "ground_truth_confidence"
    ] not in {"high", "medium", "low", "unknown"}:
        raise ValueError("Invalid adjudicated ground-truth confidence")
    disposition = adjudication["disposition"]
    expected_signal = {
        "TRUE_POSITIVE": "finding",
        "FALSE_POSITIVE": "no_finding",
        "EXPECTED_SIGNAL_NOT_VULNERABILITY": "finding",
        "INSUFFICIENT_EVIDENCE": "unknown",
        "FALSE_NEGATIVE": "finding",
        "OUT_OF_SCOPE": "unknown",
    }[disposition]
    interpretation = {
        "TRUE_POSITIVE": "SUPPORTED",
        "FALSE_POSITIVE": "UNSUPPORTED",
        "EXPECTED_SIGNAL_NOT_VULNERABILITY": "UNSUPPORTED",
        "INSUFFICIENT_EVIDENCE": "UNKNOWN",
        "FALSE_NEGATIVE": "SUPPORTED",
        "OUT_OF_SCOPE": "UNKNOWN",
    }[disposition]
    normalized_case = {
        **case,
        "case_id": f"{case['case_id']}_adjudicated",
        "expected_signal": expected_signal,
        "expected_vulnerability_interpretation": interpretation,
        "expected_evidence": list(
            dict.fromkeys([*case["expected_evidence"], *adjudication["evidence"]])
        ),
        "ground_truth_provenance": "human_adjudicated",
        "ground_truth_confidence": adjudication["ground_truth_confidence"],
        "split": "regression",
    }
    registry_update: dict[str, Any] = {
        "coverage_id": case["coverage_id"],
        "append_benchmark_case": normalized_case["case_id"],
    }
    if expected_signal == "finding":
        registry_update["append_positive_fixture"] = case["fixture"]
    elif expected_signal == "no_finding":
        registry_update["append_negative_fixture"] = case["fixture"]
    return {
        "schema_version": "security_adjudication_conversion_v1",
        "case": normalized_case,
        "adjudication": dict(adjudication),
        "registry_update": registry_update,
        "production_rules_modified": False,
    }
