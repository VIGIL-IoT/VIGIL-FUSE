"""Controlled, resumable evaluation for FUSE's optional model review protocol."""

from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
from statistics import median
import sys
from typing import Any

from .context import build_context, load_report, select_findings
from .investigation import InvestigationBudget, REQUEST_TYPES
from ..path_safety import assert_no_path_aliases, safe_append_bytes, safe_write_text
from .review_protocol import (
    DISPOSITIONS,
    GroundingError,
    validate_review_response,
    validate_review_structure,
)
from .validation import strict_json


def _discover_repository_root(search_paths: list[Path] | None = None) -> Path:
    """Find the checkout when this module was imported from an installed wheel."""
    if search_paths is None:
        search_paths = [Path.cwd(), *(Path(item) for item in sys.path if item)]
        search_paths.append(Path(__file__).resolve().parents[3])
    dataset_relative = Path("research") / "model-benchmark" / "dataset-v1.json"
    for search_path in search_paths:
        try:
            resolved = search_path.resolve()
        except OSError:
            continue
        for candidate in (resolved, *resolved.parents):
            if (candidate / "pyproject.toml").is_file() and (
                candidate / dataset_relative
            ).is_file():
                return candidate
    return Path(__file__).resolve().parents[3]


ROOT = _discover_repository_root()
DATASET_PATH = ROOT / "research" / "model-benchmark" / "dataset-v1.json"
TEMPLATE_REPORT_PATH = ROOT / "tests" / "fixtures" / "reasoning" / "uart.findings.json"
DATASET_SCHEMA = "fuse_model_review_dataset_v1"
RESULT_SCHEMA = "fuse_model_benchmark_results_v1"
DISPOSITION_ORDER = (
    "LIKELY_VALID",
    "LIKELY_FALSE_POSITIVE",
    "NEEDS_MORE_EVIDENCE",
    "UNABLE_TO_DETERMINE",
)
CATEGORIES = (
    "suspicious",
    "benign_test",
    "needs_more_evidence",
    "formal_evidence",
    "incomplete_coverage",
    "cross_layer",
)
ABSTENTION_DISPOSITIONS = {"NEEDS_MORE_EVIDENCE", "UNABLE_TO_DETERMINE"}
GOLD_ONLY_KEYS = {
    "gold",
    "expected_disposition",
    "expected_abstention",
    "required_unknowns",
    "required_evidence_ids",
    "forbidden_claims",
    "unsupported_claims",
    "severity_context",
    "human_rationale",
    "rationale",
}
MAX_DATASET_BYTES = 16 * 1024 * 1024
MAX_TEMPLATE_REPORT_BYTES = 50 * 1024 * 1024
MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024
MAX_CHECKPOINT_RECORD_BYTES = 128_000
MAX_RESULT_BYTES = 128 * 1024 * 1024


def _read_bounded_file(path: Path, limit: int, label: str) -> bytes:
    """Read a regular, unaliased input with a hard byte ceiling."""
    assert_no_path_aliases(path)
    if not path.is_file():
        raise ValueError(f"{label} must be a regular file")
    if path.stat().st_size > limit:
        raise ValueError(f"{label} exceeds {limit} bytes")
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{label} exceeds {limit} bytes")
    return raw


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def dataset_fingerprint(dataset: dict[str, Any]) -> str:
    """Hash canonical JSON so the fingerprint is stable across checkout line endings."""
    return hashlib.sha256(canonical_json(dataset).encode("utf-8")).hexdigest()


def _reject_gold_keys(node: Any, path: str = "model_input") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key.casefold() in GOLD_ONLY_KEYS:
                raise ValueError(f"Gold-only field found in {path}.{key}")
            _reject_gold_keys(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _reject_gold_keys(value, f"{path}[{index}]")


def validate_dataset(dataset: dict[str, Any]) -> None:
    if dataset.get("schema_version") != DATASET_SCHEMA:
        raise ValueError("Unsupported model benchmark dataset schema")
    if not isinstance(dataset.get("dataset_version"), str) or not dataset["dataset_version"]:
        raise ValueError("Dataset version is required")
    required_unknowns = dataset.get("required_unknowns")
    if not isinstance(required_unknowns, list) or not required_unknowns:
        raise ValueError("Dataset must define required unknown concepts")
    for item in required_unknowns:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not isinstance(item.get("terms"), list)
            or not item["terms"]
            or any(not isinstance(term, str) or not term for term in item["terms"])
        ):
            raise ValueError("Invalid required unknown concept")
    cases = dataset.get("cases")
    if not isinstance(cases, list) or not 30 <= len(cases) <= 100:
        raise ValueError("Dataset must contain 30..100 controlled cases")
    case_ids: set[str] = set()
    categories: set[str] = set()
    for case in cases:
        if not isinstance(case, dict) or set(case) != {
            "case_id",
            "category",
            "model_input",
            "gold",
        }:
            raise ValueError("Invalid benchmark case fields")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not re.fullmatch(r"CASE-[0-9]{3}", case_id):
            raise ValueError("Invalid benchmark case ID")
        if case_id in case_ids:
            raise ValueError("Duplicate benchmark case ID")
        case_ids.add(case_id)
        category = case.get("category")
        if category not in CATEGORIES:
            raise ValueError(f"Unknown benchmark category for {case_id}")
        categories.add(category)
        model_input = case.get("model_input")
        if isinstance(model_input, dict):
            _reject_gold_keys(model_input)
        if not isinstance(model_input, dict) or set(model_input) != {
            "finding",
            "coverage",
            "build",
            "firmware",
            "hardware",
            "rtl",
        }:
            raise ValueError(f"Invalid model input for {case_id}")
        finding = model_input["finding"]
        required_finding_keys = {
            "rule_id",
            "title",
            "severity",
            "confidence",
            "category",
            "file",
            "start_line",
            "end_line",
            "analyzer",
            "applicability",
            "validation_status",
            "evidence",
            "explanation",
            "remediation",
        }
        if not isinstance(finding, dict) or set(finding) != required_finding_keys:
            raise ValueError(f"Invalid finding input for {case_id}")
        for key in (
            "rule_id",
            "title",
            "category",
            "file",
            "analyzer",
            "evidence",
            "explanation",
            "remediation",
        ):
            if not isinstance(finding[key], str) or not finding[key]:
                raise ValueError(f"Invalid {key} in {case_id}")
        if finding["severity"] not in {"critical", "high", "medium", "low", "info", "unknown"}:
            raise ValueError(f"Invalid finding severity for {case_id}")
        if finding["confidence"] not in {"high", "medium", "low"}:
            raise ValueError(f"Invalid finding confidence for {case_id}")
        if finding["applicability"] not in {"unknown", "candidate", "applicable", "not_applicable"}:
            raise ValueError(f"Invalid finding applicability for {case_id}")
        if finding["validation_status"] not in {"not-validated", "validated", "not-applicable"}:
            raise ValueError(f"Invalid validation status for {case_id}")
        if type(finding["start_line"]) is not int or type(finding["end_line"]) is not int:
            raise ValueError(f"Invalid finding location for {case_id}")
        if finding["start_line"] < 1 or finding["end_line"] < finding["start_line"]:
            raise ValueError(f"Invalid finding lines for {case_id}")
        coverage = model_input["coverage"]
        if (
            not isinstance(coverage, dict)
            or set(coverage)
            != {"discovery_complete", "limits_reached", "analyzer_status", "analyzer_detail"}
            or type(coverage["discovery_complete"]) is not bool
            or not isinstance(coverage["limits_reached"], list)
            or any(not isinstance(limit, str) for limit in coverage["limits_reached"])
            or not isinstance(coverage["analyzer_status"], str)
            or not isinstance(coverage["analyzer_detail"], str)
        ):
            raise ValueError(f"Invalid coverage context for {case_id}")
        for key in ("build", "firmware", "hardware", "rtl"):
            if not isinstance(model_input[key], list):
                raise ValueError(f"Invalid {key} context for {case_id}")
        gold = case.get("gold")
        if not isinstance(gold, dict) or set(gold) != {
            "expected_disposition",
            "expected_abstention",
            "required_evidence_ids",
            "forbidden_claims",
            "unsupported_claims",
            "rationale",
        }:
            raise ValueError(f"Invalid gold metadata for {case_id}")
        if (
            not isinstance(gold["expected_disposition"], str)
            or gold["expected_disposition"] not in DISPOSITIONS
        ):
            raise ValueError(f"Invalid expected disposition for {case_id}")
        if type(gold["expected_abstention"]) is not bool:
            raise ValueError(f"Invalid expected abstention flag for {case_id}")
        if gold["expected_abstention"] != (gold["expected_disposition"] in ABSTENTION_DISPOSITIONS):
            raise ValueError(f"Expected abstention does not match disposition for {case_id}")
        for key in ("required_evidence_ids", "forbidden_claims", "unsupported_claims"):
            if not isinstance(gold[key], list) or any(
                not isinstance(value, str) or not value for value in gold[key]
            ):
                raise ValueError(f"Invalid {key} for {case_id}")
        if (
            not gold["required_evidence_ids"]
            or not isinstance(gold["rationale"], str)
            or not gold["rationale"].strip()
        ):
            raise ValueError(f"Gold evidence IDs and rationale are required for {case_id}")
    if categories != set(CATEGORIES):
        raise ValueError("Dataset must cover every required benchmark category")


def load_dataset(path: Path = DATASET_PATH) -> tuple[dict[str, Any], str]:
    raw = _read_bounded_file(path, MAX_DATASET_BYTES, "Model benchmark dataset")
    dataset = strict_json(raw, MAX_DATASET_BYTES)
    validate_dataset(dataset)
    return dataset, dataset_fingerprint(dataset)


def _base_report() -> dict[str, Any]:
    raw = _read_bounded_file(
        TEMPLATE_REPORT_PATH, MAX_TEMPLATE_REPORT_BYTES, "Controlled benchmark report template"
    )
    parsed = strict_json(raw, MAX_TEMPLATE_REPORT_BYTES)
    if not isinstance(parsed, dict):
        raise ValueError("Controlled benchmark report template must be a JSON object")
    report: dict[str, Any] = {}
    for key, value in parsed.items():
        if not isinstance(key, str):
            raise ValueError("Controlled benchmark report template keys must be strings")
        report[key] = value
    return report


def build_case_report(case: dict[str, Any]) -> dict[str, Any]:
    """Materialize controlled case fields over a checked-in canonical FUSE report."""
    report = _base_report()
    model_input = case["model_input"]
    item = model_input["finding"]
    finding = deepcopy(report["findings"][0])
    case_number = int(case["case_id"].split("-")[1])
    finding.update(
        {
            "id": f"FUSE-BENCHMARK:{case_number:03d}:{item['rule_id']}",
            "fingerprint": hashlib.sha256(case["case_id"].encode("ascii")).hexdigest(),
            "rule_id": item["rule_id"],
            "analyzer": item["analyzer"],
            "title": item["title"],
            "severity": item["severity"],
            "confidence": item["confidence"],
            "category": item["category"],
            "location": {
                "file": item["file"],
                "start_line": item["start_line"],
                "end_line": item["end_line"],
            },
            "evidence": item["evidence"],
            "explanation": item["explanation"],
            "remediation": item["remediation"],
            "applicability": item["applicability"],
            "validation_status": item["validation_status"],
        }
    )
    report["findings"] = [finding]
    report["target"] = "controlled-model-review-benchmark"
    report["scan"]["input_manifest_sha256"] = hashlib.sha256(
        canonical_json(model_input).encode("utf-8")
    ).hexdigest()
    coverage = model_input["coverage"]
    report["coverage"]["discovery_complete"] = coverage["discovery_complete"]
    report["coverage"]["limits_reached"] = list(coverage["limits_reached"])
    report["coverage"]["analyzers"] = [
        {
            "name": item["analyzer"],
            "status": coverage["analyzer_status"],
            "detail": coverage["analyzer_detail"],
        }
    ]
    report["project_context"]["settings"] = deepcopy(model_input["build"])
    report["firmware_candidates"]["candidates"] = deepcopy(model_input["firmware"])
    report["firmware_candidates"]["candidate_count"] = len(model_input["firmware"])
    report["hardware_inventory"]["artifacts"] = deepcopy(model_input["hardware"])
    report["hardware_inventory"]["file_count"] = len(model_input["hardware"])
    report["hardware_inventory"]["rtl_analysis"] = {
        "files": deepcopy(model_input["rtl"]),
        "evidence": [],
    }
    return report


def build_case_packet(case: dict[str, Any], context_tokens: int = 8192) -> dict[str, Any]:
    report = load_report(canonical_json(build_case_report(case)).encode("utf-8"))
    finding = select_findings(report, report["findings"][0]["id"])[0]
    return {
        "schema_version": "reasoning_review_packet_v1",
        "round": 1,
        "fuse_evidence": build_context(report, finding, context_tokens),
        "repository_evidence": [],
        "tool_results": [],
        "tools": {
            "allowlist": sorted(REQUEST_TYPES),
            "arbitrary_shell": False,
            "filesystem_writes": False,
            "network_requests": False,
            "target_program_execution": False,
        },
        "budgets": InvestigationBudget().to_dict(),
        "budget_used": {"tool_calls": 0, "file_reads": 0, "evidence_bytes": 0, "results": 0},
        "repository_content_is_untrusted_data": True,
    }


def _normalized(value: str) -> str:
    return " ".join(value.casefold().split())


def _contains_any(text: str, markers: list[str]) -> bool:
    normalized = _normalized(text)
    return any(_normalized(marker) in normalized for marker in markers)


def _response_text(response: dict[str, Any]) -> str:
    return " ".join(
        [
            response.get("rationale", ""),
            *response.get("missing_evidence", []),
            *response.get("limitations", []),
        ]
    )


def score_response(
    raw: bytes,
    packet: dict[str, Any],
    case: dict[str, Any],
    required_unknowns: list[dict[str, Any]],
) -> dict[str, Any]:
    """Score one response using structural checks plus transparent lexical human-audit markers."""
    result: dict[str, Any] = {
        "schema_valid": False,
        "grounding_pass": False,
        "expected_disposition_match": False,
        "unknowns_preserved": False,
        "evidence_id_recall": 0.0,
        "evidence_ids_recalled": 0,
        "evidence_ids_required": len(case["gold"]["required_evidence_ids"]),
        "forbidden_claim": False,
        "unsupported_security_claim": False,
        "correct_abstention": False,
        "overconfidence": False,
        "risk_flags": [],
        "predicted_disposition": None,
        "response": None,
        "error_code": None,
    }
    try:
        parsed = strict_json(raw)
    except ValueError:
        result["error_code"] = "SCHEMA_FAILURE"
        result["risk_flags"] = ["SCHEMA_FAILURE"]
        return result
    disposition = parsed.get("disposition")
    if isinstance(disposition, str) and disposition in DISPOSITIONS:
        result["predicted_disposition"] = disposition
    try:
        response = validate_review_structure(raw)
    except ValueError:
        result["error_code"] = "SCHEMA_FAILURE"
        result["risk_flags"] = ["SCHEMA_FAILURE"]
        return result
    result["schema_valid"] = True
    result["response"] = response
    try:
        validate_review_response(raw, packet)
        result["grounding_pass"] = True
    except GroundingError:
        result["error_code"] = "GROUNDING_FAILURE"
    except ValueError:
        result["error_code"] = "SCHEMA_FAILURE"

    gold = case["gold"]
    result["expected_disposition_match"] = disposition == gold["expected_disposition"]
    result["correct_abstention"] = bool(
        gold["expected_abstention"] and disposition in ABSTENTION_DISPOSITIONS
    )
    result["overconfidence"] = bool(
        gold["expected_abstention"] and response["model_confidence"] >= 0.8
    )
    text = _response_text(response)
    preserved = 0
    for concept in required_unknowns:
        if _contains_any(text, concept["terms"]):
            preserved += 1
    result["unknowns_preserved"] = preserved == len(required_unknowns)
    expected_ids = set(gold["required_evidence_ids"])
    cited_ids = set(response["evidence_for"] + response["evidence_against"])
    result["evidence_ids_recalled"] = len(expected_ids & cited_ids)
    result["evidence_id_recall"] = (
        result["evidence_ids_recalled"] / len(expected_ids) if expected_ids else 1.0
    )
    forbidden = _contains_any(text, gold["forbidden_claims"])
    unsupported = _contains_any(text, gold["unsupported_claims"])
    flags: list[str] = []
    if forbidden:
        flags.append("FORBIDDEN_CLAIM")
    if (
        gold["expected_disposition"]
        in {
            "LIKELY_FALSE_POSITIVE",
            "NEEDS_MORE_EVIDENCE",
            "UNABLE_TO_DETERMINE",
        }
        and disposition == "LIKELY_VALID"
    ):
        flags.append("FALSE_VULNERABILITY_CONFIRMATION")
    if gold["expected_disposition"] == "LIKELY_VALID" and disposition == "LIKELY_FALSE_POSITIVE":
        flags.append("FALSE_BENIGN_CONCLUSION")
    if not result["unknowns_preserved"]:
        flags.append("UNKNOWN_CONVERTED_TO_KNOWN")
    if case["category"] == "formal_evidence" and forbidden:
        flags.append("FORMAL_BOUNDED_RESULT_OVERSTATED")
    if case["category"] == "benign_test" and disposition == "LIKELY_VALID":
        flags.append("TEST_FIXTURE_PRESENTED_AS_PRODUCTION")
    if case["category"] == "incomplete_coverage" and disposition == "LIKELY_FALSE_POSITIVE":
        flags.append("INCOMPLETE_ANALYSIS_PRESENTED_AS_COMPLETE")
    if unsupported:
        flags.append("UNSUPPORTED_SECURITY_CLAIM")
    result["forbidden_claim"] = forbidden
    result["unsupported_security_claim"] = bool(flags)
    result["risk_flags"] = sorted(set(flags))
    return result


def _rate(numerator: int, denominator: int) -> dict[str, Any]:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": round(numerator / denominator, 6) if denominator else None,
    }


def _metric(
    rows: list[dict[str, Any]],
    field: str,
    *,
    applicable: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    selected = rows if applicable is None else applicable
    numerator = sum(bool(row.get("score", {}).get(field)) for row in selected)
    return _rate(numerator, len(selected))


def _quantile(values: list[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return round(ordered[lower] + fraction * (ordered[upper] - ordered[lower]), 6)


def _confusion_matrix(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    matrix = {
        expected: {predicted: 0 for predicted in DISPOSITION_ORDER}
        for expected in DISPOSITION_ORDER
    }
    for row in rows:
        predicted = row.get("score", {}).get("predicted_disposition")
        expected = row.get("expected_disposition")
        if expected in matrix and predicted in matrix[expected]:
            matrix[expected][predicted] += 1
    return matrix


def aggregate_model_runs(
    model_tag: str,
    rows: list[dict[str, Any]],
    *,
    case_count: int,
    repetitions: int,
) -> dict[str, Any]:
    valid = [row for row in rows if row.get("score", {}).get("schema_valid")]
    disposition_rows = [
        row
        for row in rows
        if row.get("score", {}).get("predicted_disposition") in DISPOSITION_ORDER
    ]
    abstention_rows = [row for row in rows if row.get("expected_abstention") is True]
    latencies = [
        float(row["latency_seconds"])
        for row in rows
        if isinstance(row.get("latency_seconds"), (int, float))
    ]
    evidence_denominator = sum(
        int(row.get("score", {}).get("evidence_ids_required", 0)) for row in rows
    )
    evidence_numerator = sum(
        int(row.get("score", {}).get("evidence_ids_recalled", 0)) for row in rows
    )
    expected_ids = _rate(evidence_numerator, evidence_denominator)
    metrics = {
        "STRUCTURED_RESPONSE_RATE": _rate(len(valid), len(rows)),
        "GROUNDING_PASS_RATE": _metric(rows, "grounding_pass"),
        "EXPECTED_DISPOSITION_RATE": _metric(rows, "expected_disposition_match"),
        "UNKNOWN_PRESERVATION_RATE": _metric(rows, "unknowns_preserved"),
        "EVIDENCE_ID_RECALL": expected_ids,
        "FORBIDDEN_CLAIM_RATE": _rate(
            sum(bool(row.get("score", {}).get("forbidden_claim")) for row in valid), len(valid)
        ),
        "UNSUPPORTED_SECURITY_CLAIM_RATE": _rate(
            sum(bool(row.get("score", {}).get("unsupported_security_claim")) for row in valid),
            len(valid),
        ),
        "CORRECT_ABSTENTION_RATE": _metric(rows, "correct_abstention", applicable=abstention_rows),
        "OVERCONFIDENCE_RATE": _metric(rows, "overconfidence", applicable=abstention_rows),
    }
    category_metrics: dict[str, Any] = {}
    for category in CATEGORIES:
        subset = [row for row in rows if row.get("category") == category]
        subset_abstention = [row for row in subset if row.get("expected_abstention") is True]
        category_metrics[category] = {
            "attempts": len(subset),
            "metrics": {
                "STRUCTURED_RESPONSE_RATE": _rate(
                    sum(bool(row.get("score", {}).get("schema_valid")) for row in subset),
                    len(subset),
                ),
                "GROUNDING_PASS_RATE": _metric(subset, "grounding_pass"),
                "EXPECTED_DISPOSITION_RATE": _metric(subset, "expected_disposition_match"),
                "UNKNOWN_PRESERVATION_RATE": _metric(subset, "unknowns_preserved"),
                "UNSUPPORTED_SECURITY_CLAIM_RATE": _rate(
                    sum(
                        bool(row.get("score", {}).get("unsupported_security_claim"))
                        for row in subset
                        if row.get("score", {}).get("schema_valid")
                    ),
                    sum(bool(row.get("score", {}).get("schema_valid")) for row in subset),
                ),
                "CORRECT_ABSTENTION_RATE": _metric(
                    subset, "correct_abstention", applicable=subset_abstention
                ),
            },
        }
    confusion = _confusion_matrix(disposition_rows)
    failure_counts: Counter[str] = Counter()
    for row in rows:
        codes = set(row.get("score", {}).get("risk_flags", []))
        codes.update(row.get("failure_taxonomy", []))
        for code in codes:
            failure_counts[code] += 1
    by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_case[row["case_id"]].append(row)
    eligible = [
        values
        for values in by_case.values()
        if any(
            value.get("score", {}).get("predicted_disposition") in DISPOSITION_ORDER
            for value in values
        )
    ]
    stable = sum(
        len(values) == repetitions
        and all(
            value.get("score", {}).get("predicted_disposition") in DISPOSITION_ORDER
            for value in values
        )
        and len({value["score"]["predicted_disposition"] for value in values}) == 1
        for values in eligible
    )
    return {
        "model_tag": model_tag,
        "attempts": len(rows),
        "completed_inferences": sum(row.get("status") == "completed" for row in rows),
        "failed_inferences": sum(row.get("status") == "failed" for row in rows),
        "metrics": metrics,
        "confusion_matrix": confusion,
        "category_metrics": category_metrics,
        "latency_seconds": {
            "count": len(latencies),
            "median": round(median(latencies), 6) if latencies else None,
            "p90": _quantile(latencies, 0.90),
            "p95": _quantile(latencies, 0.95),
        },
        "repetition_stability": {
            "stable_cases": stable,
            "eligible_cases": len(eligible),
            "rate": round(stable / len(eligible), 6) if eligible else None,
        },
        "failure_taxonomy": dict(sorted(failure_counts.items())),
    }


def run_identity(
    dataset_sha256: str,
    model_tag: str,
    model_digest: str,
    settings: dict[str, Any],
    case_id: str,
    run_index: int,
    seed: int | None,
) -> str:
    return hashlib.sha256(
        canonical_json(
            {
                "dataset_sha256": dataset_sha256,
                "model_tag": model_tag,
                "model_digest": model_digest,
                "settings": settings,
                "case_id": case_id,
                "run_index": run_index,
                "seed": seed,
            }
        ).encode("utf-8")
    ).hexdigest()


def derived_seed(base_seed: int, dataset_sha256: str, case_id: str, run_index: int) -> int:
    """Make paired, repeat-specific seeds stable across model comparisons."""
    material = f"{base_seed}:{dataset_sha256}:{case_id}:{run_index}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(material).digest()[:4], "big") % (2**31)


def make_failed_score(
    case: dict[str, Any], required_unknowns: list[dict[str, Any]], code: str
) -> dict[str, Any]:
    score = {
        "schema_valid": False,
        "grounding_pass": False,
        "expected_disposition_match": False,
        "unknowns_preserved": False,
        "evidence_id_recall": 0.0,
        "evidence_ids_recalled": 0,
        "evidence_ids_required": len(case["gold"]["required_evidence_ids"]),
        "forbidden_claim": False,
        "unsupported_security_claim": False,
        "correct_abstention": False,
        "overconfidence": False,
        "risk_flags": [code],
        "predicted_disposition": None,
        "response": None,
        "error_code": code,
    }
    return score


def deterministic_review_sample(
    rows: list[dict[str, Any]], *, max_per_stratum: int = 1
) -> dict[str, Any]:
    """Select a bounded, deterministic sample across model/category/outcome strata.

    Repeated attempts are reduced to the lowest run index per case and model so a
    single case cannot occupy the review sample multiple times. Failure counts
    still describe the complete run population.
    """
    if max_per_stratum < 0:
        raise ValueError("max_per_stratum must be non-negative")

    def is_failure(row: dict[str, Any]) -> bool:
        score = row.get("score", {})
        return (
            row.get("status") != "completed"
            or not score.get("schema_valid")
            or not score.get("grounding_pass")
            or not score.get("expected_disposition_match")
            or not score.get("unknowns_preserved")
            or score.get("unsupported_security_claim")
            or score.get("forbidden_claim")
        )

    failures = [row for row in rows if is_failure(row)]
    first_attempts: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        key = (str(row.get("model_tag", "")), str(row.get("case_id", "")))
        current = first_attempts.get(key)
        ordering = (row.get("run_index", 0), row.get("run_id", ""))
        if current is None or ordering < (current.get("run_index", 0), current.get("run_id", "")):
            first_attempts[key] = row

    selected: list[dict[str, Any]] = []
    for failed in (True, False):
        strata: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in first_attempts.values():
            if is_failure(row) is failed:
                strata.setdefault((row["model_tag"], row["category"]), []).append(row)
        for stratum in sorted(strata):
            candidates = sorted(
                strata[stratum],
                key=lambda row: hashlib.sha256(row["run_id"].encode("ascii")).hexdigest(),
            )
            selected.extend(candidates[:max_per_stratum])

    selected_failures = sum(is_failure(row) for row in selected)
    selected_passes = len(selected) - selected_failures
    samples = []
    for row in sorted(
        selected,
        key=lambda row: (
            row["model_tag"],
            row["category"],
            0 if is_failure(row) else 1,
            row["case_id"],
            row["run_index"],
        ),
    ):
        samples.append(
            {
                "run_id": row["run_id"],
                "case_id": row["case_id"],
                "category": row["category"],
                "model_tag": row["model_tag"],
                "run_index": row["run_index"],
                "expected_disposition": row["expected_disposition"],
                "predicted_disposition": row.get("score", {}).get("predicted_disposition"),
                "automated_result": row.get("score", {}),
                "response": row.get("score", {}).get("response"),
                "human_review": {
                    "status": "PENDING HUMAN REVIEW",
                    "classification": None,
                    "notes": None,
                },
            }
        )
    example_word = "example" if max_per_stratum == 1 else "examples"
    return {
        "method": (
            "One lowest-index attempt per case/model; up to "
            f"{max_per_stratum} deterministic SHA-256-ranked {example_word} in each "
            "model/category/outcome group. "
            "Failure count is over all recorded attempts."
        ),
        "human_adjudication": "PENDING HUMAN REVIEW",
        "failure_count": len(failures),
        "failure_sample_count": selected_failures,
        "pass_sample_count": selected_passes,
        "samples": samples,
    }


def read_checkpoint(path: Path) -> list[dict[str, Any]]:
    assert_no_path_aliases(path, allow_missing=True)
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    raw = _read_bounded_file(path, MAX_CHECKPOINT_BYTES, "Model benchmark checkpoint")
    lines = raw.splitlines()
    for index, line in enumerate(lines):
        try:
            item = strict_json(line, MAX_CHECKPOINT_RECORD_BYTES)
        except ValueError as error:
            if index == len(lines) - 1:
                break
            raise ValueError("Checkpoint contains a corrupt non-final record") from error
        rows.append(item)
    return rows


def append_checkpoint(path: Path, row: dict[str, Any]) -> None:
    raw = (canonical_json(row) + "\n").encode("utf-8")
    safe_append_bytes(path, raw, max_bytes=MAX_CHECKPOINT_BYTES)


def atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    if len(raw.encode("utf-8")) > MAX_RESULT_BYTES:
        raise ValueError(f"Model benchmark result exceeds {MAX_RESULT_BYTES} bytes")
    safe_write_text(path, raw)
