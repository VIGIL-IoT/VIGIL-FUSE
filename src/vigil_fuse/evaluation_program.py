"""Tiered evidence accounting around existing benchmark and review artifacts."""

from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
import math
from statistics import median
from typing import Any

from .evaluation_metrics import classification_metrics
from .evidence_graph import object_fields, strings, text
from .reasoning.review_protocol import DISPOSITIONS
from .security_coverage import adjudication_to_case

TIERS = ("synthetic", "historical", "cohort", "runtime")
CATEGORIES = frozenset(
    {
        "CONTROLLED_SYNTHETIC",
        "HISTORICAL_REAL_WORLD",
        "LIVE_PUBLIC_REPOSITORY",
        "INTERNAL_REGRESSION",
    }
)
ANALYSIS_STATES = {
    "completed",
    "unsupported",
    "not_analyzed",
    "partial",
    "failed",
    "unknown",
    "unavailable",
    "timeout",
}
ROOT_CAUSES = frozenset(
    {
        "missing_syntax_rule",
        "missing_ast_semantics",
        "missing_alias_resolution",
        "missing_interprocedural_flow",
        "missing_sanitizer_reasoning",
        "missing_build_inclusion",
        "missing_dependency_reachability",
        "missing_binary_evidence",
        "missing_runtime_evidence",
        "missing_configuration_semantics",
        "incorrect_suppression",
        "overly_broad_sink",
        "overly_broad_source",
        "incorrect_project_role",
        "insufficient_evidence_correlation",
        "unsupported_language",
        "ground_truth_ambiguity",
    }
)


def evaluate_cases(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Account for binary signal labels, separately from product coverage and vulnerability truth."""
    if len(rows) > 100000:
        raise ValueError("Evaluation case limit")
    seen = set()
    groups: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    group_tiers: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    pairs: dict[tuple[str, str, str, str], dict[str, dict[str, Any]]] = defaultdict(dict)
    details = []
    for row in rows:
        object_fields(
            row,
            {
                "case_id",
                "benchmark",
                "category",
                "tier",
                "coverage_id",
                "coverage_status",
                "ground_truth_confidence",
                "split",
                "language",
                "cwe",
                "rule",
                "project",
                "truth",
                "prediction",
                "analysis_status",
                "ground_truth_provenance",
                "evidence_refs",
                "pair_id",
                "revision_role",
                "revision",
            },
        )
        for field in (
            "case_id",
            "benchmark",
            "language",
            "cwe",
            "rule",
            "project",
            "ground_truth_provenance",
        ):
            text(row[field])
        if row.get("coverage_id") is not None:
            text(row["coverage_id"])
        if row.get("coverage_status") is not None:
            text(row["coverage_status"])
        if row.get("ground_truth_confidence") is not None:
            text(row["ground_truth_confidence"])
        if row.get("revision") is not None:
            text(row["revision"])
        if (
            row["category"] not in CATEGORIES
            or row["tier"] not in TIERS
            or row["split"] not in {"development", "validation", "locked"}
            or row["truth"] not in {"POSITIVE", "NEGATIVE", "UNKNOWN", "UNREVIEWED"}
            or row["prediction"] not in {"POSITIVE", "NEGATIVE", "UNKNOWN"}
            or row["analysis_status"] not in ANALYSIS_STATES
        ):
            raise ValueError("Invalid evaluation state")
        case_key = row["benchmark"], row["case_id"]
        if case_key in seen:
            raise ValueError("Duplicate evaluation case")
        seen.add(case_key)
        refs = strings(row["evidence_refs"])
        truth, prediction = row["truth"], row["prediction"]
        outcome = "UNKNOWN"
        if (
            row["analysis_status"] == "completed"
            and truth in {"POSITIVE", "NEGATIVE"}
            and prediction != "UNKNOWN"
        ):
            if not refs:
                raise ValueError("Definitive evaluation requires evidence")
            outcome = {
                ("POSITIVE", "POSITIVE"): "TP",
                ("NEGATIVE", "POSITIVE"): "FP",
                ("NEGATIVE", "NEGATIVE"): "TN",
                ("POSITIVE", "NEGATIVE"): "FN",
            }[truth, prediction]
        for dimension in (
            "category",
            "tier",
            "benchmark",
            "language",
            "cwe",
            "rule",
            "project",
            "split",
        ):
            group_key = row["category"], dimension, row[dimension]
            tally = groups[group_key]
            group_tiers[group_key].add(row["tier"])
            tally[outcome] += 1
            tally["analysis:" + row["analysis_status"]] += 1
        if row["pair_id"] is not None:
            text(row["pair_id"])
            role = row["revision_role"]
            if role not in {"vulnerable", "fixed"}:
                raise ValueError("Invalid paired revision role")
            pair = pairs[row["category"], row["tier"], row["benchmark"], row["pair_id"]]
            if role in pair:
                raise ValueError("Duplicate paired revision role")
            if truth != {"vulnerable": "POSITIVE", "fixed": "NEGATIVE"}[role]:
                raise ValueError("Paired role and ground truth disagree")
            pair[role] = row
        elif row["revision_role"] is not None:
            raise ValueError("Revision role requires pair identity")
        details.append({**row, "outcome": outcome})
    metrics = []
    for (category, dimension, value), tally in sorted(groups.items()):
        metrics.append(
            {
                "category": category,
                "tier": value if dimension == "tier" else None,
                "tiers": sorted(group_tiers[category, dimension, value]),
                "dimension": dimension,
                "value": value,
                "population": sum(tally[k] for k in ("TP", "FP", "TN", "FN", "UNKNOWN")),
                "unknown": tally["UNKNOWN"],
                "analysis_states": {
                    k.split(":", 1)[1]: n for k, n in tally.items() if k.startswith("analysis:")
                },
                "resolved_subset": classification_metrics(
                    *(tally[k] for k in ("TP", "FP", "TN", "FN"))
                ),
            }
        )
    paired = []
    for (category, tier, benchmark, name), pair in sorted(pairs.items()):
        eligible = set(pair) == {"vulnerable", "fixed"} and all(
            r["analysis_status"] == "completed" and r["prediction"] != "UNKNOWN"
            for r in pair.values()
        )
        positive = pair.get("vulnerable", {}).get("prediction") == "POSITIVE"
        negative = pair.get("fixed", {}).get("prediction") == "NEGATIVE"
        paired.append(
            {
                "tier": tier,
                "category": category,
                "benchmark": benchmark,
                "pair_id": name,
                "eligible": eligible,
                "vulnerable_detected": positive if eligible else None,
                "fixed_clean": negative if eligible else None,
                "signal_persists": positive and not negative if eligible else None,
                "pair_discriminated": positive and negative if eligible else None,
                "evidence_changed": pair["vulnerable"]["evidence_refs"]
                != pair["fixed"]["evidence_refs"]
                if eligible
                else None,
                "vulnerable_analysis_status": pair.get("vulnerable", {}).get("analysis_status"),
                "fixed_analysis_status": pair.get("fixed", {}).get("analysis_status"),
                "vulnerable_evidence_refs": pair.get("vulnerable", {}).get("evidence_refs", []),
                "fixed_evidence_refs": pair.get("fixed", {}).get("evidence_refs", []),
                "vulnerable_revision": pair.get("vulnerable", {}).get("revision"),
                "fixed_revision": pair.get("fixed", {}).get("revision"),
                "vulnerable_coverage_status": pair.get("vulnerable", {}).get("coverage_status"),
                "fixed_coverage_status": pair.get("fixed", {}).get("coverage_status"),
            }
        )
    return {
        "schema_version": "evaluation_program_v1",
        "metrics": metrics,
        "pairs": paired,
        "cases": details,
        "limitations": [
            "Metrics describe resolved supported cases only; unknown coverage is separate.",
            "Signal ground truth is not automatically vulnerability ground truth.",
            "No universal score is computed across tiers.",
        ],
    }


def evaluate_reviews(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate actual review artifacts; mocks remain separate provider populations."""
    if len(records) > 10000:
        raise ValueError("Review evaluation limit")
    populations: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        object_fields(record, {"case_id", "truth", "truth_provider", "artifact", "latency_seconds"})
        text(record["case_id"])
        if record["truth"] not in {"POSITIVE", "NEGATIVE", "UNKNOWN"} or record[
            "truth_provider"
        ] not in {"authored-fixture", "benchmark", "human"}:
            raise ValueError("Model opinion cannot be ground truth")
        latency = record["latency_seconds"]
        if type(latency) not in {int, float} or not math.isfinite(latency) or latency < 0:
            raise ValueError("Invalid review latency")
        artifact = record["artifact"]
        if (
            artifact.get("schema_version") != "reasoning_review_artifact_v1"
            or artifact["authority"]["canonical_findings_modified"] is not False
            or len(artifact["findings"]) != 1
        ):
            raise ValueError("Expected one non-authoritative review artifact")
        provider = artifact["provider"]
        populations[provider["provider"], provider["model"]].append(record)
    results = []
    for (provider, model), population in sorted(populations.items()):
        counts: Counter[str] = Counter()
        dispositions: dict[str, list[str]] = defaultdict(list)
        confidences: dict[str, list[float]] = defaultdict(list)
        request_sets: dict[str, list[str]] = defaultdict(list)
        request_types: Counter[str] = Counter()
        samples: dict[str, list[float]] = defaultdict(list)
        total_requests = 0
        for record in population:
            row = record["artifact"]["findings"][0]
            verdict = row.get("review", {})
            disposition = verdict.get("disposition", "INVALID_OR_UNAVAILABLE")
            if disposition not in DISPOSITIONS | {"INVALID_OR_UNAVAILABLE"}:
                raise ValueError("Invalid review disposition")
            dispositions[record["case_id"]].append(disposition)
            confidence = verdict.get("model_confidence")
            if type(confidence) in {int, float} and math.isfinite(confidence):
                confidences[record["case_id"]].append(float(confidence))
            requested = [tool["request"] for tool in row["tool_results"]]
            requested.extend(verdict.get("requested_context", []))
            serialized = sorted(
                {json.dumps(item, sort_keys=True, separators=(",", ":")) for item in requested}
            )
            request_sets[record["case_id"]].append(
                hashlib.sha256("\n".join(serialized).encode("utf-8")).hexdigest()
            )
            truth = record["truth"]
            counts["positive_trials"] += truth == "POSITIVE"
            counts["negative_trials"] += truth == "NEGATIVE"
            counts["ground_truthed_trials"] += truth != "UNKNOWN"
            # DO_NOT_REPORT_YET is a dismissal even if the disposition says likely valid.
            dismissed = (
                disposition == "LIKELY_FALSE_POSITIVE"
                or verdict.get("recommended_action") == "DO_NOT_REPORT_YET"
            )
            supported = disposition == "LIKELY_VALID" and not dismissed
            counts["false_dismissals"] += truth == "POSITIVE" and dismissed
            counts["correct_dismissals"] += truth == "NEGATIVE" and dismissed
            counts["false_escalations"] += truth == "NEGATIVE" and supported
            counts["correct_supported_reviews"] += truth == "POSITIVE" and supported
            counts["abstentions"] += disposition == "UNABLE_TO_DETERMINE"
            counts["needs_more_evidence"] += disposition == "NEEDS_MORE_EVIDENCE"
            counts["invalid_or_unavailable"] += disposition == "INVALID_OR_UNAVAILABLE"
            counts["grounding_failures"] += row.get("failure_code") == "grounding_failure"
            counts["invalid_structured_responses"] += row.get("failure_code") in {
                "invalid_structured_response",
                "oversized_response",
            }
            counts["provider_unavailable"] += row.get("failure_code") == "provider_unavailable"
            counts["budget_exhausted"] += any(
                "maximum" in reason or "budget" in reason for reason in row["limitations"]
            )
            for tool in row["tool_results"]:
                total_requests += 1
                request_types[tool["request"]["type"]] += 1
                counts["unsupported_tool_requests"] += tool["status"] == "unsupported"
                counts["tool_failures"] += tool["status"] in {"failed", "unavailable", "timeout"}
            for name, value in (
                ("rounds", row["rounds_used"]),
                ("tool_calls", row["budget_used"]["tool_calls"]),
                ("evidence_bytes", row["budget_used"]["evidence_bytes"]),
                ("latency_seconds", record["latency_seconds"]),
            ):
                samples[name].append(value)
        repeated = {case: values for case, values in dispositions.items() if len(values) > 1}
        confidence_ranges = [
            max(values) - min(values) for values in confidences.values() if len(values) > 1
        ]
        request_comparisons = [values for values in request_sets.values() if len(values) > 1]
        unanimous_dispositions = sum(len(set(values)) == 1 for values in repeated.values())
        variable_request_cases = sum(len(set(values)) > 1 for values in request_comparisons)
        n = len(population)

        def rate(key: str, denominator: int) -> dict[str, Any]:
            return {
                "numerator": counts[key],
                "denominator": denominator,
                "rate": counts[key] / denominator if denominator else None,
            }

        results.append(
            {
                "provider": provider,
                "model": model,
                "trials": n,
                "distinct_cases": len(dispositions),
                "counts": dict(counts),
                "false_dismissal": rate("false_dismissals", counts["positive_trials"]),
                "false_escalation": rate("false_escalations", counts["negative_trials"]),
                "abstention": rate("abstentions", n),
                "needs_more_evidence": rate("needs_more_evidence", n),
                "unsupported_tool_request": rate("unsupported_tool_requests", total_requests),
                "budget_exhaustion": rate("budget_exhausted", n),
                "invalid_or_unavailable_response": rate("invalid_or_unavailable", n),
                "grounding_failure": rate("grounding_failures", n),
                "invalid_structured_response": rate("invalid_structured_responses", n),
                "medians": {key: median(values) for key, values in samples.items()},
                "repeated_cases": len(repeated),
                "unstable_cases": sum(len(set(v)) > 1 for v in repeated.values()),
                "repeated_consistency": {
                    "disposition_unanimous_cases": unanimous_dispositions,
                    "disposition_agreement_rate": (
                        unanimous_dispositions / len(repeated) if repeated else None
                    ),
                    "confidence_comparison_cases": len(confidence_ranges),
                    "mean_confidence_range": (
                        sum(confidence_ranges) / len(confidence_ranges)
                        if confidence_ranges
                        else None
                    ),
                    "maximum_confidence_range": max(confidence_ranges)
                    if confidence_ranges
                    else None,
                    "evidence_request_comparison_cases": len(request_comparisons),
                    "evidence_request_varied_cases": variable_request_cases,
                    "evidence_request_variation_rate": (
                        variable_request_cases / len(request_comparisons)
                        if request_comparisons
                        else None
                    ),
                    "request_signatures_are_sha256": True,
                },
                "dispositions_by_case": dict(dispositions),
                "requested_evidence": dict(request_types),
                "real_model_executed": provider != "mock",
            }
        )
    return {
        "schema_version": "review_evaluation_v1",
        "populations": results,
        "limitations": [
            "Review trials are correlated within cases; repeated trials are not independent vulnerabilities.",
            "False dismissals include DO_NOT_REPORT_YET. No canonical finding is suppressed.",
        ],
    }


def absorption_candidate(
    adjudication: dict[str, Any],
    *,
    root_cause: str,
    missing_evidence: list[str],
    generalized_change: str,
    baseline_artifact: str,
    negative_control: str,
    contextual_control: str,
) -> dict[str, Any]:
    """Extend the existing human adjudication-to-regression draft, never edit rules."""
    if root_cause not in ROOT_CAUSES:
        raise ValueError("Unknown root cause")
    for value in (generalized_change, baseline_artifact, negative_control, contextual_control):
        text(value)
    if not strings(missing_evidence):
        raise ValueError("Missing evidence must be explicit")
    draft = adjudication_to_case(adjudication)
    return {
        "schema_version": "knowledge_absorption_v1",
        "state": "REGRESSION_DRAFT",
        "root_cause": root_cause,
        "missing_evidence": missing_evidence,
        "generalized_change": generalized_change,
        "baseline_artifact": baseline_artifact,
        "negative_control": negative_control,
        "contextual_control": contextual_control,
        "regression_draft": draft,
        "production_change_authorized_by_model": False,
        "required_next_steps": [
            "human review",
            "development regression",
            "deterministic implementation",
            "development validation",
            "locked benchmark reevaluation",
            "versioned result record",
        ],
    }


def build_gap_report(
    registry: dict[str, Any],
    coverage_report: dict[str, Any],
    evaluation: dict[str, Any],
) -> dict[str, Any]:
    """Join measured coverage states, known misses, and locked case outcomes by coverage ID."""
    entries = registry.get("entries")
    coverage_cases = coverage_report.get("cases")
    evaluation_cases = evaluation.get("cases")
    if not isinstance(entries, list) or not isinstance(coverage_cases, list):
        raise ValueError("Coverage registry and report are required")
    if not isinstance(evaluation_cases, list):
        raise ValueError("Evaluation case results are required")
    rows = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise ValueError("Invalid coverage registry entry")
        coverage_id = entry["id"]
        relevant = [row for row in coverage_cases if row.get("coverage_id") == coverage_id]
        false_positive_candidates = sorted(
            row["case_id"]
            for row in relevant
            if row.get("expected_signal") == "no_finding"
            and row.get("observed_signal") == "finding"
            and not (row.get("outcome") == "fail" and row.get("coverage_status") == "SUPPORTED")
        )
        false_negative_candidates = sorted(
            row["case_id"]
            for row in relevant
            if row.get("expected_signal") == "finding"
            and row.get("observed_signal") == "no_finding"
            and not (row.get("outcome") == "fail" and row.get("coverage_status") == "SUPPORTED")
        )
        false_positives = sorted(
            row["case_id"]
            for row in relevant
            if row.get("expected_signal") == "no_finding"
            and row.get("observed_signal") == "finding"
            and row.get("outcome") == "fail"
            and row.get("coverage_status") == "SUPPORTED"
        )
        false_negatives = sorted(
            row["case_id"]
            for row in relevant
            if row.get("expected_signal") == "finding"
            and row.get("observed_signal") == "no_finding"
            and row.get("outcome") == "fail"
            and row.get("coverage_status") == "SUPPORTED"
        )
        locked = [
            row
            for row in evaluation_cases
            if row.get("coverage_id") == coverage_id and row.get("split") == "locked"
        ]
        state = entry.get("status", "UNKNOWN")
        recommendation = (
            "Do not score this family as a miss; define a bounded analyzer and controls before claiming coverage."
            if state in {"NOT_SUPPORTED", "UNSUPPORTED"}
            else "Extend the named analyzer only where a reproducible missing context is demonstrated; keep paired negative and contextual fixtures."
            if state in {"PARTIAL", "EXPERIMENTAL"}
            else "Maintain this scoped behavior and seek independent locked cases before increasing maturity."
        )
        rows.append(
            {
                "coverage_id": coverage_id,
                "vulnerability_family": entry.get("name", coverage_id),
                "languages": entry.get("languages", []),
                "current_support_state": state,
                "current_analyzer": entry.get("analyzer", "not specified"),
                "rule_ids": entry.get("rule_ids", []),
                "known_false_positive_cases": false_positives,
                "known_false_negative_cases": false_negatives,
                "unresolved_false_positive_candidates": false_positive_candidates,
                "unresolved_false_negative_candidates": false_negative_candidates,
                "missing_evidence_types": entry.get("required_evidence", []),
                "known_limitations": entry.get("limitations", []),
                "recommended_engineering_direction": recommendation,
                "development_fixtures": {
                    "positive": entry.get("positive_fixtures", []),
                    "negative": entry.get("negative_fixtures", []),
                    "contextual": entry.get("contextual_fixtures", []),
                },
                "benchmark_case_ids": entry.get("benchmark_cases", []),
                "locked_benchmark_results": [
                    {
                        "case_id": row["case_id"],
                        "category": row["category"],
                        "benchmark": row["benchmark"],
                        "analysis_status": row["analysis_status"],
                        "outcome": row["outcome"],
                        "ground_truth_provenance": row["ground_truth_provenance"],
                    }
                    for row in locked
                ],
                "case_count": len(relevant),
                "ground_truth_confidence": sorted(
                    {row.get("ground_truth_confidence", "unknown") for row in relevant}
                ),
            }
        )
    return {
        "schema_version": "security_gap_report_v1",
        "coverage_registry_schema": registry.get("schema_version"),
        "case_count": len(coverage_cases),
        "gaps": rows,
        "limitations": [
            "A detector signal is not a vulnerability adjudication.",
            "Only explicitly supported, ground-truthed locked cases can contribute confusion outcomes.",
            "Empty false-positive or false-negative lists mean none were recorded in this corpus, not that none exist.",
        ],
    }
