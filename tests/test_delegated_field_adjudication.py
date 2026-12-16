from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from scripts.manage_field_ratification_workbench import validate_workbench


ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = ROOT / "reports/evaluation-program/0.7-ground-truth"
REPORT_PATH = GROUND_TRUTH / "field-adjudication-delegated-v1.json"
SCHEMA_PATH = GROUND_TRUTH / "field-adjudication-delegated-v1.schema.json"
QUEUE_PATH = GROUND_TRUTH / "human-review-sample-v1.json"
EXPECTED_QUEUE_SHA256 = "b4c580c882c205255db476c6fdbddff7210d17e6e0f8651fc9986d0a2e9dea23"
OUTCOMES = (
    "LIKELY_VALID_STATIC_SIGNAL",
    "LIKELY_FALSE_POSITIVE",
    "NEEDS_MORE_EVIDENCE",
    "UNABLE_TO_DETERMINE",
)
FORBIDDEN_KEYS = {
    "human_decision",
    "human_reviewer",
    "human_reviewed_at",
    "human_ratification",
    "source_context",
    "source_observation",
    "raw_record",
    "raw_evidence",
    "source_excerpt",
    "evidence_excerpt",
    "matched_value",
}


def _all_keys(value: Any):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _all_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _all_keys(child)


def _outcome_counts(values: list[str]) -> dict[str, int]:
    counts = Counter(values)
    return {outcome: counts.get(outcome, 0) for outcome in OUTCOMES}


def _assert_transition_matrix(
    packets: list[dict[str, Any]],
    source_field: str,
    matrix: list[dict[str, Any]],
) -> None:
    rows = {row["from"]: row["to"] for row in matrix}
    assert set(rows) == set(OUTCOMES)
    for source in OUTCOMES:
        selected = [
            packet["delegated_final"]["disposition"]
            for packet in packets
            if packet[source_field]["disposition"] == source
        ]
        assert rows[source] == _outcome_counts(selected)


def test_delegated_artifact_matches_frozen_queue_and_schema() -> None:
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    queue_bytes = QUEUE_PATH.read_bytes()
    queue = json.loads(queue_bytes)

    Draft202012Validator(schema, format_checker=FormatChecker()).validate(report)

    assert hashlib.sha256(queue_bytes).hexdigest() == EXPECTED_QUEUE_SHA256
    assert report["metadata"]["source_queue"]["sha256"] == EXPECTED_QUEUE_SHA256
    assert report["metadata"]["source_queue"]["packet_count"] == 150
    assert report["metadata"]["canonical_main_sha"] == ("53a688078e7ac38062c62d68f40c6f0910ebbba5")
    assert report["metadata"]["scanner_campaign"]["source_commit"] == (
        "37da6f548a5ac35d5b408968ba1d819ed12b1d67"
    )
    assert report["metadata"]["method"] == ("MAINTAINER_AUTHORIZED_DELEGATED_ADJUDICATION")
    assert report["metadata"]["adjudicator_type"] == "AI_AGENT"

    queue_ids = {packet["packet_id"] for packet in queue["review_packets"]}
    packets = report["packets"]
    packet_ids = {packet["packet_id"] for packet in packets}
    assert len(packets) == 150
    assert packet_ids == queue_ids
    assert len(packet_ids) == 150
    assert all(packet["source"]["context_fetched_at_exact_commit"] for packet in packets)
    assert all(packet["source"]["pinned_commit"] in packet["source"]["url"] for packet in packets)

    summary = report["summary"]
    assert set(summary["delegated_disposition_counts"]) == set(OUTCOMES)
    assert (
        _outcome_counts([packet["delegated_final"]["disposition"] for packet in packets])
        == summary["delegated_disposition_counts"]
    )
    assert (
        _outcome_counts([packet["preliminary"]["disposition"] for packet in packets])
        == summary["preliminary_disposition_counts"]
    )
    assert (
        _outcome_counts([packet["second_pass"]["disposition"] for packet in packets])
        == summary["second_pass_disposition_counts"]
    )

    unchanged = sum(
        packet["preliminary"]["disposition"] == packet["delegated_final"]["disposition"]
        for packet in packets
    )
    second_pass_agreement = sum(
        packet["second_pass"]["disposition"] == packet["delegated_final"]["disposition"]
        for packet in packets
    )
    assert unchanged == summary["preliminary_unchanged_packets"] == 136
    assert summary["preliminary_revised_packets"] == 150 - unchanged == 14
    assert second_pass_agreement == summary["second_pass_agreement_packets"] == 144
    assert summary["raw_provenance_counts"] == {
        "RAW_RECORD_MATCHED": 62,
        "SOURCE_CONTEXT_ONLY": 88,
    }
    raw_counts = Counter(packet["raw_provenance"]["status"] for packet in packets)
    assert dict(raw_counts) == summary["raw_provenance_counts"]

    _assert_transition_matrix(
        packets,
        "preliminary",
        report["preliminary_to_final"]["matrix"],
    )
    _assert_transition_matrix(
        packets,
        "second_pass",
        report["second_pass_to_final"]["matrix"],
    )

    p2_packets = [
        packet
        for packet in packets
        if packet["detector_assessment"]["classification"] == "P2_DETECTOR_QUALITY_SUSPECTED"
    ]
    assert len(p2_packets) == summary["p2_suspected_occurrences"] == 22
    assert len(report["p2_clusters"]) == summary["p2_suspected_unique_patterns"] == 3
    assert sum(cluster["occurrence_count"] for cluster in report["p2_clusters"]) == 22
    assert summary["p0_confirmed"] == 0
    assert summary["p1_confirmed"] == 0
    assert summary["rc3_required"] is False
    assert sum(row["packet_count"] for row in report["rule_breakdown"]) == 150
    assert sum(row["packet_count"] for row in report["source_role_breakdown"]) == 150

    gate = report["release_gate_status"]
    assert gate["technical_field_adjudication"]["status"] == "COMPLETE"
    assert gate["human_field_gate"]["status"] == "PENDING"
    assert gate["human_field_gate"]["decisions_recorded"] == 0
    assert gate["policy_amendment"]["status"] == "PROPOSED_NOT_APPROVED"
    assert gate["independent_feedback_gate"]["independent_testers"] == 0
    assert gate["independent_feedback_gate"]["independent_runs"] == 0
    assert gate["fixed_stable_gate_score"]["earned"] == 9.5
    assert gate["fixed_stable_gate_score"]["possible"] == 12

    serialized = json.dumps(report, ensure_ascii=False)
    assert not (set(_all_keys(report)) & FORBIDDEN_KEYS)
    assert not re.search(r"(?i)\b[A-Z]:[\\/]+(?:Users|home)[\\/]", serialized)
    assert "-----BEGIN " not in serialized
    assert "\u2014" not in serialized

    workbench = validate_workbench(ROOT)
    assert workbench["human_review"]["status"] == "0_150_NOT_STARTED"
    assert workbench["human_review"]["human_reviewed"] == 0
    assert workbench["human_review"]["human_unreviewed"] == 150


def test_approved_policy_preserves_delegated_and_human_boundaries() -> None:
    policy_path = ROOT / "docs/releases/proposals/0.7-delegated-field-gate-amendment.md"
    policy = policy_path.read_text(encoding="utf-8")
    assert "**Status: APPROVED FOR VIGIL-FUSE 0.7 BY MAINTAINER SHANTANU.**" in policy
    assert "Approved by: `shaxntanu`" in policy
    assert "Scope: VIGIL-FUSE 0.7 only" in policy
    assert "human ratification remains 0/150" in policy
    assert "independent RC2 user-feedback gate" in policy
    assert "10.5/12 (87.5%)" in policy
    for name in ("0.7-final-gate-status.md", "0.7-readiness.md", "0.7-stable-qualification.md"):
        current = (ROOT / "docs/releases" / name).read_text(encoding="utf-8")
        assert "10.5/12 (87.5%)" in current
        assert "0/150" in current
        assert "PENDING" in current
