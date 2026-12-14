from __future__ import annotations

import collections
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from scripts.manage_field_ratification_workbench import (
    _render_outputs,
    _summarize,
    build_workbench,
    record_decision,
    validate_workbench,
)


ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = Path("reports/evaluation-program/0.7-ground-truth")
INPUT_FILES = (
    GROUND_TRUTH / "human-review-sample-v1.json",
    GROUND_TRUTH / "field-adjudication-v1.json",
)
SCHEMA = GROUND_TRUTH / "ratification" / "ratification-index.schema.json"


@pytest.fixture
def isolated_inputs(tmp_path: Path) -> Path:
    for relative in INPUT_FILES:
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, destination)
    schema_destination = tmp_path / SCHEMA
    schema_destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / SCHEMA, schema_destination)
    return tmp_path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _packet(index: dict, disposition: str) -> dict:
    return next(
        packet
        for packet in index["packets"]
        if packet["preliminary_disposition"] == disposition
        and packet["suspected_detector_issue"] == "NONE"
    )


def test_build_keeps_the_frozen_150_packet_denominator_and_null_human_fields(
    isolated_inputs: Path,
) -> None:
    before = {relative: _sha256(isolated_inputs / relative) for relative in INPUT_FILES}

    index = build_workbench(isolated_inputs)
    result = validate_workbench(isolated_inputs)

    assert result["packet_count"] == 150
    assert result["batch_count"] == 10
    assert result["json_schema"] == "valid"
    assert result["csv_consistency"] == "valid"
    assert result["pinned_links"] == "valid"
    assert result["privacy"] == "clear"
    assert index["human_review"]["status"] == "0_150_NOT_STARTED"
    assert index["human_review"]["human_reviewed"] == 0
    assert index["human_review"]["human_unreviewed"] == 150
    source = json.loads((isolated_inputs / INPUT_FILES[1]).read_text(encoding="utf-8"))
    source_packets = source["review_packets"]
    disposition_counts = collections.Counter(row["disposition"] for row in source_packets)
    expected_dispositions = {
        key: disposition_counts[key]
        for key in (
            "LIKELY_VALID",
            "LIKELY_FALSE_POSITIVE",
            "NEEDS_MORE_EVIDENCE",
            "UNABLE_TO_DETERMINE",
        )
    }
    assert index["audit"]["preliminary_disposition_counts"] == expected_dispositions
    raw_counts = collections.Counter()
    for row in source_packets:
        evidence = row["evidence"]
        raw_status = evidence["campaign_finding_record"]["status"]
        status = (
            "RAW_RECORD_MATCHED"
            if raw_status == "EXACT_FINGERPRINT_RULE_PATH_LINE_MATCH"
            else "SOURCE_CONTEXT_ONLY"
            if evidence.get("pinned_source_url")
            else "RAW_RECORD_UNAVAILABLE"
        )
        raw_counts[status] += 1
    assert index["audit"]["raw_record_status_counts"] == {
        key: raw_counts[key]
        for key in ("RAW_RECORD_MATCHED", "SOURCE_CONTEXT_ONLY", "RAW_RECORD_UNAVAILABLE")
    }
    p2_count = sum(row["detector_triage"] == "P2_SUSPECTED" for row in source_packets)
    assert index["audit"]["p2_suspected_occurrences"] == p2_count
    assert (
        sum(group["occurrences"] for group in index["audit"]["p2_suspected_root_causes"].values())
        == p2_count
    )
    assert index["audit"]["p2_suspected_root_cause_count"] == len(
        index["audit"]["p2_suspected_root_causes"]
    )
    assert index["audit"]["unique_packet_id_count"] == 150
    assert index["audit"]["duplicate_audit"]["duplicate_finding_id_groups"] == []
    assert index["audit"]["duplicate_audit"]["duplicate_exact_location_rule_groups"] == []
    assert all(
        all(
            packet[field] is None
            for field in (
                "human_decision",
                "human_confidence",
                "human_notes",
                "reviewer",
                "reviewed_at",
            )
        )
        for packet in index["packets"]
    )
    assert all(batch["packet_count"] == 15 for batch in index["batches"])
    assert all(
        packet["suspected_detector_issue"] == "P2_SUSPECTED"
        for packet in index["packets"][:p2_count]
    )
    assert before == {relative: _sha256(isolated_inputs / relative) for relative in INPUT_FILES}


def test_recording_is_single_packet_explicit_and_survives_rebuild(isolated_inputs: Path) -> None:
    index = build_workbench(isolated_inputs)
    packet = _packet(index, "LIKELY_FALSE_POSITIVE")
    source_hashes = {relative: _sha256(isolated_inputs / relative) for relative in INPUT_FILES}

    recorded = record_decision(
        root=isolated_inputs,
        packet_id=packet["packet_id"],
        decision="RATIFY_LIKELY_FALSE_POSITIVE",
        confidence="HIGH",
        reviewer="test-human-reviewer",
        notes="Synthetic test input for an explicit single-packet record.",
        reviewed_at="2026-12-14T12:00:00+00:00",
    )

    assert recorded["human_review"]["status"] == "PARTIAL"
    assert recorded["human_review"]["human_reviewed"] == 1
    assert recorded["human_review"]["human_unreviewed"] == 149
    assert recorded["human_review"]["ratified_unchanged"] == 1
    assert recorded["human_review"]["revised"] == 0
    decisions = [item for item in recorded["packets"] if item["human_decision"] is not None]
    assert [item["packet_id"] for item in decisions] == [packet["packet_id"]]

    rebuilt = build_workbench(isolated_inputs)
    assert rebuilt["human_review"] == recorded["human_review"]
    assert (
        next(item for item in rebuilt["packets"] if item["packet_id"] == packet["packet_id"])[
            "human_decision"
        ]
        == "RATIFY_LIKELY_FALSE_POSITIVE"
    )
    with pytest.raises(ValueError, match="already has a decision"):
        record_decision(
            root=isolated_inputs,
            packet_id=packet["packet_id"],
            decision="RATIFY_LIKELY_FALSE_POSITIVE",
            confidence="HIGH",
            reviewer="test-human-reviewer",
            reviewed_at="2026-12-14T12:01:00+00:00",
        )
    assert source_hashes == {
        relative: _sha256(isolated_inputs / relative) for relative in INPUT_FILES
    }


def test_revision_requires_a_real_change_and_preserves_history(isolated_inputs: Path) -> None:
    index = build_workbench(isolated_inputs)
    packet = _packet(index, "LIKELY_FALSE_POSITIVE")
    with pytest.raises(ValueError, match="must match the preliminary"):
        record_decision(
            root=isolated_inputs,
            packet_id=packet["packet_id"],
            decision="RATIFY_LIKELY_VALID",
            confidence="HIGH",
            reviewer="test-human-reviewer",
            reviewed_at="2026-12-14T12:00:00+00:00",
        )

    first = record_decision(
        root=isolated_inputs,
        packet_id=packet["packet_id"],
        decision="RATIFY_LIKELY_FALSE_POSITIVE",
        confidence="HIGH",
        reviewer="test-human-reviewer",
        reviewed_at="2026-12-14T12:00:00+00:00",
    )
    revised = record_decision(
        root=isolated_inputs,
        packet_id=packet["packet_id"],
        decision="REVISE_NEEDS_MORE_EVIDENCE",
        confidence="MEDIUM",
        reviewer="test-human-reviewer",
        notes="Synthetic test input for a changed decision.",
        reviewed_at="2026-12-14T12:30:00+00:00",
        replace=True,
    )
    revised_packet = next(
        item for item in revised["packets"] if item["packet_id"] == packet["packet_id"]
    )

    assert first["human_review"]["human_reviewed"] == 1
    assert revised["human_review"]["human_reviewed"] == 1
    assert revised["human_review"]["ratified_unchanged"] == 0
    assert revised["human_review"]["revised"] == 1
    assert revised["human_review"]["human_outcomes"]["NEEDS_MORE_EVIDENCE"] == 1
    assert revised_packet["human_decision_history"][0]["human_decision"] == (
        "RATIFY_LIKELY_FALSE_POSITIVE"
    )
    assert validate_workbench(isolated_inputs)["human_review"] == revised["human_review"]


def test_notes_reject_private_paths_emails_and_secret_patterns(isolated_inputs: Path) -> None:
    index = build_workbench(isolated_inputs)
    packet = _packet(index, "LIKELY_FALSE_POSITIVE")

    path_separator = chr(92)
    user_path = (
        "Reviewed C:"
        + path_separator
        + "Users"
        + path_separator
        + "someone"
        + path_separator
        + "private.txt"
    )
    for notes in (
        user_path,
        "Contact reviewer@example.com",
        "Token ghp_0123456789abcdefghijklmnopqrstuv",
    ):
        with pytest.raises(ValueError, match="disallowed"):
            record_decision(
                root=isolated_inputs,
                packet_id=packet["packet_id"],
                decision="RATIFY_LIKELY_FALSE_POSITIVE",
                confidence="HIGH",
                reviewer="test-human-reviewer",
                notes=notes,
                reviewed_at="2026-12-14T12:00:00+00:00",
            )
    assert validate_workbench(isolated_inputs)["human_review"]["human_reviewed"] == 0


def test_external_tester_handoff_uses_the_public_rc2_package() -> None:
    guide = (ROOT / "docs/releases/0.7-rc2-external-test.md").read_text(encoding="utf-8")
    invitation = (ROOT / "docs/releases/0.7-rc2-external-tester-invitation.md").read_text(
        encoding="utf-8"
    )

    assert guide.count('python -m pip install "vigil-fuse==0.7.0rc2"') == 2
    assert "pip install --pre vigil-fuse==0.7.0rc2" not in guide
    assert "Tester handle (optional" in guide
    assert "Test date:" in guide
    assert "10 to 20 minutes" in guide
    assert "not a security audit" in invitation
    assert 'python -m pip install "vigil-fuse==0.7.0rc2"' in invitation


def test_record_tool_rejects_an_agent_reviewer(isolated_inputs: Path) -> None:
    index = build_workbench(isolated_inputs)
    packet = _packet(index, "LIKELY_FALSE_POSITIVE")

    with pytest.raises(ValueError, match="Automated agents"):
        record_decision(
            root=isolated_inputs,
            packet_id=packet["packet_id"],
            decision="RATIFY_LIKELY_FALSE_POSITIVE",
            confidence="HIGH",
            reviewer="Codex",
            reviewed_at="2026-12-14T12:00:00+00:00",
        )
    assert validate_workbench(isolated_inputs)["human_review"]["human_reviewed"] == 0


def test_validator_rejects_an_agent_reviewer_in_the_serialized_index(
    isolated_inputs: Path,
) -> None:
    index = build_workbench(isolated_inputs)
    packet = _packet(index, "LIKELY_FALSE_POSITIVE")
    packet.update(
        {
            "human_decision": "RATIFY_LIKELY_FALSE_POSITIVE",
            "human_confidence": "HIGH",
            "reviewer": "Codex",
            "reviewed_at": "2026-12-14T12:00:00+00:00",
        }
    )
    index["human_review"] = _summarize(index)
    _render_outputs(index, isolated_inputs / GROUND_TRUTH / "ratification")

    with pytest.raises(ValueError, match="Automated agents"):
        validate_workbench(isolated_inputs)
