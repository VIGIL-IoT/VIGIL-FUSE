from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from scripts.field_ratification_review_ui import (
    ReviewSession,
    ReviewUIError,
    _expected_decision,
    _filter_deferred_rows,
    _note_changed,
    _next_available_packet_id,
    _notes_for_decision,
    _raw_provenance_message,
    _short_source,
    load_private_analysis,
)
from scripts.manage_field_ratification_workbench import (
    build_workbench,
    validate_workbench,
)


ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = Path("reports/evaluation-program/0.7-ground-truth")
INDEX = GROUND_TRUTH / "ratification" / "ratification-index.json"
INPUTS = (
    GROUND_TRUTH / "human-review-sample-v1.json",
    GROUND_TRUTH / "field-adjudication-v1.json",
)
SCHEMA = GROUND_TRUTH / "ratification" / "ratification-index.schema.json"


@pytest.fixture
def isolated_workbench(tmp_path: Path) -> tuple[Path, Path]:
    for relative in INPUTS:
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, destination)
    schema_destination = tmp_path / SCHEMA
    schema_destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / SCHEMA, schema_destination)
    index = build_workbench(tmp_path)
    p2_by_id = {}
    for root_cause, group in index["audit"]["p2_suspected_root_causes"].items():
        for packet_id in group["packet_ids"]:
            p2_by_id[packet_id] = root_cause
    cases = []
    for packet in index["packets"]:
        p2 = p2_by_id.get(packet["packet_id"])
        outcome = packet["preliminary_disposition"]
        if outcome == "UNABLE_TO_DETERMINE":
            outcome = "NEEDS_MORE_EVIDENCE"
        cases.append(
            {
                "packet_id": packet["packet_id"],
                "finding_id": packet["finding_id"],
                "source_url": packet["source_url"],
                "pinned_commit": packet["repository_commit"],
                "preliminary_disposition": packet["preliminary_disposition"],
                "recommended_decision": outcome,
                "recommended_confidence": "MEDIUM",
                "agreement": "AGREE",
                "agreement_reason": "Synthetic isolated comparison.",
                "review_priority": 2 if p2 else 5,
                "review_priority_label": "P2_SUSPECTED" if p2 else "LIKELY_FALSE_POSITIVE",
                "reason": "Synthetic advisory rationale used only by an isolated test.",
                "repository": packet["repository"],
                "rule_id": packet["rule_id"],
                "rule_version": packet["rule_version"],
                "source_path": packet["file"],
                "line_start": packet["line_start"],
                "line_end": packet["line_end"],
                "source_role": "TEST",
                "source_observation": "Synthetic pinned-source context.",
                "source_context": "1 | synthetic source line\n2 | bounded test context",
                "source_sha256": "a" * 64,
                "preliminary_confidence": packet["preliminary_confidence"],
                "preliminary_rationale": packet["preliminary_rationale"],
                "build_inclusion": packet["build_inclusion"],
                "configuration_activation": packet["configuration_activation"],
                "runtime_reachability": packet["runtime_reachability"],
                "relevant_unknowns": [],
                "evidence_summary": "Synthetic evidence summary.",
                "p2_suspected": p2 is not None,
                "p2_root_cause": p2,
                "related_root_cause_groups": [p2] if p2 else [],
                "raw_provenance": {
                    "status": packet["raw_record_status"],
                    "audit_match": packet["raw_record_match"],
                    "bundle_file_present_locally": False,
                },
            }
        )
    groups = [
        {
            "id": root_cause,
            "title": root_cause,
            "packet_ids": group["packet_ids"],
            "packet_count": group["occurrences"],
            "representative_packet": group["packet_ids"][0],
            "materially_equivalent": False,
            "note": "Synthetic isolated group.",
        }
        for root_cause, group in index["audit"]["p2_suspected_root_causes"].items()
    ]
    analysis = {
        "schema_version": "1.0",
        "analysis_type": "PRIVATE_AI_SECOND_PASS_ADVISORY",
        "input_hashes": index["input_hashes"],
        "packet_count": 150,
        "human_decisions": "NONE: this file contains recommendations only",
        "cases": cases,
        "root_cause_groups": groups,
    }
    analysis_path = tmp_path / "private-analysis.json"
    analysis_path.write_text(json.dumps(analysis), encoding="utf-8")
    return tmp_path, analysis_path


def _packet_id_for(root: Path, disposition: str) -> str:
    index = json.loads((root / INDEX).read_text(encoding="utf-8"))
    return next(
        packet["packet_id"]
        for packet in index["packets"]
        if packet["preliminary_disposition"] == disposition
    )


def test_start_and_resume_load_without_recording_and_require_frozen_hashes(
    isolated_workbench: tuple[Path, Path],
) -> None:
    root, analysis_path = isolated_workbench
    before = hashlib.sha256((root / INDEX).read_bytes()).hexdigest()

    session = ReviewSession(root, analysis_path)

    assert session.progress()["human_reviewed"] == 0
    assert session.progress()["human_unreviewed"] == 150
    assert hashlib.sha256((root / INDEX).read_bytes()).hexdigest() == before
    assert validate_workbench(root)["human_review"]["human_reviewed"] == 0

    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    analysis["input_hashes"]["queue_sha256"] = "0" * 64
    analysis_path.write_text(json.dumps(analysis), encoding="utf-8")
    with pytest.raises(ReviewUIError, match="input hashes"):
        load_private_analysis(analysis_path, root)


def test_private_analysis_rule_version_matches_the_frozen_queue(
    isolated_workbench: tuple[Path, Path],
) -> None:
    root, analysis_path = isolated_workbench
    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    analysis["cases"][0]["rule_version"] = "changed-version"
    analysis_path.write_text(json.dumps(analysis), encoding="utf-8")

    with pytest.raises(ReviewUIError, match="Canonical metadata mismatch"):
        load_private_analysis(analysis_path, root)


def test_decision_mapping_distinguishes_ratify_revise_and_abstain() -> None:
    assert _expected_decision("LIKELY_FALSE_POSITIVE", "LIKELY_FALSE_POSITIVE") == (
        "RATIFY_LIKELY_FALSE_POSITIVE"
    )
    assert _expected_decision("NEEDS_MORE_EVIDENCE", "LIKELY_VALID") == "REVISE_LIKELY_VALID"
    assert _expected_decision("LIKELY_VALID", "UNABLE_TO_RATIFY") == "UNABLE_TO_RATIFY"


def test_one_explicit_packet_decision_is_saved_and_resume_skips_it(
    isolated_workbench: tuple[Path, Path],
) -> None:
    root, analysis_path = isolated_workbench
    session = ReviewSession(root, analysis_path)
    packet_id = _packet_id_for(root, "LIKELY_FALSE_POSITIVE")

    with pytest.raises(ReviewUIError, match="reviewer handle"):
        session.record(packet_id, "1", "", "HIGH")
    assert session.progress()["human_reviewed"] == 0

    result = session.record(
        packet_id,
        "1",
        "test-human-reviewer",
        "HIGH",
        "Synthetic explicit decision in isolated test.",
    )
    assert result["human_review"]["human_reviewed"] == 1
    assert result["human_review"]["human_unreviewed"] == 149
    with pytest.raises(ReviewUIError, match="explicit revision"):
        session.record(packet_id, "1", "test-human-reviewer", "HIGH")

    resumed = ReviewSession(root, analysis_path)
    assert resumed.progress()["human_reviewed"] == 1
    assert packet_id not in {row["packet"]["packet_id"] for row in resumed.packets("Unreviewed")}


def test_manual_revision_requires_replace_and_preserves_history(
    isolated_workbench: tuple[Path, Path],
) -> None:
    root, analysis_path = isolated_workbench
    session = ReviewSession(root, analysis_path)
    packet_id = _packet_id_for(root, "LIKELY_FALSE_POSITIVE")

    first = session.record(packet_id, "2", "test-human-reviewer", "MEDIUM")
    packet_after_first = next(item for item in first["packets"] if item["packet_id"] == packet_id)
    assert packet_after_first["human_decision"] == "REVISE_LIKELY_VALID"
    with pytest.raises(ReviewUIError, match="explicit revision"):
        session.record(packet_id, "3", "test-human-reviewer", "HIGH")

    revised = session.record(packet_id, "3", "test-human-reviewer", "HIGH", replace=True)
    packet = next(item for item in revised["packets"] if item["packet_id"] == packet_id)
    assert packet["human_decision"] == "RATIFY_LIKELY_FALSE_POSITIVE"
    assert len(packet["human_decision_history"]) == 1
    assert packet["human_decision_history"][0]["human_decision"] == "REVISE_LIKELY_VALID"


def test_priority_filters_navigation_and_skip_queue(
    isolated_workbench: tuple[Path, Path],
) -> None:
    root, analysis_path = isolated_workbench
    session = ReviewSession(root, analysis_path)
    priority_rows = session.packets("Priority")
    assert len(priority_rows) == 150
    assert [row["advisory"]["review_priority"] for row in priority_rows] == sorted(
        row["advisory"]["review_priority"] for row in priority_rows
    )

    first = priority_rows[0]["packet"]["packet_id"]
    second = session.next_packet(first, direction=1, skipped_ids={first})
    assert second is not None and second != first
    assert len(session.packets("P2 suspected")) == 21
    assert all(row["advisory"]["p2_suspected"] for row in session.packets("P2 suspected"))


def test_deferred_packets_stay_out_until_active_queue_is_exhausted() -> None:
    rows = [
        {"packet": {"packet_id": "CASE-1"}},
        {"packet": {"packet_id": "CASE-2"}},
    ]
    active, exhausted = _filter_deferred_rows(rows, "Priority", {"CASE-1"})
    assert [row["packet"]["packet_id"] for row in active] == ["CASE-2"]
    assert exhausted is False

    returned, exhausted = _filter_deferred_rows(rows, "Priority", {"CASE-1", "CASE-2"})
    assert returned == rows
    assert exhausted is True

    reviewed, exhausted = _filter_deferred_rows(rows, "Reviewed", {"CASE-1"})
    assert reviewed == rows
    assert exhausted is False


def test_queue_actions_continue_after_current_and_wrap_only_at_the_end() -> None:
    rows = [
        {"packet": {"packet_id": "CASE-1"}},
        {"packet": {"packet_id": "CASE-2"}},
        {"packet": {"packet_id": "CASE-3"}},
    ]
    assert _next_available_packet_id(rows, "CASE-2", {"CASE-1", "CASE-2"}) == "CASE-3"
    assert _next_available_packet_id(rows, "CASE-3", {"CASE-2", "CASE-3"}) == "CASE-1"
    assert _next_available_packet_id(rows, "CASE-2", {"CASE-1", "CASE-2", "CASE-3"}) is None


def test_note_edit_state_tracks_content_not_caret_or_navigation_keys() -> None:
    assert _note_changed("prepared rationale", "prepared rationale") is False
    assert _note_changed("prepared rationale", "edited rationale") is True


def test_note_draft_is_only_saved_for_acceptance_or_explicit_edit() -> None:
    assert _notes_for_decision("1", "visible AI draft", False) == "visible AI draft"
    assert _notes_for_decision("3", "visible AI draft", False) is None
    assert _notes_for_decision("3", "human-edited note", True) == "human-edited note"
    assert _notes_for_decision("1", "   ", False) is None


def test_source_expansion_and_raw_provenance_are_truthful() -> None:
    context = "\n".join(f"{line} | context" for line in range(1, 32))
    collapsed = _short_source(context)
    assert "... source context collapsed ..." in collapsed
    assert len(collapsed.splitlines()) < len(context.splitlines())
    matched = _raw_provenance_message(
        {
            "status": "RAW_RECORD_MATCHED",
            "bundle_file_present_locally": False,
            "audit_match": "EXACT_FINGERPRINT_RULE_PATH_LINE_MATCH",
        }
    )
    assert "audit metadata match" in matched
    assert "not present in this checkout" in matched
    matched_with_bundle = _raw_provenance_message(
        {
            "status": "RAW_RECORD_MATCHED",
            "bundle_file_present_locally": True,
            "audit_match": "EXACT_FINGERPRINT_RULE_PATH_LINE_MATCH",
        }
    )
    assert "does not parse or display it" in matched_with_bundle
    source_only = _raw_provenance_message(
        {"status": "SOURCE_CONTEXT_ONLY", "bundle_file_present_locally": False}
    )
    assert "unavailable locally" in source_only
    source_only_with_bundle = _raw_provenance_message(
        {"status": "SOURCE_CONTEXT_ONLY", "bundle_file_present_locally": True}
    )
    assert "has not been opened or validated" in source_only_with_bundle


def test_validation_failure_blocks_future_writes(
    isolated_workbench: tuple[Path, Path],
) -> None:
    root, analysis_path = isolated_workbench
    session = ReviewSession(root, analysis_path)
    sheet = root / "reports/evaluation-program/0.7-ground-truth/ratification/ratification-sheet.csv"
    sheet.write_text("broken", encoding="utf-8")

    with pytest.raises(ReviewUIError, match="validation failed"):
        session.record(
            _packet_id_for(root, "LIKELY_FALSE_POSITIVE"),
            "1",
            "test-human-reviewer",
            "HIGH",
        )
    assert session.blocked
