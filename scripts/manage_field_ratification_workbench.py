from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse


ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = Path("reports/evaluation-program/0.7-ground-truth")
QUEUE_RELATIVE = GROUND_TRUTH / "human-review-sample-v1.json"
PRELIMINARY_RELATIVE = GROUND_TRUTH / "field-adjudication-v1.json"
WORKBENCH_RELATIVE = GROUND_TRUTH / "ratification"
WORKBENCH_BASE_SHA = "07a437f6b3087082930ea110080705fb2cdeca91"
EXPECTED_PACKETS = 150
BATCH_SIZE = 15
BATCH_COUNT = 10

DECISIONS = (
    "RATIFY_LIKELY_VALID",
    "RATIFY_LIKELY_FALSE_POSITIVE",
    "RATIFY_NEEDS_MORE_EVIDENCE",
    "REVISE_LIKELY_VALID",
    "REVISE_LIKELY_FALSE_POSITIVE",
    "REVISE_NEEDS_MORE_EVIDENCE",
    "UNABLE_TO_RATIFY",
)
CONFIDENCES = ("HIGH", "MEDIUM", "LOW")
PRELIMINARY_DISPOSITIONS = (
    "LIKELY_VALID",
    "LIKELY_FALSE_POSITIVE",
    "NEEDS_MORE_EVIDENCE",
    "UNABLE_TO_DETERMINE",
)
HUMAN_FIELDS = (
    "human_decision",
    "human_confidence",
    "human_notes",
    "reviewer",
    "reviewed_at",
)
GENERIC_UNKNOWN = (
    "The original scan queue does not establish build/package inclusion, "
    "runtime reachability, or exploitability."
)
TEST_ROLE_ASSESSMENTS = {
    "INLINE_RUST_UNIT_TEST",
    "MIGRATION_TESTCASE_CONFIGURATION",
    "PYTHON_UNIT_TEST",
    "TEST_EXAMPLE_OR_FIXTURE",
    "TEST_PKI_RESOURCE",
}
CSV_FIELDS = (
    "packet_id",
    "finding_id",
    "rule_id",
    "rule_version",
    "repository",
    "repository_commit",
    "file",
    "line_start",
    "line_end",
    "preliminary_disposition",
    "preliminary_confidence",
    "preliminary_rationale",
    "raw_record_status",
    "raw_record_match",
    "source_context_available",
    "source_url",
    "evidence_summary",
    "case_relevant_unknowns",
    "build_inclusion",
    "configuration_activation",
    "runtime_reachability",
    "suspected_detector_issue",
    "human_decision",
    "human_confidence",
    "human_notes",
    "reviewer",
    "reviewed_at",
)

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:[a-z]:\\(?:users|documents and settings)\\|"
    r"\\\\[^\\\s]+\\users\\|/(?:users|home)/[^/\s]+/)"
)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
SECRET_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


def _source_path(root: Path, relative: Path) -> Path:
    return root / relative


def _output_dir(root: Path) -> Path:
    return _source_path(root, WORKBENCH_RELATIVE)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read JSON input {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return value


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_name = handle.name
            handle.write(content)
        os.replace(temporary_name, path)
    finally:
        if temporary_name and os.path.exists(temporary_name):
            os.unlink(temporary_name)


def _write_json(path: Path, value: Any) -> None:
    _atomic_write_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def _parse_source_link(source_url: str, expected_commit: str) -> dict[str, Any]:
    parsed = urlparse(source_url)
    parts = [unquote(part) for part in parsed.path.strip("/").split("/")]
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise ValueError(f"Source is not a pinned GitHub URL: {source_url}")
    if "blob" not in parts:
        raise ValueError(f"Source URL has no blob commit: {source_url}")
    blob_index = parts.index("blob")
    if blob_index < 2 or len(parts) <= blob_index + 2:
        raise ValueError(f"Source URL has no repository, commit, or file: {source_url}")
    repository = "/".join(parts[blob_index - 2 : blob_index])
    commit = parts[blob_index + 1]
    source_file = "/".join(parts[blob_index + 2 :])
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"Source URL commit is not a full SHA: {source_url}")
    if commit != expected_commit:
        raise ValueError(
            f"Source URL commit mismatch for {repository}/{source_file}: "
            f"{commit} != {expected_commit}"
        )
    match = re.search(r"L(\d+)(?:-L(\d+))?$", parsed.fragment)
    if not match:
        raise ValueError(f"Source URL has no exact line anchor: {source_url}")
    start = int(match.group(1))
    end = int(match.group(2) or start)
    if end < start:
        raise ValueError(f"Source URL line range is reversed: {source_url}")
    return {
        "repository": repository,
        "repository_commit": commit,
        "file": source_file,
        "line_start": start,
        "line_end": end,
    }


def _repository_identity(value: str) -> str:
    value = value.strip().rstrip("/")
    if value.startswith("https://github.com/"):
        value = value.removeprefix("https://github.com/")
    return value


def _load_source_packets(root: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    queue_path = _source_path(root, QUEUE_RELATIVE)
    preliminary_path = _source_path(root, PRELIMINARY_RELATIVE)
    queue = _read_json(queue_path)
    preliminary = _read_json(preliminary_path)
    queue_rows = queue.get("review_packets")
    preliminary_rows = preliminary.get("review_packets")
    if not isinstance(queue_rows, list) or not isinstance(preliminary_rows, list):
        raise ValueError("Both frozen inputs must contain a review_packets list")
    if len(queue_rows) != EXPECTED_PACKETS or len(preliminary_rows) != EXPECTED_PACKETS:
        raise ValueError(
            f"Frozen denominator must remain {EXPECTED_PACKETS}; found "
            f"{len(queue_rows)} queue rows and {len(preliminary_rows)} preliminary rows"
        )
    queue_by_id: dict[str, dict[str, Any]] = {}
    for packet in queue_rows:
        packet_id = packet.get("packet_id")
        if not isinstance(packet_id, str) or packet_id in queue_by_id:
            raise ValueError(f"Missing or duplicate queue packet ID: {packet_id}")
        queue_by_id[packet_id] = packet
    preliminary_ids: set[str] = set()
    source_records: list[dict[str, Any]] = []
    for source in preliminary_rows:
        packet_id = source.get("packet_id")
        if not isinstance(packet_id, str) or packet_id in preliminary_ids:
            raise ValueError(f"Missing or duplicate preliminary packet ID: {packet_id}")
        preliminary_ids.add(packet_id)
        queue_packet = queue_by_id.get(packet_id)
        if queue_packet is None:
            raise ValueError(f"Preliminary packet is absent from frozen queue: {packet_id}")
        evidence = source.get("evidence")
        if not isinstance(evidence, dict):
            raise ValueError(f"Missing source evidence for {packet_id}")
        campaign_record = evidence.get("campaign_finding_record")
        if not isinstance(campaign_record, dict) or campaign_record.get("status") not in {
            "EXACT_FINGERPRINT_RULE_PATH_LINE_MATCH",
            "RAW_REPORT_NOT_AVAILABLE_LOCALLY",
        }:
            raise ValueError(f"Unknown raw-record provenance state for {packet_id}")
        source_url = evidence.get("pinned_source_url")
        source_commit = evidence.get("source_commit_sha")
        source_file = evidence.get("source_path")
        source_line = evidence.get("source_line")
        if not isinstance(source_url, str) or not isinstance(source_commit, str):
            raise ValueError(f"Missing pinned source URL or commit for {packet_id}")
        parsed_link = _parse_source_link(source_url, source_commit)
        if parsed_link["file"] != source_file or parsed_link["line_start"] != source_line:
            raise ValueError(f"Pinned URL and source path/line disagree for {packet_id}")
        if queue_packet.get("finding_fingerprint_sha256") != source.get(
            "finding_fingerprint_sha256"
        ):
            raise ValueError(f"Queue fingerprint mismatch for {packet_id}")
        if queue_packet.get("rule_id") != source.get("rule_id"):
            raise ValueError(f"Queue rule mismatch for {packet_id}")
        if queue_packet.get("relative_path") != source_file:
            raise ValueError(f"Queue path mismatch for {packet_id}")
        if queue_packet.get("line") != source_line:
            raise ValueError(f"Queue line mismatch for {packet_id}")
        if queue_packet.get("commit_sha") != source_commit:
            raise ValueError(f"Queue commit mismatch for {packet_id}")
        if (
            _repository_identity(str(queue_packet.get("repository", "")))
            != parsed_link["repository"]
        ):
            raise ValueError(f"Queue repository mismatch for {packet_id}")
        if source.get("human_ratification") != "PENDING":
            raise ValueError(f"Frozen preliminary row is not pending for {packet_id}")
        if source.get("disposition") not in PRELIMINARY_DISPOSITIONS:
            raise ValueError(f"Unknown preliminary disposition for {packet_id}")
        if source.get("review_confidence") not in CONFIDENCES:
            raise ValueError(f"Unknown preliminary confidence for {packet_id}")
        source_records.append(source)
    if preliminary_ids != set(queue_by_id):
        raise ValueError("Preliminary packet IDs do not match the frozen queue IDs")
    if preliminary.get("human_adjudication_status") != "PENDING":
        raise ValueError("Frozen source report must keep human adjudication pending")
    hashes = {
        "queue_file": QUEUE_RELATIVE.as_posix(),
        "queue_sha256": _sha256(queue_path),
        "preliminary_file": PRELIMINARY_RELATIVE.as_posix(),
        "preliminary_sha256": _sha256(preliminary_path),
    }
    return queue, preliminary, {"records": source_records, "hashes": hashes}


def _source_unknowns(source: dict[str, Any]) -> list[str]:
    values = source.get("remaining_unknowns", [])
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError(f"Invalid remaining_unknowns for {source.get('packet_id')}")
    return list(values)


def _make_packet(source: dict[str, Any]) -> dict[str, Any]:
    evidence = source["evidence"]
    source_link = _parse_source_link(evidence["pinned_source_url"], evidence["source_commit_sha"])
    record = evidence.get("campaign_finding_record") or {}
    campaign_status = record.get("status")
    if campaign_status == "EXACT_FINGERPRINT_RULE_PATH_LINE_MATCH":
        raw_record_status = "RAW_RECORD_MATCHED"
    elif evidence.get("pinned_source_url"):
        raw_record_status = "SOURCE_CONTEXT_ONLY"
    else:
        raw_record_status = "RAW_RECORD_UNAVAILABLE"
    unknowns = _source_unknowns(source)
    case_unknowns = [value for value in unknowns if value != GENERIC_UNKNOWN]
    if not case_unknowns and unknowns:
        case_unknowns = unknowns
    triage = source.get("detector_triage")
    return {
        "packet_id": source["packet_id"],
        "finding_id": source["finding_id"],
        "finding_fingerprint_sha256": source["finding_fingerprint_sha256"],
        "rule_id": source["rule_id"],
        "rule_version": source["rule_version"],
        "scanner_release": source["scanner_release"],
        "scanner_source_commit": source["scanner_source_commit"],
        "scanner_source_commit_provenance": source["scanner_source_commit_provenance"],
        "repository": source_link["repository"],
        "repository_commit": source_link["repository_commit"],
        "file": source_link["file"],
        "line_start": source_link["line_start"],
        "line_end": source_link["line_end"],
        "source_url": evidence["pinned_source_url"],
        "source_role_assessment": evidence.get("source_role_assessment"),
        "preliminary_disposition": source["disposition"],
        "preliminary_confidence": source["review_confidence"],
        "preliminary_rationale": source["rationale"],
        "severity_as_reported": source.get("severity_as_reported"),
        "scanner_confidence_as_reported": source.get("scanner_confidence_as_reported"),
        "detector_assessment": source.get("detector_assessment"),
        "detector_assessment_note": source.get("detector_assessment_note"),
        "detector_triage": triage,
        "suspected_detector_issue": "P2_SUSPECTED" if triage == "P2_SUSPECTED" else "NONE",
        "raw_record_status": raw_record_status,
        "raw_record_available": raw_record_status == "RAW_RECORD_MATCHED",
        "raw_record_match": campaign_status,
        "raw_record_bundle_reference": record.get("bundle_reference"),
        "source_context_available": bool(evidence.get("pinned_source_url")),
        "evidence_summary": evidence.get("source_observation", ""),
        "remaining_unknowns": unknowns,
        "case_relevant_unknowns": case_unknowns,
        "build_inclusion": source.get("build_inclusion"),
        "configuration_activation": source.get("configuration_activation"),
        "runtime_reachability": source.get("runtime_reachability"),
        "human_decision": None,
        "human_confidence": None,
        "human_notes": None,
        "reviewer": None,
        "reviewed_at": None,
        "human_decision_history": [],
    }


def _packet_key(packet: dict[str, Any]) -> tuple[Any, ...]:
    p2_first = packet["suspected_detector_issue"] != "P2_SUSPECTED"
    disposition_order = {
        "NEEDS_MORE_EVIDENCE": 0,
        "LIKELY_VALID": 1,
        "LIKELY_FALSE_POSITIVE": 2,
        "UNABLE_TO_DETERMINE": 3,
    }
    return (
        p2_first,
        disposition_order[packet["preliminary_disposition"]],
        packet["rule_id"],
        packet["repository"].casefold(),
        packet["file"].casefold(),
        packet["line_start"],
        packet["packet_id"],
    )


def _decision_outcome(decision: str | None) -> str | None:
    if decision is None or decision == "UNABLE_TO_RATIFY":
        return "UNABLE_TO_RATIFY" if decision else None
    return decision.removeprefix("RATIFY_").removeprefix("REVISE_")


def _summarize(index: dict[str, Any]) -> dict[str, Any]:
    packets = index["packets"]
    reviewed = [packet for packet in packets if packet["human_decision"] is not None]
    decisions = [packet["human_decision"] for packet in reviewed]
    outcomes = collections.Counter(_decision_outcome(decision) for decision in decisions)
    confidence = collections.Counter(packet["human_confidence"] for packet in reviewed)
    status = (
        "0_150_NOT_STARTED"
        if not reviewed
        else "150_150_COMPLETE"
        if len(reviewed) == EXPECTED_PACKETS
        else "PARTIAL"
    )
    return {
        "status": status,
        "total": EXPECTED_PACKETS,
        "human_reviewed": len(reviewed),
        "human_unreviewed": EXPECTED_PACKETS - len(reviewed),
        "ratified_unchanged": sum(decision.startswith("RATIFY_") for decision in decisions),
        "revised": sum(decision.startswith("REVISE_") for decision in decisions),
        "human_outcomes": {
            "LIKELY_VALID": outcomes["LIKELY_VALID"],
            "LIKELY_FALSE_POSITIVE": outcomes["LIKELY_FALSE_POSITIVE"],
            "NEEDS_MORE_EVIDENCE": outcomes["NEEDS_MORE_EVIDENCE"],
            "UNABLE_TO_RATIFY": outcomes["UNABLE_TO_RATIFY"],
        },
        "human_confidence": {
            "HIGH": confidence["HIGH"],
            "MEDIUM": confidence["MEDIUM"],
            "LOW": confidence["LOW"],
        },
    }


def _duplicate_audit(packets: list[dict[str, Any]]) -> dict[str, Any]:
    def duplicate_values(key_function: Any) -> list[list[str]]:
        grouped: dict[Any, list[str]] = collections.defaultdict(list)
        for packet in packets:
            grouped[key_function(packet)].append(packet["packet_id"])
        return [sorted(ids) for ids in grouped.values() if len(ids) > 1]

    finding_groups = duplicate_values(lambda packet: packet["finding_id"])
    exact_location_groups = duplicate_values(
        lambda packet: (
            packet["repository"],
            packet["file"],
            packet["line_start"],
            packet["rule_id"],
        )
    )
    path_rule_groups = duplicate_values(
        lambda packet: (packet["repository"], packet["file"], packet["rule_id"])
    )
    return {
        "duplicate_finding_id_groups": finding_groups,
        "duplicate_exact_location_rule_groups": exact_location_groups,
        "repeated_repository_path_rule_group_count": len(path_rule_groups),
        "repeated_repository_path_rule_extra_rows": sum(
            len(group) - 1 for group in path_rule_groups
        ),
        "repeated_repository_path_rule_groups": path_rule_groups,
    }


def _consistency_flags(packets: list[dict[str, Any]]) -> list[dict[str, str]]:
    flags: list[dict[str, str]] = []
    for packet in packets:
        combined = (packet["preliminary_rationale"] + " " + packet["evidence_summary"]).casefold()
        role = packet.get("source_role_assessment") or ""
        disposition = packet["preliminary_disposition"]
        if disposition == "LIKELY_FALSE_POSITIVE" and any(
            phrase in combined
            for phrase in (
                "production path is active",
                "actively used in production",
                "production code is in scope",
            )
        ):
            flags.append({"packet_id": packet["packet_id"], "flag": "FP_WITH_PRODUCTION_ASSERTION"})
        if disposition == "LIKELY_VALID" and (
            role in TEST_ROLE_ASSESSMENTS or "FIXTURE" in role or "UNIT_TEST" in role
        ):
            flags.append({"packet_id": packet["packet_id"], "flag": "VALID_WITH_TEST_ROLE"})
        if disposition == "NEEDS_MORE_EVIDENCE" and any(
            phrase in combined
            for phrase in ("no additional evidence is needed", "fully conclusive")
        ):
            flags.append(
                {
                    "packet_id": packet["packet_id"],
                    "flag": "NEEDS_EVIDENCE_WITH_CONCLUSIVE_RATIONALE",
                }
            )
    return flags


def _p2_root_cause_name(category: str) -> str:
    lowered = category.casefold()
    if "test" in lowered and ("path" in lowered or "inline" in lowered):
        return "TEST_ROLE_RECOGNITION_GAP"
    if "tls" in lowered and "http-only" in lowered:
        return "PROTOCOL_CONDITIONAL_TLS_SKIP"
    return "UNCLASSIFIED_P2_REVIEW"


def _build_audit(packets: list[dict[str, Any]], review_summary: dict[str, Any]) -> dict[str, Any]:
    preliminary_counts = collections.Counter(
        packet["preliminary_disposition"] for packet in packets
    )
    raw_counts = collections.Counter(packet["raw_record_status"] for packet in packets)
    triage_counts = collections.Counter(packet["detector_triage"] for packet in packets)
    p2_ids = {
        packet["packet_id"]
        for packet in packets
        if packet["suspected_detector_issue"] == "P2_SUSPECTED"
    }
    reported_p2_count = review_summary.get("p2_suspected_packet_occurrences")
    categories = review_summary.get("p2_suspected_categories")
    if not isinstance(reported_p2_count, int) or reported_p2_count != len(p2_ids):
        raise ValueError("P2 occurrence count does not match the preliminary packet records")
    if not isinstance(categories, list):
        raise ValueError("The preliminary report has no P2-suspected category breakdown")
    root_groups: dict[str, dict[str, Any]] = {}
    categorized_ids: list[str] = []
    for category in categories:
        if not isinstance(category, dict):
            raise ValueError("Invalid P2-suspected category record")
        source_category = category.get("category")
        category_ids = category.get("packets")
        category_count = category.get("packet_count")
        if (
            not isinstance(source_category, str)
            or not isinstance(category_ids, list)
            or not all(isinstance(packet_id, str) for packet_id in category_ids)
            or category_count != len(category_ids)
        ):
            raise ValueError("Invalid P2-suspected category count or packet list")
        normalized = _p2_root_cause_name(source_category)
        group = root_groups.setdefault(
            normalized,
            {"occurrences": 0, "packet_ids": [], "source_categories": []},
        )
        group["occurrences"] += len(category_ids)
        group["packet_ids"].extend(category_ids)
        group["source_categories"].append(source_category)
        categorized_ids.extend(category_ids)
    if len(categorized_ids) != len(set(categorized_ids)):
        raise ValueError("A P2 packet appears in more than one suspected category")
    if set(categorized_ids) != p2_ids:
        raise ValueError("P2 suspected categories do not cover the P2 packet occurrences")
    p0_confirmed = review_summary.get("p0_confirmed")
    p1_confirmed = review_summary.get("p1_confirmed")
    if not isinstance(p0_confirmed, int) or not isinstance(p1_confirmed, int):
        raise ValueError("P0/P1 confirmation counts are missing from the preliminary report")
    return {
        "packet_count": len(packets),
        "unique_packet_id_count": len({packet["packet_id"] for packet in packets}),
        "duplicate_audit": _duplicate_audit(packets),
        "preliminary_disposition_counts": {
            key: preliminary_counts[key] for key in PRELIMINARY_DISPOSITIONS
        },
        "raw_record_status_counts": {
            key: raw_counts[key]
            for key in ("RAW_RECORD_MATCHED", "SOURCE_CONTEXT_ONLY", "RAW_RECORD_UNAVAILABLE")
        },
        "detector_triage_counts": {
            "NO_DEFECT_ESTABLISHED": triage_counts["NO_DEFECT_ESTABLISHED"],
            "UNASSESSED": triage_counts["UNASSESSED"],
            "P2_SUSPECTED": triage_counts["P2_SUSPECTED"],
        },
        "p0_confirmed": p0_confirmed,
        "p1_confirmed": p1_confirmed,
        "p2_suspected_occurrences": reported_p2_count,
        "p2_suspected_root_cause_count": len(root_groups),
        "p2_suspected_root_causes": {
            key: {
                "occurrences": value["occurrences"],
                "packet_ids": value["packet_ids"],
                "source_categories": value["source_categories"],
            }
            for key, value in sorted(root_groups.items())
        },
        "automated_consistency_heuristic_flags": _consistency_flags(packets),
    }


def _carry_human_decisions(
    new_packets: list[dict[str, Any]], previous: dict[str, Any], hashes: dict[str, str]
) -> None:
    if previous.get("input_hashes") != hashes:
        raise ValueError(
            "Frozen input hashes changed since the workbench was built. "
            "Refusing to rebuild over existing human decisions."
        )
    previous_packets = {packet["packet_id"]: packet for packet in previous.get("packets", [])}
    if set(previous_packets) != {packet["packet_id"] for packet in new_packets}:
        raise ValueError("Existing workbench packet IDs differ; refusing to drop decisions")
    for packet in new_packets:
        prior = previous_packets[packet["packet_id"]]
        for field in HUMAN_FIELDS:
            packet[field] = prior[field]
        packet["human_decision_history"] = prior.get("human_decision_history", [])


def _make_index(
    root: Path,
    source_records: list[dict[str, Any]],
    hashes: dict[str, str],
    review_summary: dict[str, Any],
    release_gates: dict[str, Any],
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    packets = sorted((_make_packet(source) for source in source_records), key=_packet_key)
    if previous is not None:
        _carry_human_decisions(packets, previous, hashes)
    index: dict[str, Any] = {
        "schema_version": "fuse_field_ratification_workbench_v1",
        "build_metadata": {
            "base_main_sha": WORKBENCH_BASE_SHA,
            "generator": "scripts/manage_field_ratification_workbench.py",
            "batch_count": BATCH_COUNT,
            "batch_size": BATCH_SIZE,
            "review_order": [
                "P2_SUSPECTED first",
                "remaining NEEDS_MORE_EVIDENCE",
                "remaining LIKELY_VALID",
                "remaining LIKELY_FALSE_POSITIVE",
                "remaining UNABLE_TO_DETERMINE",
                "rule, repository, path, line, packet ID as deterministic tie-breakers",
            ],
        },
        "input_hashes": hashes,
        "audit": _build_audit(packets, review_summary),
        "release_gates": release_gates,
        "human_decision_taxonomy": list(DECISIONS),
        "human_review": {},
        "batches": [],
        "packets": packets,
    }
    index["human_review"] = _summarize(index)
    index["batches"] = [
        {
            "batch": batch_number,
            "file": f"batches/batch-{batch_number:02d}.md",
            "packet_count": BATCH_SIZE,
            "packet_ids": [
                packet["packet_id"]
                for packet in packets[(batch_number - 1) * BATCH_SIZE : batch_number * BATCH_SIZE]
            ],
        }
        for batch_number in range(1, BATCH_COUNT + 1)
    ]
    return index


def _human_decision_line(packet: dict[str, Any]) -> str:
    if packet["human_decision"] is None:
        return "UNREVIEWED. Record one explicit decision with the single-packet command."
    return (
        f"{packet['human_decision']} / {packet['human_confidence']} / "
        f"{packet['reviewer']} / {packet['reviewed_at']}"
    )


def _render_batch(index: dict[str, Any], batch: dict[str, Any]) -> str:
    by_id = {packet["packet_id"]: packet for packet in index["packets"]}
    lines = [
        f"# Batch {batch['batch']:02d}: {batch['packet_count']} packets",
        "",
        f"Progress at this export: {index['human_review']['human_reviewed']}/150 reviewed.",
        "The order puts all P2-suspected occurrences first, then the remaining packets by",
        "preliminary disposition and deterministic rule/source ordering. These are not decisions.",
        "",
    ]
    for packet_id in batch["packet_ids"]:
        packet = by_id[packet_id]
        link_text = f"{packet['repository']} / {packet['file']}:{packet['line_start']}"
        lines.extend(
            [
                f"## {packet['packet_id']}",
                "",
                f"- Finding: {packet['finding_id']}",
                f"- Rule: {packet['rule_id']} {packet['rule_version']}",
                f"- Reported severity: {packet['severity_as_reported'] or 'not recorded'}",
                f"- Pinned source: [{link_text}]({packet['source_url']})",
                f"- Source role: {packet['source_role_assessment'] or 'not recorded'}",
                f"- Preliminary: {packet['preliminary_disposition']} / "
                f"{packet['preliminary_confidence']}",
                f"- Preliminary rationale: {packet['preliminary_rationale']}",
                f"- Source observation: {packet['evidence_summary'] or 'not recorded'}",
                f"- Raw evidence: {packet['raw_record_status']}",
                f"- Applicability: build {packet['build_inclusion']}; "
                f"configuration {packet['configuration_activation']}; "
                f"runtime {packet['runtime_reachability']}",
            ]
        )
        if packet["case_relevant_unknowns"]:
            lines.append("- Case-specific unknowns:")
            lines.extend(f"  - {value}" for value in packet["case_relevant_unknowns"])
        else:
            lines.append(
                "- Case-specific unknowns: none separately listed in the preliminary report."
            )
        triage = packet["suspected_detector_issue"]
        lines.append(
            f"- Detector triage: {triage}. This is a suspected candidate-level lead, "
            "not a confirmed defect."
            if triage == "P2_SUSPECTED"
            else f"- Detector triage: {triage}."
        )
        lines.append(f"- Human decision: {_human_decision_line(packet)}")
        if packet["human_notes"]:
            lines.append(f"- Human notes: {packet['human_notes']}")
        lines.append("")
    lines.extend(
        [
            "## Recording a decision",
            "",
            "Use scripts/record_field_ratification.py for one packet ID at a time. "
            "The index, CSV, summary, and cards are refreshed from the explicit record.",
            "",
        ]
    )
    return "\n".join(lines)


def _render_csv(index: dict[str, Any]) -> str:
    from io import StringIO

    buffer = StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for packet in index["packets"]:
        row = {field: packet.get(field) for field in CSV_FIELDS}
        row["source_context_available"] = str(packet["source_context_available"]).lower()
        row["case_relevant_unknowns"] = " | ".join(packet["case_relevant_unknowns"])
        writer.writerow({key: "" if value is None else value for key, value in row.items()})
    return buffer.getvalue()


def _render_summary(index: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": "fuse_field_ratification_summary_v1",
        "input_hashes": index["input_hashes"],
        "audit": index["audit"],
        "human_review": index["human_review"],
    }


def _render_p2_appendix(index: dict[str, Any]) -> str:
    groups = index["audit"]["p2_suspected_root_causes"]
    by_id = {packet["packet_id"]: packet for packet in index["packets"]}
    lines = [
        "# P2-suspected detector-triage appendix",
        "",
        "These are preliminary detector-review occurrences, not confirmed defects, vulnerabilities,",
        "or severity reassessments. Human review should determine whether to fix, document, or retain",
        "each conservative signal. The occurrence count is not an independent-defect count.",
        "",
        f"- P0 confirmed: {index['audit']['p0_confirmed']}",
        f"- P1 confirmed: {index['audit']['p1_confirmed']}",
        f"- P2-suspected packet occurrences: {index['audit']['p2_suspected_occurrences']}",
        f"- Grouped suspected root causes: {index['audit']['p2_suspected_root_cause_count']}",
        "",
    ]
    for root_cause, group in sorted(groups.items()):
        if root_cause == "TEST_ROLE_RECOGNITION_GAP":
            description = (
                "The source review grouped test PKI resources, inline Rust unit-test blocks, "
                "and migration test-case configuration."
            )
        elif root_cause == "PROTOCOL_CONDITIONAL_TLS_SKIP":
            description = (
                "The source review notes a FUSE003 TLS-verification signal on an HTTP-only "
                "branch, where no TLS handshake occurs."
            )
        else:
            description = "The source review marked this as an unclassified lead."
        target_categories = [
            f"- Source report category: {category}" for category in group["source_categories"]
        ]
        lines.extend(
            [
                f"## {root_cause}: {group['occurrences']} occurrence(s)",
                "",
                description,
                *target_categories,
                "",
                "| Packet | Rule | Pinned source |",
                "|---|---|---|",
            ]
        )
        for packet_id in group["packet_ids"]:
            packet = by_id[packet_id]
            target = f"{packet['repository']} / {packet['file']}:{packet['line_start']}"
            lines.append(
                f"| {packet_id} | {packet['rule_id']} {packet['rule_version']} | "
                f"[{target}]({packet['source_url']}) |"
            )
        lines.append("")
    lines.extend(
        [
            "## Systemic interpretation",
            "",
            "The test-role occurrences form one suspected pattern across source-role groups. "
            "The HTTP-only TLS skip is a separate suspected pattern. These groupings follow the "
            "preliminary report categories and remain triage hypotheses. They are not verified "
            "scanner defects.",
            "",
        ]
    )
    return "\n".join(lines)


def _render_consistency_audit(index: dict[str, Any]) -> str:
    audit = index["audit"]
    duplicates = audit["duplicate_audit"]
    flags = audit["automated_consistency_heuristic_flags"]
    lines = [
        "# Preliminary consistency and duplicate audit",
        "",
        "This is a deterministic structural and phrase-pattern audit of the frozen preliminary",
        "report. It does not replace human semantic review and does not validate vulnerability claims.",
        "",
        "## Duplicate check",
        "",
        f"- Packet IDs: {audit['unique_packet_id_count']}/150 unique.",
        f"- Duplicate finding-ID groups: {len(duplicates['duplicate_finding_id_groups'])}.",
        f"- Duplicate repository/path/line/rule groups: "
        f"{len(duplicates['duplicate_exact_location_rule_groups'])}.",
        f"- Repeated repository/path/rule groups across distinct lines: "
        f"{duplicates['repeated_repository_path_rule_group_count']} groups and "
        f"{duplicates['repeated_repository_path_rule_extra_rows']} additional rows.",
        "- Repeated file/rule groups do not reduce the 150-packet denominator.",
        "",
        "## Contradiction heuristic",
        "",
        "Checked for: likely-false-positive rationales asserting an active production path; likely-valid",
        "labels paired with an explicit test/fixture source role; and needs-more-evidence rationales",
        "stating that no additional evidence is needed or that the result is fully conclusive.",
        "",
        f"- Heuristic flags: {len(flags)}.",
    ]
    lines.extend(f"- {flag['packet_id']}: {flag['flag']}" for flag in flags)
    if not flags:
        lines.append("- No contradiction matched these narrow patterns.")
    lines.extend(
        [
            "",
            "A zero heuristic count is not a semantic approval. Reviewers must compare the source",
            "context, rule semantics, and preliminary rationale on each card.",
            "",
        ]
    )
    return "\n".join(lines)


def _render_readme(index: dict[str, Any]) -> str:
    audit = index["audit"]
    human = index["human_review"]
    dispositions = audit["preliminary_disposition_counts"]
    raw = audit["raw_record_status_counts"]
    gates = index["release_gates"]
    taxonomy = "\n".join(f"- {decision}" for decision in DECISIONS)
    return f"""# FUSE 0.7 human field-candidate ratification workbench

Status: {human["status"]}. Human reviewed {human["human_reviewed"]}/150; unreviewed {human["human_unreviewed"]}.

This workbench sits above the frozen 150-packet queue and AI-assisted preliminary source review.
It does not change either source file. A decision in this package is a maintainer's human
ratification of a candidate-level disposition. It is not a confirmed vulnerability, a field
precision estimate, or a claim about exploitability.

## Frozen inputs

- Queue: {index["input_hashes"]["queue_file"]}
- Queue SHA-256: {index["input_hashes"]["queue_sha256"]}
- Preliminary review: {index["input_hashes"]["preliminary_file"]}
- Preliminary review SHA-256: {index["input_hashes"]["preliminary_sha256"]}
- Workbench base main: {index["build_metadata"]["base_main_sha"]}
- Denominator: exactly 150 packet IDs. The builder stops if the queue or review has a different
  count or if IDs do not match.

The original queue, AI-assisted preliminary JSON and Markdown report, raw campaign reports, and
pinned repository commits remain source evidence. Keep them unchanged.

## Current preliminary and provenance counts

| Preliminary disposition | Packets |
|---|---:|
| Likely valid static signal | {dispositions["LIKELY_VALID"]} |
| Likely false positive | {dispositions["LIKELY_FALSE_POSITIVE"]} |
| Needs more evidence | {dispositions["NEEDS_MORE_EVIDENCE"]} |
| Unable to determine | {dispositions["UNABLE_TO_DETERMINE"]} |

| Source evidence | Packets |
|---|---:|
| Exact raw-record match | {raw["RAW_RECORD_MATCHED"]} |
| Pinned source context only, raw report unavailable locally | {raw["SOURCE_CONTEXT_ONLY"]} |
| Raw record and source context unavailable | {raw["RAW_RECORD_UNAVAILABLE"]} |

P2-suspected occurrences: {audit["p2_suspected_occurrences"]}, grouped into
{audit["p2_suspected_root_cause_count"]} suspected patterns. These are not confirmed defects.
P0 confirmed: {audit["p0_confirmed"]}. P1 confirmed: {audit["p1_confirmed"]}.

## Review order and batches

The batches contain 15 packets each, for 10 batches total. Review order is deterministic:

1. All P2-suspected occurrences.
2. Remaining needs-more-evidence packets.
3. Remaining likely-valid packets.
4. Remaining likely-false-positive packets.
5. Remaining unable-to-determine packets.
6. Rule, repository, path, line, then packet ID break ties.

This order prioritizes review work. It does not rank risk or alter preliminary outcomes.

- [Batch 01](batches/batch-01.md)
- [Batch 02](batches/batch-02.md)
- [Batch 03](batches/batch-03.md)
- [Batch 04](batches/batch-04.md)
- [Batch 05](batches/batch-05.md)
- [Batch 06](batches/batch-06.md)
- [Batch 07](batches/batch-07.md)
- [Batch 08](batches/batch-08.md)
- [Batch 09](batches/batch-09.md)
- [Batch 10](batches/batch-10.md)
- [P2 suspected detector-triage appendix](p2-detector-triage.md)
- [Duplicate and consistency audit](consistency-audit.md)
- [Machine-readable index](ratification-index.json)
- [Review sheet](ratification-sheet.csv)
- [Current summary](ratification-summary.json)
- [Index JSON Schema](ratification-index.schema.json)

## Human decision taxonomy

{taxonomy}

For a RATIFY decision, the suffix must match the preliminary disposition. Use a REVISE decision
when the human-selected disposition differs. UNABLE_TO_RATIFY is a completed review if the human
has inspected the packet but cannot support any of the other dispositions. Human confidence
describes confidence in the disposition, not severity.

## Recording one explicit decision

From the repository root, record one packet at a time:

~~~powershell
python scripts/record_field_ratification.py --packet FUSE-REVIEW-001 --decision RATIFY_LIKELY_FALSE_POSITIVE --confidence HIGH --reviewer shaxntanu --notes "State the evidence and reasoning reviewed."
~~~

Replace the example packet and decision with the actual human choice. The command requires one
packet ID, one taxonomy value, confidence, and reviewer. It does not infer or generate a
decision. Revisions require an explicit --replace for that single packet and preserve the prior
decision in its history. Reviewers should not copy secrets, private source, local paths, or
personal contact data into notes.

After a decision, the script refreshes the index, CSV, summary, and batch cards. The frozen source
files are never written by the recording command. Use the index as the canonical record; the CSV
is a generated view and direct edits to it will fail validation.

## Stable release gates

The source report records stable readiness as
{gates["stable_readiness_score"]} ({gates["stable_readiness_percent"]}). The human field gate is
{gates["field_review_gate"]}; independent RC2 feedback is {gates["independent_rc2_feedback"]}.
RC3 required: {gates["rc3_required"]}. The stable candidate was prepared:
{str(gates["stable_candidate_prepared"]).lower()}. This workbench does not close either evidence
gate. Do not prepare stable 0.7.0 while a mandatory gate remains open.
"""


def _render_outputs(index: dict[str, Any], output_dir: Path) -> None:
    _write_json(output_dir / "ratification-index.json", index)
    _write_json(output_dir / "ratification-summary.json", _render_summary(index))
    _atomic_write_text(output_dir / "ratification-sheet.csv", _render_csv(index))
    _atomic_write_text(output_dir / "README.md", _render_readme(index))
    _atomic_write_text(output_dir / "p2-detector-triage.md", _render_p2_appendix(index))
    _atomic_write_text(output_dir / "consistency-audit.md", _render_consistency_audit(index))
    for batch in index["batches"]:
        _atomic_write_text(output_dir / batch["file"], _render_batch(index, batch))


def _load_index(root: Path) -> dict[str, Any]:
    return _read_json(_output_dir(root) / "ratification-index.json")


def build_workbench(root: Path = ROOT) -> dict[str, Any]:
    _, preliminary, data = _load_source_packets(root)
    review_summary = preliminary.get("review_summary")
    release_gates = preliminary.get("release_gates")
    if not isinstance(review_summary, dict) or not isinstance(release_gates, dict):
        raise ValueError("The preliminary report must include review_summary and release_gates")
    output_dir = _output_dir(root)
    previous_path = output_dir / "ratification-index.json"
    previous = _read_json(previous_path) if previous_path.exists() else None
    index = _make_index(
        root,
        data["records"],
        data["hashes"],
        review_summary,
        release_gates,
        previous,
    )
    _render_outputs(index, output_dir)
    validate_workbench(root)
    return index


def _validate_reviewer(reviewer: Any) -> str:
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("A reviewer name or handle is required")
    reviewer = reviewer.strip()
    if len(reviewer) > 100 or _privacy_findings(reviewer):
        raise ValueError("Reviewer must be a short name or handle without private contact data")
    if re.search(r"\b(?:ai|codex|openai|assistant|agent|bot)\b", reviewer, re.IGNORECASE):
        raise ValueError("Automated agents cannot be recorded as human reviewers")
    return reviewer


def _validate_human_packet(packet: dict[str, Any]) -> None:
    decision = packet["human_decision"]
    values = [packet[field] for field in HUMAN_FIELDS]
    if decision is None:
        if any(value is not None for value in values):
            raise ValueError(f"Partial human record for {packet['packet_id']}")
        return
    if decision not in DECISIONS:
        raise ValueError(f"Invalid human decision for {packet['packet_id']}: {decision}")
    if packet["human_confidence"] not in CONFIDENCES:
        raise ValueError(f"Invalid human confidence for {packet['packet_id']}")
    _validate_reviewer(packet["reviewer"])
    if not packet["reviewed_at"]:
        raise ValueError(f"Human reviewer and time are required for {packet['packet_id']}")
    if decision.startswith("RATIFY_"):
        suffix = decision.removeprefix("RATIFY_")
        if suffix != packet["preliminary_disposition"]:
            raise ValueError(
                f"{packet['packet_id']} cannot ratify a different preliminary label; "
                "use the matching REVISE decision"
            )
    if decision.startswith("REVISE_"):
        suffix = decision.removeprefix("REVISE_")
        if suffix == packet["preliminary_disposition"]:
            raise ValueError(
                f"{packet['packet_id']} selects the preliminary label; use the matching RATIFY decision"
            )


def _validate_index_structure(index: dict[str, Any]) -> None:
    if index.get("schema_version") != "fuse_field_ratification_workbench_v1":
        raise ValueError("Unexpected ratification index schema_version")
    packets = index.get("packets")
    if not isinstance(packets, list) or len(packets) != EXPECTED_PACKETS:
        raise ValueError(f"Ratification index must contain exactly {EXPECTED_PACKETS} packets")
    ids = [packet.get("packet_id") for packet in packets]
    if len(set(ids)) != EXPECTED_PACKETS:
        raise ValueError("Ratification packet IDs must be unique")
    for packet in packets:
        _validate_human_packet(packet)
    if index.get("human_review") != _summarize(index):
        raise ValueError("Human-review summary is stale")


def _privacy_findings(text: str) -> list[str]:
    findings = []
    if LOCAL_PATH_RE.search(text):
        findings.append("absolute local path")
    if EMAIL_RE.search(text):
        findings.append("email address")
    if SECRET_RE.search(text):
        findings.append("credential/token pattern")
    return findings


def validate_workbench(root: Path = ROOT) -> dict[str, Any]:
    output_dir = _output_dir(root)
    index = _load_index(root)
    _validate_index_structure(index)
    _, preliminary, source_data = _load_source_packets(root)
    if index.get("input_hashes") != source_data["hashes"]:
        raise ValueError("Ratification index source hashes do not match the frozen inputs")
    if len(preliminary["review_packets"]) != EXPECTED_PACKETS:
        raise ValueError("Preliminary report denominator changed")
    if index.get("audit") != _build_audit(index["packets"], preliminary["review_summary"]):
        raise ValueError("Workbench audit counts do not match the preliminary source summary")
    if index.get("release_gates") != preliminary.get("release_gates"):
        raise ValueError("Workbench release gates do not match the preliminary source report")
    source_by_id = {record["packet_id"]: record for record in source_data["records"]}
    for packet in index["packets"]:
        source = source_by_id[packet["packet_id"]]
        if packet["preliminary_disposition"] != source["disposition"]:
            raise ValueError(f"Preliminary disposition changed for {packet['packet_id']}")
        if packet["preliminary_confidence"] != source["review_confidence"]:
            raise ValueError(f"Preliminary confidence changed for {packet['packet_id']}")
        if packet["preliminary_rationale"] != source["rationale"]:
            raise ValueError(f"Preliminary rationale changed for {packet['packet_id']}")
        if packet["remaining_unknowns"] != source["remaining_unknowns"]:
            raise ValueError(f"Preliminary unknowns changed for {packet['packet_id']}")
    schema_path = output_dir / "ratification-index.schema.json"
    schema = _read_json(schema_path)
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:
        raise RuntimeError(
            "Install the project test extra to validate the workbench JSON Schema"
        ) from exc
    Draft202012Validator.check_schema(schema)
    errors = sorted(
        Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(index),
        key=lambda error: list(error.absolute_path),
    )
    if errors:
        raise ValueError(
            "Ratification index failed JSON Schema validation: "
            + "; ".join(error.message for error in errors[:8])
        )
    summary_path = output_dir / "ratification-summary.json"
    if _read_json(summary_path) != _render_summary(index):
        raise ValueError("Ratification summary does not match the index")
    csv_path = output_dir / "ratification-sheet.csv"
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        sheet_rows = list(csv.DictReader(handle))
    if len(sheet_rows) != EXPECTED_PACKETS:
        raise ValueError(f"CSV must contain {EXPECTED_PACKETS} data rows")
    ids = [packet["packet_id"] for packet in index["packets"]]
    if {row["packet_id"] for row in sheet_rows} != set(ids):
        raise ValueError("CSV packet IDs differ from the index")
    csv_by_id = {row["packet_id"]: row for row in sheet_rows}
    for packet in index["packets"]:
        row = csv_by_id[packet["packet_id"]]
        for field in CSV_FIELDS:
            expected = packet.get(field)
            if field == "source_context_available":
                expected = str(expected).lower()
            elif field == "case_relevant_unknowns":
                expected = " | ".join(expected)
            elif expected is None:
                expected = ""
            else:
                expected = str(expected)
            if row[field] != expected:
                raise ValueError(f"CSV {field} mismatch for {packet['packet_id']}")
    covered: list[str] = []
    for batch in index["batches"]:
        batch_path = output_dir / batch["file"]
        content = batch_path.read_text(encoding="utf-8")
        packet_ids = re.findall(r"^## (FUSE-REVIEW-\d+)$", content, re.MULTILINE)
        if len(packet_ids) != BATCH_SIZE:
            raise ValueError(f"{batch['file']} must contain {BATCH_SIZE} review cards")
        if packet_ids != batch["packet_ids"]:
            raise ValueError(f"Batch card IDs do not match the index in {batch['file']}")
        covered.extend(packet_ids)
    if len(covered) != EXPECTED_PACKETS or len(set(covered)) != EXPECTED_PACKETS:
        raise ValueError("Batches must cover every packet exactly once")
    for packet in index["packets"]:
        parsed = _parse_source_link(packet["source_url"], packet["repository_commit"])
        if parsed["repository"] != packet["repository"] or parsed["file"] != packet["file"]:
            raise ValueError(f"Pinned source link mismatch for {packet['packet_id']}")
    for path in output_dir.rglob("*"):
        if path.is_file():
            findings = _privacy_findings(path.read_text(encoding="utf-8"))
            if findings:
                raise ValueError(
                    f"Privacy check found {', '.join(findings)} in "
                    f"{path.relative_to(root).as_posix()}"
                )
    return {
        "packet_count": len(index["packets"]),
        "batch_count": len(index["batches"]),
        "human_review": index["human_review"],
        "input_hashes": index["input_hashes"],
        "json_schema": "valid",
        "csv_consistency": "valid",
        "pinned_links": "valid",
        "privacy": "clear",
    }


def _validate_notes(notes: str | None) -> str | None:
    if notes is None or not notes.strip():
        return None
    notes = notes.strip()
    if len(notes) > 2000:
        raise ValueError("Human notes must be 2000 characters or fewer")
    findings = _privacy_findings(notes)
    if findings:
        raise ValueError(f"Human notes contain disallowed {', '.join(findings)}")
    return notes


def record_decision(
    root: Path,
    packet_id: str,
    decision: str,
    confidence: str,
    reviewer: str,
    notes: str | None = None,
    reviewed_at: str | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    if decision not in DECISIONS:
        raise ValueError(f"Decision must be one of: {', '.join(DECISIONS)}")
    if confidence not in CONFIDENCES:
        raise ValueError(f"Confidence must be one of: {', '.join(CONFIDENCES)}")
    reviewer = _validate_reviewer(reviewer)
    notes = _validate_notes(notes)
    if reviewed_at is None:
        reviewed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    else:
        try:
            parsed_time = datetime.fromisoformat(reviewed_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("reviewed_at must be an ISO 8601 timestamp") from exc
        if parsed_time.tzinfo is None:
            raise ValueError("reviewed_at must include a timezone")
        reviewed_at = parsed_time.astimezone(timezone.utc).isoformat(timespec="seconds")
    validate_workbench(root)
    index = _load_index(root)
    _validate_index_structure(index)
    matches = [packet for packet in index["packets"] if packet["packet_id"] == packet_id]
    if len(matches) != 1:
        raise ValueError(f"Unknown packet ID: {packet_id}")
    packet = matches[0]
    if packet["human_decision"] is not None and not replace:
        raise ValueError(f"{packet_id} already has a decision; use --replace to revise it")
    if decision.startswith("RATIFY_"):
        if decision.removeprefix("RATIFY_") != packet["preliminary_disposition"]:
            raise ValueError("A RATIFY decision must match the preliminary disposition")
    if decision.startswith("REVISE_"):
        if decision.removeprefix("REVISE_") == packet["preliminary_disposition"]:
            raise ValueError(
                "Use the matching RATIFY decision when retaining the preliminary label"
            )
    if packet["human_decision"] is not None:
        packet["human_decision_history"].append({field: packet[field] for field in HUMAN_FIELDS})
    packet.update(
        {
            "human_decision": decision,
            "human_confidence": confidence,
            "human_notes": notes,
            "reviewer": reviewer,
            "reviewed_at": reviewed_at,
        }
    )
    index["human_review"] = _summarize(index)
    _validate_index_structure(index)
    _render_outputs(index, _output_dir(root))
    validate_workbench(root)
    return index


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build and validate a separate 150-packet human field-ratification workbench."
    )
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("build", help="Build deterministic review artifacts from frozen inputs.")
    subparsers.add_parser(
        "validate", help="Validate the current index, CSV, cards, links, and privacy."
    )
    record = subparsers.add_parser("record", help="Record one explicitly supplied human decision.")
    record.add_argument("--packet", required=True)
    record.add_argument("--decision", required=True, choices=DECISIONS)
    record.add_argument("--confidence", required=True, choices=CONFIDENCES)
    record.add_argument("--reviewer", required=True)
    record.add_argument("--notes")
    record.add_argument("--reviewed-at")
    record.add_argument(
        "--replace",
        action="store_true",
        help="Replace this one packet's decision and retain its prior record in history.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "build":
            index = build_workbench(args.root)
            result = {
                "built": True,
                "packets": len(index["packets"]),
                "batches": len(index["batches"]),
                "human_review": index["human_review"],
                "input_hashes": index["input_hashes"],
            }
        elif args.command == "validate":
            result = validate_workbench(args.root)
        else:
            index = record_decision(
                root=args.root,
                packet_id=args.packet,
                decision=args.decision,
                confidence=args.confidence,
                reviewer=args.reviewer,
                notes=args.notes,
                reviewed_at=args.reviewed_at,
                replace=args.replace,
            )
            result = {
                "recorded_packet": args.packet,
                "human_review": index["human_review"],
            }
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"field ratification workbench: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
