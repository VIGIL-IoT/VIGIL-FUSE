"""Validate independent reviewer forms and create a disagreement-only queue."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
from typing import Any

REVIEW_FIELDS = (
    "case_id",
    "rule_id",
    "decision",
    "reason",
    "evidence_url_and_lines",
    "confidence",
    "applicability",
    "reviewer_id",
)
DECISIONS = {"supported", "unsupported", "uncertain", "not applicable"}
CONFIDENCES = {"high", "medium", "low"}
SAFE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,127}\Z")
MAX_INPUT_BYTES = 8 * 1024 * 1024
RESPONSE_FIELDS = (
    "decision",
    "reason",
    "evidence_url_and_lines",
    "confidence",
    "applicability",
)
ADJUDICATION_FIELDS = (
    "case_id",
    "rule_id",
    "reviewer_a_decision",
    "reviewer_b_decision",
    "decision_disagreement",
    "applicability_disagreement",
    "adjudicated_decision",
    "adjudicated_applicability",
    "adjudication_reason",
    "adjudicator_id",
    "unresolved",
)


def _read_bounded(path: Path, role: str) -> bytes:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
    except OSError as error:
        raise ValueError(f"Cannot read {role}: {path}") from error
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"{role} exceeds the {MAX_INPUT_BYTES}-byte input limit")
    return raw


class _DuplicateJSONKeyError(ValueError):
    pass


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJSONKeyError("Cases JSON contains a duplicate object key")
        result[key] = value
    return result


def _expected_pairs(cases_path: Path) -> tuple[set[tuple[str, str]], str]:
    try:
        raw = _read_bounded(cases_path, "cases JSON")
        payload = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_reject_duplicate_json_keys)
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        _DuplicateJSONKeyError,
    ) as error:
        raise ValueError(f"Cannot parse cases JSON: {cases_path}") from error
    cases = payload.get("cases") if isinstance(payload, dict) else None
    if not isinstance(cases, list) or not cases:
        raise ValueError("Cases JSON must contain a nonempty cases list")

    case_ids: set[str] = set()
    expected: set[tuple[str, str]] = set()
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("Each case must be an object")
        case_id = case.get("case_id")
        scope = case.get("scope")
        if not isinstance(case_id, str) or SAFE_TOKEN.fullmatch(case_id.strip()) is None:
            raise ValueError("Each case must have a safe, nonempty case_id")
        case_id = case_id.strip()
        if case_id in case_ids:
            raise ValueError(f"Duplicate case_id in cases JSON: {case_id}")
        case_ids.add(case_id)
        if not isinstance(scope, list) or not scope:
            raise ValueError(f"Case {case_id} must have a nonempty rule scope")
        if any(
            not isinstance(rule_id, str) or SAFE_TOKEN.fullmatch(rule_id.strip()) is None
            for rule_id in scope
        ):
            raise ValueError(f"Case {case_id} contains an invalid rule ID")
        normalized_scope = [rule_id.strip() for rule_id in scope]
        if len(normalized_scope) != len(set(normalized_scope)):
            raise ValueError(f"Case {case_id} contains duplicate rule IDs")
        expected.update((case_id, rule_id) for rule_id in normalized_scope)
    return expected, hashlib.sha256(raw).hexdigest()


def _normalized(value: str) -> str:
    return " ".join(value.casefold().split())


def _reject_wide_csv_records(text: str, role: str) -> None:
    """Reject records with too many fields before csv materializes their columns."""
    max_columns = len(REVIEW_FIELDS)
    field_count = 1
    at_field_start = True
    in_quotes = False
    index = 0

    while index < len(text):
        char = text[index]
        if in_quotes:
            if char == '"':
                if index + 1 < len(text) and text[index + 1] == '"':
                    index += 2
                    continue
                in_quotes = False
            index += 1
            continue

        if char == ",":
            field_count += 1
            if field_count > max_columns:
                raise ValueError(f"{role} form record exceeds the {max_columns}-column limit")
            at_field_start = True
        elif char in "\r\n":
            field_count = 1
            at_field_start = True
        elif char == '"' and at_field_start:
            in_quotes = True
            at_field_start = False
        else:
            at_field_start = False
        index += 1


def _read_form(
    path: Path, expected: set[tuple[str, str]], role: str
) -> tuple[dict[tuple[str, str], dict[str, str]], str, str]:
    try:
        raw = _read_bounded(path, f"{role} form")
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError(f"Cannot read {role} form as UTF-8: {path}") from error

    _reject_wide_csv_records(text, role)

    rows: dict[tuple[str, str], dict[str, str]] = {}
    reviewer_ids: set[str] = set()
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if tuple(reader.fieldnames or ()) != REVIEW_FIELDS:
            raise ValueError(f"{role} form has an unexpected header")
        for row_number, raw_row in enumerate(reader, start=2):
            if None in raw_row or any(raw_row.get(field) is None for field in REVIEW_FIELDS):
                raise ValueError(f"{role} form row {row_number} has the wrong number of columns")
            row = {field: raw_row[field].strip() for field in REVIEW_FIELDS}
            if any(not row[field] for field in REVIEW_FIELDS):
                raise ValueError(f"{role} form row {row_number} has a blank required field")
            key = (row["case_id"], row["rule_id"])
            if key in rows:
                raise ValueError(f"{role} form contains duplicate case/rule pair: {key}")
            decision = _normalized(row["decision"])
            if decision not in DECISIONS:
                raise ValueError(f"{role} form row {row_number} has an invalid decision")
            confidence = _normalized(row["confidence"])
            if confidence not in CONFIDENCES:
                raise ValueError(f"{role} form row {row_number} has invalid confidence")
            row["decision"] = decision
            row["confidence"] = confidence
            rows[key] = row
            reviewer_ids.add(_normalized(row["reviewer_id"]))
    except csv.Error as error:
        raise ValueError(f"Cannot parse {role} form CSV: {path}") from error

    if len(reviewer_ids) != 1:
        raise ValueError(f"{role} form must use one consistent reviewer ID")
    if set(rows) != expected:
        missing = len(expected - set(rows))
        extra = len(set(rows) - expected)
        raise ValueError(
            f"{role} form does not match the frozen cases and rule scope "
            f"(missing pairs: {missing}, extra pairs: {extra})"
        )
    reviewer_id = next(iter(reviewer_ids))
    return rows, reviewer_id, hashlib.sha256(raw).hexdigest()


def _csv_text(fields: tuple[str, ...], rows: list[dict[str, Any]]) -> str:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def compare_reviews(
    cases_path: Path,
    reviewer_a_path: Path,
    reviewer_b_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    """Validate two complete forms and write hashes, disagreements, and a blank adjudication form."""
    expected, case_manifest_hash = _expected_pairs(cases_path)
    reviewer_a, reviewer_a_id, reviewer_a_hash = _read_form(reviewer_a_path, expected, "Reviewer A")
    reviewer_b, reviewer_b_id, reviewer_b_hash = _read_form(reviewer_b_path, expected, "Reviewer B")
    if reviewer_a_id == reviewer_b_id:
        raise ValueError("Reviewer A and Reviewer B must have distinct reviewer IDs")

    disagreements: list[dict[str, Any]] = []
    adjudication_rows: list[dict[str, str]] = []
    decision_agreements = 0
    decision_disagreements = 0
    applicability_disagreements = 0
    for case_id, rule_id in sorted(expected):
        key = (case_id, rule_id)
        response_a = reviewer_a[key]
        response_b = reviewer_b[key]
        decision_differs = response_a["decision"] != response_b["decision"]
        applicability_differs = _normalized(response_a["applicability"]) != _normalized(
            response_b["applicability"]
        )
        if decision_differs:
            decision_disagreements += 1
        else:
            decision_agreements += 1
        if applicability_differs:
            applicability_disagreements += 1
        if not decision_differs and not applicability_differs:
            continue

        disagreements.append(
            {
                "case_id": case_id,
                "rule_id": rule_id,
                "decision_disagreement": decision_differs,
                "applicability_disagreement": applicability_differs,
                "reviewer_a": {field: response_a[field] for field in RESPONSE_FIELDS},
                "reviewer_b": {field: response_b[field] for field in RESPONSE_FIELDS},
            }
        )
        adjudication_rows.append(
            {
                "case_id": case_id,
                "rule_id": rule_id,
                "reviewer_a_decision": response_a["decision"],
                "reviewer_b_decision": response_b["decision"],
                "decision_disagreement": str(decision_differs).lower(),
                "applicability_disagreement": str(applicability_differs).lower(),
                "adjudicated_decision": "",
                "adjudicated_applicability": "",
                "adjudication_reason": "",
                "adjudicator_id": "",
                "unresolved": "",
            }
        )

    summary = {
        "schema_version": "fuse_independent_review_comparison_v1",
        "expected_pairs": len(expected),
        "case_count": len({case_id for case_id, _ in expected}),
        "decision_agreements": decision_agreements,
        "decision_disagreements": decision_disagreements,
        "applicability_disagreements": applicability_disagreements,
        "adjudication_queue_count": len(disagreements),
        "reviewer_a_form_sha256": reviewer_a_hash,
        "reviewer_b_form_sha256": reviewer_b_hash,
        "case_manifest_sha256": case_manifest_hash,
        "accuracy_metrics_generated": False,
    }
    queue = {
        "schema_version": "fuse_independent_review_disagreements_v1",
        "reviewer_a_form_sha256": reviewer_a_hash,
        "reviewer_b_form_sha256": reviewer_b_hash,
        "case_manifest_sha256": case_manifest_hash,
        "disagreements": disagreements,
    }
    summary_text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    queue_text = json.dumps(queue, indent=2, sort_keys=True) + "\n"
    adjudication_text = _csv_text(ADJUDICATION_FIELDS, adjudication_rows)

    output_dir.mkdir(parents=True, exist_ok=False)
    (output_dir / "summary.json").write_text(summary_text, encoding="utf-8")
    (output_dir / "disagreements.json").write_text(queue_text, encoding="utf-8")
    (output_dir / "adjudication.csv").write_text(adjudication_text, encoding="utf-8", newline="")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--reviewer-a", type=Path, required=True)
    parser.add_argument("--reviewer-b", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="A new output directory")
    args = parser.parse_args()
    try:
        summary = compare_reviews(args.cases, args.reviewer_a, args.reviewer_b, args.output)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
