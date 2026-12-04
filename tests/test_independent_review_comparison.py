import csv
import hashlib
import json

import pytest

from scripts.compare_independent_reviews import compare_reviews
from scripts import compare_independent_reviews


FIELDS = [
    "case_id",
    "rule_id",
    "decision",
    "reason",
    "evidence_url_and_lines",
    "confidence",
    "applicability",
    "reviewer_id",
]
EXPECTED_KEYS = [("case-a", "FUSE001"), ("case-b", "FUSE001"), ("case-b", "FUSE004")]


def _write_cases(path):
    payload = {
        "cases": [
            {"case_id": "case-a", "scope": ["FUSE001"]},
            {"case_id": "case-b", "scope": ["FUSE001", "FUSE004"]},
        ]
    }
    path.write_text(" \n" + json.dumps(payload, indent=2) + "\t\n", encoding="utf-8")


def _write_form(path, reviewer_id, changes=None):
    changes = changes or {}
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        for case_id, rule_id in EXPECTED_KEYS:
            row = {
                "case_id": case_id,
                "rule_id": rule_id,
                "decision": "supported",
                "reason": "Condition is present in the pinned source.",
                "evidence_url_and_lines": "https://example.invalid/source.c#L3-L5",
                "confidence": "high",
                "applicability": "unknown",
                "reviewer_id": reviewer_id,
            }
            row.update(changes.get((case_id, rule_id), {}))
            writer.writerow(row)


def test_complete_forms_create_only_disagreement_queue_and_preserve_inputs(tmp_path):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    _write_form(reviewer_a, "reviewer-a")
    _write_form(
        reviewer_b,
        "reviewer-b",
        {
            ("case-b", "FUSE004"): {
                "decision": "uncertain",
                "applicability": "candidate",
                "reason": "The selected build is not available.",
            }
        },
    )
    original_a = reviewer_a.read_bytes()
    original_b = reviewer_b.read_bytes()

    output = tmp_path / "comparison-001"
    summary = compare_reviews(cases, reviewer_a, reviewer_b, output)

    assert summary["expected_pairs"] == 3
    assert summary["decision_agreements"] == 2
    assert summary["decision_disagreements"] == 1
    assert summary["applicability_disagreements"] == 1
    assert summary["adjudication_queue_count"] == 1
    assert summary["accuracy_metrics_generated"] is False
    case_manifest_hash = hashlib.sha256(cases.read_bytes()).hexdigest()
    assert summary["case_manifest_sha256"] == case_manifest_hash
    assert reviewer_a.read_bytes() == original_a
    assert reviewer_b.read_bytes() == original_b

    queue = json.loads((output / "disagreements.json").read_text(encoding="utf-8"))
    assert queue["case_manifest_sha256"] == case_manifest_hash
    assert len(queue["disagreements"]) == 1
    queued = queue["disagreements"][0]
    assert (queued["case_id"], queued["rule_id"]) == ("case-b", "FUSE004")
    assert queued["reviewer_a"]["decision"] == "supported"
    assert queued["reviewer_b"]["decision"] == "uncertain"
    assert queued["reviewer_b"]["reason"] == "The selected build is not available."

    with (output / "adjudication.csv").open(newline="", encoding="utf-8") as stream:
        adjudication = list(csv.DictReader(stream))
    assert len(adjudication) == 1
    assert adjudication[0]["case_id"] == "case-b"
    assert adjudication[0]["adjudicated_decision"] == ""
    assert adjudication[0]["adjudication_reason"] == ""


@pytest.mark.parametrize(
    "mutate",
    [
        lambda rows: rows[:-1],
        lambda rows: [*rows, rows[0]],
        lambda rows: [{**rows[0], "decision": "maybe"}, *rows[1:]],
        lambda rows: [{**rows[0], "confidence": "certain"}, *rows[1:]],
        lambda rows: [{**rows[0], "decision": ""}, *rows[1:]],
        lambda rows: [{**rows[0], "reason": ""}, *rows[1:]],
    ],
    ids=[
        "missing-pair",
        "duplicate-pair",
        "invalid-decision",
        "invalid-confidence",
        "blank-decision",
        "blank-reason",
    ],
)
def test_invalid_or_incomplete_form_is_rejected(tmp_path, mutate):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    _write_form(reviewer_a, "reviewer-a")
    _write_form(reviewer_b, "reviewer-b")

    with reviewer_b.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    rows = mutate(rows)
    with reviewer_b.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(ValueError):
        compare_reviews(cases, reviewer_a, reviewer_b, tmp_path / "comparison")


def test_same_reviewer_cannot_submit_both_forms(tmp_path):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    _write_form(reviewer_a, "same-person")
    _write_form(reviewer_b, "same-person")

    with pytest.raises(ValueError, match="distinct reviewer IDs"):
        compare_reviews(cases, reviewer_a, reviewer_b, tmp_path / "comparison")


def test_existing_output_directory_is_never_overwritten(tmp_path):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    output = tmp_path / "comparison"
    output.mkdir()
    sentinel = output / "existing.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    _write_cases(cases)
    _write_form(reviewer_a, "reviewer-a")
    _write_form(reviewer_b, "reviewer-b")

    with pytest.raises(FileExistsError):
        compare_reviews(cases, reviewer_a, reviewer_b, output)

    assert sentinel.read_text(encoding="utf-8") == "preserve"


def test_case_id_cannot_inject_a_spreadsheet_formula(tmp_path):
    cases = tmp_path / "cases.json"
    cases.write_text(
        json.dumps({"cases": [{"case_id": "=1+1", "scope": ["FUSE001"]}]}),
        encoding="utf-8",
    )
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_form(reviewer_a, "reviewer-a")
    _write_form(reviewer_b, "reviewer-b")

    with pytest.raises(ValueError, match="safe, nonempty case_id"):
        compare_reviews(cases, reviewer_a, reviewer_b, tmp_path / "comparison")


def test_matching_complete_forms_create_empty_adjudication_queue(tmp_path):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    _write_form(reviewer_a, "reviewer-a")
    _write_form(reviewer_b, "reviewer-b")

    output = tmp_path / "comparison"
    summary = compare_reviews(cases, reviewer_a, reviewer_b, output)

    assert summary["adjudication_queue_count"] == 0
    queue = json.loads((output / "disagreements.json").read_text(encoding="utf-8"))
    assert queue["disagreements"] == []


def test_oversized_form_is_rejected_before_output_is_created(tmp_path, monkeypatch):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    _write_form(reviewer_a, "reviewer-a")
    _write_form(reviewer_b, "reviewer-b")
    monkeypatch.setitem(compare_reviews.__globals__, "MAX_INPUT_BYTES", cases.stat().st_size + 1)
    output = tmp_path / "comparison"

    with pytest.raises(ValueError, match="Reviewer A form exceeds the .* input limit"):
        compare_reviews(cases, reviewer_a, reviewer_b, output)

    assert not output.exists()


def test_oversized_csv_header_is_controlled_input_error_before_output(tmp_path):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    _write_form(reviewer_a, "reviewer-a")
    output = tmp_path / "comparison"

    previous_field_limit = csv.field_size_limit()
    try:
        csv.field_size_limit(131_072)
        reviewer_b.write_text("x" * 131_073 + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Cannot parse Reviewer B form CSV"):
            compare_reviews(cases, reviewer_a, reviewer_b, output)
        assert not output.exists()
    finally:
        csv.field_size_limit(previous_field_limit)


@pytest.mark.parametrize(
    "form_text",
    [
        ",".join([*FIELDS, "extra"]) + "\n",
        ",".join(FIELDS) + "\n" + ",".join([*(["value"] * len(FIELDS)), "extra"]) + "\n",
    ],
    ids=["wide-header", "wide-row"],
)
def test_wide_csv_record_is_rejected_before_dictreader_materializes_fields(
    tmp_path, monkeypatch, form_text
):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    _write_form(reviewer_b, "reviewer-b")
    reviewer_a.write_text(form_text, encoding="utf-8")
    output = tmp_path / "comparison"

    def fail_if_dictreader_is_reached(*args, **kwargs):
        pytest.fail("DictReader materialized fields before the column-count rejection")

    monkeypatch.setattr(
        compare_independent_reviews.csv, "DictReader", fail_if_dictreader_is_reached
    )

    with pytest.raises(ValueError, match="Reviewer A form record exceeds the 8-column limit"):
        compare_reviews(cases, reviewer_a, reviewer_b, output)

    assert not output.exists()


def test_csv_column_preflight_accepts_quoted_commas_quotes_and_newlines(tmp_path):
    cases = tmp_path / "cases.json"
    reviewer_a = tmp_path / "reviewer-a.csv"
    reviewer_b = tmp_path / "reviewer-b.csv"
    _write_cases(cases)
    changes = {
        ("case-a", "FUSE001"): {
            "reason": 'A quoted, comma field with "escaped quotes" and\na second line.'
        }
    }
    _write_form(reviewer_a, "reviewer-a", changes)
    _write_form(reviewer_b, "reviewer-b")

    summary = compare_reviews(cases, reviewer_a, reviewer_b, tmp_path / "comparison")

    assert summary["expected_pairs"] == len(EXPECTED_KEYS)


def test_deeply_nested_cases_json_is_reported_as_invalid_input(tmp_path):
    cases = tmp_path / "cases.json"
    cases.write_text(
        '{"cases":' + "[" * 100_000 + "null" + "]" * 100_000 + "}",
        encoding="utf-8",
    )
    output = tmp_path / "comparison"

    with pytest.raises(ValueError):
        compare_reviews(
            cases,
            tmp_path / "reviewer-a.csv",
            tmp_path / "reviewer-b.csv",
            output,
        )

    assert not output.exists()


@pytest.mark.parametrize(
    "cases_text",
    [
        '{"cases":[{"case_id":"case-a","scope":["FUSE001"]}],'
        '"cases":[{"case_id":"case-b","scope":["FUSE002"]}]}',
        '{"cases":[{"case_id":"case-a","scope":["FUSE001"],"scope":["FUSE002"]}]}',
    ],
    ids=["duplicate-root-cases", "duplicate-nested-scope"],
)
def test_duplicate_case_manifest_keys_are_rejected_before_output(tmp_path, cases_text):
    cases = tmp_path / "cases.json"
    cases.write_text(cases_text, encoding="utf-8")
    output = tmp_path / "comparison"

    with pytest.raises(ValueError, match="Cannot parse cases JSON"):
        compare_reviews(
            cases,
            tmp_path / "reviewer-a.csv",
            tmp_path / "reviewer-b.csv",
            output,
        )

    assert not output.exists()
