from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, validate

from vigil_fuse.reasoning.providers import MockReasoningProvider
from vigil_fuse.reasoning.review import review_report
from vigil_fuse.reporting import to_json
from vigil_fuse.scanner import scan
from vigil_fuse.security_coverage import (
    adjudication_to_case,
    compare_coverage_reports,
    evaluate_security_coverage,
    render_coverage_dashboard,
    render_coverage_matrix,
    validate_cases,
    validate_registry,
)


ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = ROOT / "benchmarks" / "security-coverage"
SCHEMAS = ROOT / "src" / "vigil_fuse" / "schemas"


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def loaded_inputs() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    return (
        read_json(BENCHMARKS / "registry.json"),
        read_json(BENCHMARKS / "cases.json"),
        read_json(BENCHMARKS / "false-positives.json"),
        read_json(BENCHMARKS / "false-negatives.json"),
    )


def review_response(
    *,
    disposition: str,
    requests: list[dict[str, Any]] | None = None,
    evidence_against: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "disposition": disposition,
        "model_confidence": 0.8,
        "detection_supported": "SUPPORTED",
        "vulnerability_interpretation_supported": "NOT_SUPPORTED",
        "evidence_for": ["E1"],
        "evidence_against": evidence_against or [],
        "missing_evidence": ["Production inclusion is not established by path alone."],
        "requested_context": requests or [],
        "recommended_action": "HUMAN_REVIEW",
        "rationale": "The mock response separates a static signal from vulnerability interpretation.",
        "limitations": ["This deterministic mock does not measure model behavior."],
    }


def test_checked_in_coverage_data_and_report_match_schemas() -> None:
    registry, cases, false_positives, false_negatives = loaded_inputs()
    report = read_json(ROOT / "reports" / "security-coverage" / "current.json")
    inputs = (
        (registry, "security-coverage-registry-v1.schema.json"),
        (cases, "security-benchmark-cases-v1.schema.json"),
        (false_positives, "security-false-positive-corpus-v1.schema.json"),
        (false_negatives, "security-false-negative-corpus-v1.schema.json"),
        (report, "security-coverage-report-v1.schema.json"),
    )
    for value, schema_name in inputs:
        schema = read_json(SCHEMAS / schema_name)
        Draft202012Validator.check_schema(schema)
        validate(value, schema)


def test_coverage_report_keeps_fixture_passes_and_unsupported_language_distinct() -> None:
    registry, cases, false_positives, false_negatives = loaded_inputs()
    report = evaluate_security_coverage(
        registry,
        cases,
        ROOT,
        false_positives=false_positives,
        false_negatives=false_negatives,
    )
    by_case = {item["case_id"]: item for item in report["cases"]}

    assert report["summary"]["failed"] == 0
    assert report["summary"]["unsupported_cases"] == 1
    assert by_case["nvidia_style_host_test_signal"]["outcome"] == "pass"
    assert by_case["nvidia_style_host_test_signal"]["expected_applicability"] == "unknown"
    assert by_case["nvidia_style_host_test_signal"]["expected_signal"] == "finding"
    assert by_case["sql_injection_c_known_gap"]["outcome"] == "unsupported"
    assert by_case["sql_injection_c_known_gap"]["observed_signal"] == "unsupported"
    assert report["false_negative_case_ids"] == []
    assert report["curated_false_negative_case_ids"] == ["c_sql_source_to_sink_not_supported"]
    assert "NOT_SUPPORTED" in render_coverage_matrix(registry)
    dashboard = render_coverage_dashboard(report)
    assert "changes remain unknown" in dashboard
    assert "Known false-negative or unsupported-gap cases: 1" in dashboard


def test_evaluator_scopes_observations_to_registered_rules() -> None:
    registry = {
        "schema_version": "security_coverage_registry_v1",
        "entries": [
            {
                "id": "credential_scope",
                "name": "Credential literal scope",
                "cwe_ids": ["CWE-798"],
                "status": "SUPPORTED",
                "analyzer": "FUSE001",
                "rule_ids": ["FUSE001"],
                "rule_versions": {"FUSE001": "1.9.0"},
                "languages": ["C"],
                "required_evidence": ["Credential-like assignment"],
                "limitations": ["Does not establish deployment."],
                "positive_fixtures": ["unused-positive.fixture"],
                "negative_fixtures": ["FUSE004-vulnerable.fixture"],
                "benchmark_cases": ["out_of_class_rule_is_ignored"],
                "maturity_level": 2,
                "maturity_basis": "Synthetic native fixture.",
            }
        ],
    }
    cases = {
        "schema_version": "security_benchmark_cases_v1",
        "dataset_id": "rule-scoping-control",
        "description": "A different rule can match the same source without becoming a coverage result.",
        "cases": [
            {
                "case_id": "out_of_class_rule_is_ignored",
                "coverage_id": "credential_scope",
                "fixture": "tests/fixtures/rules/FUSE004-vulnerable.fixture",
                "source_path": "src/network.c",
                "target_symbol": None,
                "language": "C",
                "expected_signal": "no_finding",
                "expected_rule_ids": [],
                "expected_vulnerability_interpretation": "UNKNOWN",
                "expected_applicability": "unknown",
                "expected_evidence": ["This fixture contains no credential-like assignment."],
                "build_context": "Not included.",
                "production_test_context": "Rule scoping control.",
                "required_method": "FUSE001 scan only",
                "ground_truth_provenance": "controlled fixture",
                "ground_truth_confidence": "high",
                "split": "regression",
            }
        ],
    }

    report = evaluate_security_coverage(registry, cases, ROOT)
    assert report["cases"][0]["observed_rule_ids"] == []
    assert report["cases"][0]["outcome"] == "pass"


def test_invalid_coverage_status_and_traversing_fixture_are_rejected() -> None:
    registry, cases, _, _ = loaded_inputs()
    malformed_registry = copy.deepcopy(registry)
    malformed_registry["entries"][0]["status"] = []
    try:
        validate_registry(malformed_registry)
    except ValueError as error:
        assert "coverage status" in str(error)
    else:
        raise AssertionError("malformed status was accepted")

    malformed_cases = copy.deepcopy(cases)
    malformed_cases["cases"][0]["fixture"] = "../../outside.txt"
    try:
        validate_cases(malformed_cases, registry)
    except ValueError as error:
        assert "Unsafe fixture" in str(error)
    else:
        raise AssertionError("fixture traversal was accepted")


def test_human_adjudication_conversion_keeps_case_schema_and_reports_registry_delta() -> None:
    _, cases, _, _ = loaded_inputs()
    original = next(
        item for item in cases["cases"] if item["case_id"] == "nvidia_style_host_test_signal"
    )
    converted = adjudication_to_case(
        {
            "schema_version": "security_adjudication_v1",
            "case": original,
            "adjudication": {
                "status": "ADJUDICATED",
                "disposition": "EXPECTED_SIGNAL_NOT_VULNERABILITY",
                "reviewer": "synthetic fixture reviewer",
                "reviewed_at": "2026-11-29T00:00:00Z",
                "rationale": "The signal is retained while the synthetic host-test context does not support a vulnerability interpretation.",
                "evidence": ["The host-only build target has no production inclusion evidence."],
                "ground_truth_confidence": "high",
            },
        }
    )

    assert converted["case"]["expected_signal"] == "finding"
    assert converted["case"]["expected_vulnerability_interpretation"] == "UNSUPPORTED"
    assert "adjudication" not in converted["case"]
    assert converted["registry_update"]["append_benchmark_case"].endswith("_adjudicated")
    assert converted["production_rules_modified"] is False


def test_coverage_comparison_reports_rule_maturity_case_and_unknown_changes() -> None:
    registry, cases, false_positives, false_negatives = loaded_inputs()
    baseline = evaluate_security_coverage(
        registry,
        cases,
        ROOT,
        false_positives=false_positives,
        false_negatives=false_negatives,
    )
    current = copy.deepcopy(baseline)
    current["registry_sha256"] = "a" * 64
    current["rule_versions"]["FUSE001"] = "2.0.0"
    current["classes"][0]["status"] = "PARTIAL"
    current["classes"][0]["maturity_level"] = 3
    by_case = {item["case_id"]: item for item in current["cases"]}
    by_case["credential_signal_positive"]["outcome"] = "fail"
    by_case["credential_signal_positive"]["expected_applicability"] = "applicable"
    by_case["sql_injection_c_known_gap"]["outcome"] = "pass"

    comparison = compare_coverage_reports(baseline, current)
    assert comparison["comparable"] is False
    assert comparison["regression_case_ids"] == ["credential_signal_positive"]
    assert comparison["newly_supported_case_ids"] == ["sql_injection_c_known_gap"]
    assert comparison["case_applicability_changes"]
    assert comparison["rule_version_changes"] == [
        {"rule_id": "FUSE001", "from": "1.9.0", "to": "2.0.0"}
    ]


def test_end_to_end_mock_review_adjudication_and_coverage_evaluation(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    source_path = repository / "tests" / "host" / "unit_test_credentials.c"
    source_path.parent.mkdir(parents=True)
    source_path.write_text('#define TEST_PASSWORD "AAAAAAAAAAAAAAAA"\n', encoding="utf-8")
    (repository / "CMakeLists.txt").write_text(
        "add_executable(host_unit_tests tests/host/unit_test_credentials.c)\n",
        encoding="utf-8",
    )
    report = json.loads(to_json(scan(repository), include_evidence_graph=True))
    canonical_raw = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    original_hash = hashlib.sha256(canonical_raw).hexdigest()
    finding = report["findings"][0]
    provider = MockReasoningProvider(
        [
            review_response(
                disposition="NEEDS_MORE_EVIDENCE",
                requests=[{"type": "EVIDENCE_GRAPH_EXPANSION"}],
            ),
            lambda packet: review_response(
                disposition="LIKELY_FALSE_POSITIVE",
                evidence_against=[item["id"] for item in packet["repository_evidence"]],
            ),
        ]
    )
    artifact = review_report(canonical_raw, repository, provider, finding_id=finding["id"])

    assert finding["rule_id"] == "FUSE001"
    assert "review" in artifact["findings"][0], artifact["findings"][0]
    assert artifact["findings"][0]["review"]["disposition"] == "LIKELY_FALSE_POSITIVE"
    assert artifact["findings"][0]["tool_results"][0]["items"]
    assert provider.requests[1]["repository_evidence"]
    assert hashlib.sha256(canonical_raw).hexdigest() == original_hash
    assert (
        artifact["canonical_findings_sha256"]
        == hashlib.sha256(
            json.dumps(report["findings"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
    )

    registry, cases, false_positives, false_negatives = loaded_inputs()
    original_case = next(
        item for item in cases["cases"] if item["case_id"] == "nvidia_style_host_test_signal"
    )
    converted = adjudication_to_case(
        {
            "schema_version": "security_adjudication_v1",
            "case": original_case,
            "adjudication": {
                "status": "ADJUDICATED",
                "disposition": "EXPECTED_SIGNAL_NOT_VULNERABILITY",
                "reviewer": "synthetic fixture reviewer",
                "reviewed_at": "2026-11-29T00:00:00Z",
                "rationale": "The known synthetic host-test fixture keeps its static signal but is not a vulnerability interpretation.",
                "evidence": ["The value is repeated synthetic test data."],
                "ground_truth_confidence": "high",
            },
        }
    )
    converted_case = converted["case"]
    coverage_entry = next(
        item for item in registry["entries"] if item["id"] == converted_case["coverage_id"]
    )
    coverage_entry["benchmark_cases"].append(converted_case["case_id"])
    cases["cases"].append(converted_case)
    cases["dataset_id"] += "-adjudicated-test"
    evaluated = evaluate_security_coverage(
        registry,
        cases,
        ROOT,
        false_positives=false_positives,
        false_negatives=false_negatives,
    )

    assert evaluated["summary"]["failed"] == 0
    assert (
        next(item for item in evaluated["cases"] if item["case_id"] == converted_case["case_id"])[
            "outcome"
        ]
        == "pass"
    )
    assert "sql_injection" in render_coverage_matrix(registry)
    assert "Known false-negative or unsupported-gap cases: 1" in render_coverage_dashboard(
        evaluated
    )
