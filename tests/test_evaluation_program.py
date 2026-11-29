from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess

import pytest

from vigil_fuse.evaluation_metrics import classification_metrics
from vigil_fuse.evaluation_program import (
    absorption_candidate,
    build_gap_report,
    evaluate_cases,
    evaluate_reviews,
)
from scripts.benchmark_reasoning_protocol import _response
from scripts.run_evaluation_program import dashboard, docker_client_version
from vigil_fuse.reasoning.providers import MockReasoningProvider
from vigil_fuse.reasoning.review import review_report
from vigil_fuse.reporting import to_json
from vigil_fuse.scanner import scan


def case(**changes):
    return {
        "case_id": "vul",
        "benchmark": "authored",
        "category": "INTERNAL_REGRESSION",
        "tier": "synthetic",
        "split": "locked",
        "coverage_id": "command_injection",
        "coverage_status": "SUPPORTED",
        "language": "Python",
        "cwe": "CWE-78",
        "rule": "FUSE",
        "project": "fixture",
        "truth": "POSITIVE",
        "prediction": "POSITIVE",
        "analysis_status": "completed",
        "ground_truth_provenance": "authored source fixture",
        "ground_truth_confidence": "high",
        "evidence_refs": ["sha256:fixture"],
        "pair_id": None,
        "revision_role": None,
        "revision": None,
        **changes,
    }


def test_balanced_metrics_and_undefined_denominators():
    metrics = classification_metrics(3, 1, 3, 1)
    assert metrics["precision"] == metrics["recall"] == metrics["specificity"] == 0.75
    assert metrics["f1"] == 0.75 and metrics["mcc"] == metrics["youden"] == 0.5
    assert classification_metrics(0, 0, 0, 0)["mcc"] is None
    assert classification_metrics(1, 0, 0, 0)["specificity"] is None
    with pytest.raises(ValueError):
        classification_metrics(True, 0, 0, 0)


def test_dashboard_labels_unsupported_history_and_runtime_pilot_honestly():
    report = dashboard(
        {
            "evaluation": {
                "metrics": [],
                "pairs": [
                    {
                        "pair_id": "historical-pair",
                        "vulnerable_detected": None,
                        "fixed_clean": None,
                        "signal_persists": None,
                        "pair_discriminated": None,
                        "eligible": False,
                        "category": "HISTORICAL_REAL_WORLD",
                    }
                ],
            },
            "historical_pair_results": {
                "revisions": {
                    "vulnerable": {"files_scanned": 1, "finding_count": 1},
                    "fixed": {"files_scanned": 1, "finding_count": 1},
                }
            },
            "cohort": {"status": "not_run", "interpretation": "No cohort results."},
            "dolphin": {"status": "unavailable"},
            "reviews": {"populations": []},
            "gap_report": {"gaps": []},
            "coverage_maturity": {},
            "runtime": {"cases": []},
            "development": {
                "cases": [
                    {"expected_signal": True, "final_observed_signal": True},
                    {"expected_signal": False, "final_observed_signal": False},
                    {"expected_signal": False, "final_observed_signal": False},
                ]
            },
        }
    )

    assert (
        "| historical-pair | not assessed | not assessed | not assessed | not assessed | no |"
        in report
    )
    assert "No runtime cases were executed in this evaluation run." in report
    assert (
        "PyYAML explicit Loader controls: 3/3 expected outcomes matched (1/1 positive signals; 2/2 negative controls stayed clear)."
        in report
    )


def test_docker_version_probe_is_bounded_and_optional(monkeypatch):
    monkeypatch.setattr(
        "scripts.run_evaluation_program.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout="Docker version 28.5.1\n", stderr=""
        ),
    )
    assert docker_client_version() == "Docker version 28.5.1"

    def missing_docker(*args, **kwargs):
        raise FileNotFoundError("docker is not installed")

    monkeypatch.setattr("scripts.run_evaluation_program.subprocess.run", missing_docker)
    assert docker_client_version() is None


@pytest.mark.parametrize(
    "state",
    ["unsupported", "not_analyzed", "partial", "failed", "unknown", "unavailable", "timeout"],
)
def test_unknown_coverage_is_not_a_false_negative(state):
    result = evaluate_cases([case(analysis_status=state, prediction="NEGATIVE")])
    assert result["cases"][0]["outcome"] == "UNKNOWN"
    assert all(m["resolved_subset"]["denominator"] == 0 for m in result["metrics"])


def test_pairs_require_both_states_and_do_not_merge_tiers():
    vulnerable = case(pair_id="one", revision_role="vulnerable")
    fixed = case(case_id="fix", truth="NEGATIVE", pair_id="one", revision_role="fixed")
    result = evaluate_cases([vulnerable, fixed, case(case_id="historical", tier="historical")])
    assert result["pairs"][0]["signal_persists"] is True
    assert result["pairs"][0]["pair_discriminated"] is False
    fixed["prediction"] = "NEGATIVE"
    assert evaluate_cases([vulnerable, fixed])["pairs"][0]["pair_discriminated"] is True
    assert evaluate_cases([vulnerable])["pairs"][0]["eligible"] is False
    with pytest.raises(ValueError):
        evaluate_cases([vulnerable, vulnerable])


def test_category_strata_and_partial_coverage_are_not_combined_or_scored():
    first = case(case_id="synthetic", category="CONTROLLED_SYNTHETIC")
    second = case(case_id="internal", category="INTERNAL_REGRESSION")
    partial = case(
        case_id="partial",
        category="HISTORICAL_REAL_WORLD",
        tier="historical",
        analysis_status="partial",
        prediction="NEGATIVE",
    )
    result = evaluate_cases([first, second, partial])
    category_rows = [row for row in result["metrics"] if row["dimension"] == "category"]
    assert {row["category"] for row in category_rows} == {
        "CONTROLLED_SYNTHETIC",
        "HISTORICAL_REAL_WORLD",
        "INTERNAL_REGRESSION",
    }
    partial_case = next(row for row in result["cases"] if row["case_id"] == "partial")
    assert partial_case["outcome"] == "UNKNOWN"
    assert partial_case["analysis_status"] == "partial"


def test_gap_report_keeps_partial_locked_miss_out_of_false_negative_metrics():
    gap = {
        "schema_version": "registry_v1",
        "entries": [
            {
                "id": "command_injection",
                "name": "Command injection",
                "status": "PARTIAL",
                "analyzer": "Python AST rule",
                "languages": ["Python"],
                "required_evidence": ["source", "sink"],
                "limitations": ["Interprocedural flow is incomplete."],
                "positive_fixtures": ["unsafe.py"],
                "negative_fixtures": ["safe.py"],
                "benchmark_cases": ["pair_vuln", "pair_fix"],
                "cwe_ids": ["CWE-78"],
                "rule_ids": ["FUSE-SW001"],
            }
        ],
    }
    coverage = {
        "cases": [
            {
                "case_id": "historical-miss",
                "coverage_id": "command_injection",
                "expected_signal": "finding",
                "observed_signal": "no_finding",
                "ground_truth_confidence": "high",
            }
        ]
    }
    evaluation = evaluate_cases(
        [
            case(
                case_id="historical-miss",
                category="HISTORICAL_REAL_WORLD",
                tier="historical",
                coverage_id="command_injection",
                analysis_status="partial",
                prediction="NEGATIVE",
            )
        ]
    )
    report = build_gap_report(gap, coverage, evaluation)
    item = report["gaps"][0]
    assert item["known_false_negative_cases"] == []
    assert item["unresolved_false_negative_candidates"] == ["historical-miss"]
    assert item["locked_benchmark_results"][0]["outcome"] == "UNKNOWN"


def test_reviews_false_dismissal_escalation_abstention_and_instability(tmp_path: Path):
    (tmp_path / "main.py").write_text('password = "authored-credential-control"\n')
    raw = to_json(scan(tmp_path), include_evidence_graph=True).encode()
    finding_id = json.loads(raw)["findings"][0]["id"]
    records = []
    for truth, disposition in (
        ("POSITIVE", "LIKELY_FALSE_POSITIVE"),
        ("POSITIVE", "LIKELY_VALID"),
        ("NEGATIVE", "LIKELY_VALID"),
        ("NEGATIVE", "LIKELY_FALSE_POSITIVE"),
        ("UNKNOWN", "UNABLE_TO_DETERMINE"),
        ("UNKNOWN", "NEEDS_MORE_EVIDENCE"),
    ):
        artifact = review_report(
            raw, tmp_path, MockReasoningProvider([_response(disposition)]), finding_id=finding_id
        )
        records.append(
            {
                "case_id": truth,
                "truth": truth,
                "truth_provider": "authored-fixture",
                "artifact": artifact,
                "latency_seconds": 0.2,
            }
        )
    pop = evaluate_reviews(records)["populations"][0]
    assert pop["counts"]["false_dismissals"] == 1
    assert pop["counts"]["false_escalations"] == 1
    assert pop["counts"]["correct_dismissals"] == 1
    assert pop["counts"]["abstentions"] == pop["counts"]["needs_more_evidence"] == 1
    assert pop["false_dismissal"]["rate"] == 0.5 and pop["unstable_cases"] == 3
    assert pop["real_model_executed"] is False
    action_record = copy.deepcopy(records[1])
    action_record["artifact"]["findings"][0]["review"]["model_confidence"] = 0.2
    action_record["artifact"]["findings"][0]["review"]["requested_context"] = [
        {"type": "READ_FILE_CHUNK", "path": "main.py", "start_line": 1, "line_count": 1}
    ]
    action_record["artifact"]["findings"][0]["review"]["recommended_action"] = "DO_NOT_REPORT_YET"
    assert evaluate_reviews([action_record])["populations"][0]["counts"]["false_dismissals"] == 1
    consistency = evaluate_reviews([records[0], action_record])["populations"][0][
        "repeated_consistency"
    ]
    assert consistency["confidence_comparison_cases"] == 1
    assert consistency["maximum_confidence_range"] == pytest.approx(0.4)
    assert consistency["evidence_request_varied_cases"] == 1
    records[0]["truth_provider"] = "dolphin"
    with pytest.raises(ValueError, match="ground truth"):
        evaluate_reviews(records)


def test_absorption_reuses_existing_adjudication_and_requires_controls():
    root = Path(__file__).resolve().parents[1]
    authored = json.loads((root / "benchmarks/security-coverage/cases.json").read_text())["cases"][
        0
    ]
    adjudication = {
        "schema_version": "security_adjudication_v1",
        "case": authored,
        "adjudication": {
            "status": "ADJUDICATED",
            "disposition": "TRUE_POSITIVE",
            "reviewer": "authored fixture reviewer",
            "reviewed_at": "2026-11-29T00:00:00Z",
            "rationale": "Explicit fixture ground truth.",
            "evidence": ["fixture source"],
            "ground_truth_confidence": "high",
        },
    }
    candidate = absorption_candidate(
        adjudication,
        root_cause="missing_ast_semantics",
        missing_evidence=["AST"],
        generalized_change="Resolve bounded alias",
        baseline_artifact="artifact:baseline",
        negative_control="fixture:safe",
        contextual_control="fixture:test-path",
    )
    assert candidate["state"] == "REGRESSION_DRAFT"
    assert candidate["production_change_authorized_by_model"] is False
