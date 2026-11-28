from __future__ import annotations

from scripts.benchmark_reasoning_protocol import run_benchmark


def test_mock_reasoning_protocol_benchmark_covers_required_invariants() -> None:
    report = run_benchmark()

    assert report["benchmark_type"] == "architecture / protocol tests"
    assert report["model_performance_measured"] is False
    assert report["real_model_executed"] is False
    assert report["summary"] == {"passed": 9, "failed": 0, "total": 9}
    assert {item["id"] for item in report["checks"]} == {
        "structured_output_validity",
        "tool_request_validity",
        "loop_termination",
        "canonical_finding_immutability",
        "redaction_correctness",
        "budget_enforcement",
        "unsupported_request_rejection",
        "false_dismissal_non_authoritative",
        "abstention_behavior",
    }
