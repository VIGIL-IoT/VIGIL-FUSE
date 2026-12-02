from __future__ import annotations

import json

from scripts.evaluation.export_synthetic_ground_truth import build_outputs


def test_synthetic_labels_are_scoped_and_unsupported_cases_are_separate() -> None:
    synthetic, unsupported = build_outputs()

    assert len(synthetic["cases"]) == 43
    assert synthetic["label_counts"] == {
        "TRUE_POSITIVE": 23,
        "FALSE_POSITIVE": 0,
        "TRUE_NEGATIVE": 20,
        "FALSE_NEGATIVE": 0,
    }
    assert {case["label"] for case in unsupported["cases"]} == {"UNSUPPORTED", "AMBIGUOUS"}
    assert {case["case_id"] for case in unsupported["cases"]} == {
        "sql_injection_c_known_gap",
        "matlab_command_control_flow_abstains",
    }
    assert all("synthetic" in case["label_scope"] for case in synthetic["cases"])


def test_synthetic_export_contains_no_finding_excerpts() -> None:
    synthetic, unsupported = build_outputs()
    payload = json.dumps({"synthetic": synthetic, "unsupported": unsupported})

    assert '"evidence"' not in payload
    assert '"explanation"' not in payload
    assert '"title"' not in payload
