from __future__ import annotations

import json

from scripts.evaluation.export_synthetic_ground_truth import OUTPUT_DIR, build_outputs


def test_synthetic_labels_are_scoped_and_unsupported_cases_are_separate() -> None:
    synthetic, unsupported = build_outputs()

    assert synthetic["dataset_version"] == "0.7-ground-truth-v2"
    assert unsupported["dataset_version"] == "0.7-ground-truth-v2"
    assert synthetic["baseline_main_sha"] == "835216d88fdf4bc50718b10cbfb99cfae9e532b0"
    assert len(synthetic["cases"]) == 58
    assert synthetic["label_counts"] == {
        "TRUE_POSITIVE": 32,
        "FALSE_POSITIVE": 0,
        "TRUE_NEGATIVE": 26,
        "FALSE_NEGATIVE": 0,
    }
    assert {case["label"] for case in unsupported["cases"]} == {"UNSUPPORTED", "AMBIGUOUS"}
    assert {case["case_id"] for case in unsupported["cases"]} == {
        "matlab_command_anonymous_dynamic_return_abstains",
        "matlab_command_caller_callback_return_abstains",
        "matlab_command_contextual_callback_abstains",
        "matlab_command_control_flow_abstains",
        "matlab_command_interprocedural_return_abstains",
        "matlab_command_shadowed_callable_abstains",
        "matlab_command_shadowed_sink_parameter_abstains",
        "matlab_command_shadowed_sink_return_abstains",
        "matlab_command_unknown_callback_return_abstains",
        "matlab_command_unknown_external_return_abstains",
        "matlab_eval_anonymous_dynamic_return_abstains",
        "matlab_eval_caller_callback_return_abstains",
        "matlab_eval_interprocedural_return_abstains",
        "matlab_eval_shadowed_callable_abstains",
        "matlab_eval_shadowed_sink_parameter_abstains",
        "matlab_eval_shadowed_sink_return_abstains",
        "matlab_eval_unknown_external_return_abstains",
        "sql_injection_c_known_gap",
    }
    assert all("synthetic" in case["label_scope"] for case in synthetic["cases"])
    assert (
        json.loads((OUTPUT_DIR / "synthetic-cases-v2.json").read_text(encoding="utf-8"))
        == synthetic
    )
    assert (
        json.loads((OUTPUT_DIR / "unsupported-cases-v2.json").read_text(encoding="utf-8"))
        == unsupported
    )


def test_v1_ground_truth_snapshots_remain_pinned() -> None:
    synthetic = json.loads((OUTPUT_DIR / "synthetic-cases-v1.json").read_text(encoding="utf-8"))
    unsupported = json.loads((OUTPUT_DIR / "unsupported-cases-v1.json").read_text(encoding="utf-8"))

    assert synthetic["dataset_version"] == "0.7-ground-truth-v1"
    assert synthetic["baseline_main_sha"] == "835216d88fdf4bc50718b10cbfb99cfae9e532b0"
    assert synthetic["source_dataset_sha256"] == (
        "bd63e34fbbd075517b0359a89fbacafa188b58f0bf9c8a8c847749dfcc791e00"
    )
    assert synthetic["source_evaluation_sha256"] == (
        "f777cadd7fe70fa3bb1866a5bf453db25a4197f5ab84187247116bbcc901c6d7"
    )
    assert len(synthetic["cases"]) == 43
    assert synthetic["label_counts"] == {
        "TRUE_POSITIVE": 23,
        "FALSE_POSITIVE": 0,
        "TRUE_NEGATIVE": 20,
        "FALSE_NEGATIVE": 0,
    }
    assert {case["case_id"] for case in unsupported["cases"]} == {
        "sql_injection_c_known_gap",
        "matlab_command_control_flow_abstains",
    }


def test_synthetic_export_contains_no_finding_excerpts() -> None:
    synthetic, unsupported = build_outputs()
    payload = json.dumps({"synthetic": synthetic, "unsupported": unsupported})

    assert '"evidence"' not in payload
    assert '"explanation"' not in payload
    assert '"title"' not in payload
