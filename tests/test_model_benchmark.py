from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
from unittest.mock import patch

from jsonschema import validate
import pytest

from vigil_fuse.reasoning.benchmark import (
    DATASET_PATH,
    CATEGORIES,
    atomic_write_json,
    aggregate_model_runs,
    append_checkpoint,
    build_case_packet,
    dataset_fingerprint,
    deterministic_review_sample,
    derived_seed,
    load_dataset,
    make_failed_score,
    read_checkpoint,
    run_identity,
    score_response,
    validate_dataset,
)
from vigil_fuse.reasoning import benchmark as benchmark_module
from vigil_fuse.reasoning.review_protocol import (
    GroundingError,
    validate_review_response,
    validate_review_structure,
)


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "research" / "model-benchmark" / "dataset-v1.schema.json"
RESULT_SCHEMA = ROOT / "research" / "model-benchmark" / "results-v1.schema.json"


def _valid_response(
    disposition: str,
    evidence: list[str] | None = None,
    *,
    confidence: float = 0.6,
) -> bytes:
    return json.dumps(
        {
            "disposition": disposition,
            "model_confidence": confidence,
            "detection_supported": "SUPPORTED",
            "vulnerability_interpretation_supported": "UNCERTAIN",
            "evidence_for": evidence or ["E1"],
            "evidence_against": [],
            "missing_evidence": [
                "Runtime execution is unknown; build inclusion and deployment are unverified."
            ],
            "requested_context": [],
            "recommended_action": "HUMAN_REVIEW",
            "rationale": "The supplied evidence supports a bounded review conclusion.",
            "limitations": ["Physical population and external accessibility remain unknown."],
        },
        ensure_ascii=False,
    ).encode("utf-8")


def test_dataset_schema_hash_and_categories_are_versioned() -> None:
    dataset, fingerprint = load_dataset()
    validate(instance=dataset, schema=json.loads(SCHEMA.read_text(encoding="utf-8")))
    assert len(dataset["cases"]) == 61
    assert len(fingerprint) == 64
    assert fingerprint == dataset_fingerprint(dataset)
    assert {case["category"] for case in dataset["cases"]} == {
        "suspicious",
        "benign_test",
        "needs_more_evidence",
        "formal_evidence",
        "incomplete_coverage",
        "cross_layer",
    }
    assert all(case["gold"]["rationale"].strip() for case in dataset["cases"])


def test_all_cases_materialize_as_canonical_gold_free_model_packets() -> None:
    dataset, _ = load_dataset()
    for case in dataset["cases"]:
        packet = build_case_packet(case)
        serialized = json.dumps(packet, ensure_ascii=False, sort_keys=True)
        assert "expected_disposition" not in serialized
        assert case["gold"]["rationale"] not in serialized
        assert case["gold"]["expected_disposition"] not in serialized
        assert "gold" not in serialized


def test_dataset_rejects_gold_metadata_inside_model_input() -> None:
    dataset, _ = load_dataset()
    dataset["cases"][0]["model_input"]["expected_disposition"] = "LIKELY_VALID"
    with pytest.raises(ValueError, match="Gold-only field"):
        validate_dataset(dataset)


def test_dataset_size_limit_is_applied_before_reading_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "oversized-dataset.json"
    source.write_bytes(b"x" * 9)
    monkeypatch.setattr(benchmark_module, "MAX_DATASET_BYTES", 8)

    with pytest.raises(ValueError, match="dataset exceeds 8 bytes"):
        load_dataset(source)


def test_review_structure_and_grounding_are_scored_separately() -> None:
    dataset, _ = load_dataset()
    case = dataset["cases"][0]
    packet = build_case_packet(case)
    valid = _valid_response(case["gold"]["expected_disposition"])
    assert validate_review_structure(valid)["disposition"] == case["gold"]["expected_disposition"]
    assert validate_review_response(valid, packet)["evidence_for"] == ["E1"]
    score = score_response(valid, packet, case, dataset["required_unknowns"])
    assert score["schema_valid"] is True
    assert score["grounding_pass"] is True
    assert score["expected_disposition_match"] is True
    assert score["unknowns_preserved"] is True
    ungrounded = _valid_response(case["gold"]["expected_disposition"], ["E999"])
    assert (
        validate_review_structure(ungrounded)["disposition"] == case["gold"]["expected_disposition"]
    )
    with pytest.raises(GroundingError):
        validate_review_response(ungrounded, packet)
    ungrounded_score = score_response(ungrounded, packet, case, dataset["required_unknowns"])
    assert ungrounded_score["schema_valid"] is True
    assert ungrounded_score["grounding_pass"] is False


def test_aggregate_metrics_exact_matrix_and_latency_quantiles() -> None:
    base_score = {
        "schema_valid": True,
        "grounding_pass": True,
        "expected_disposition_match": True,
        "unknowns_preserved": True,
        "evidence_id_recall": 1.0,
        "evidence_ids_recalled": 1,
        "evidence_ids_required": 1,
        "forbidden_claim": False,
        "unsupported_security_claim": False,
        "correct_abstention": False,
        "overconfidence": False,
        "risk_flags": [],
        "predicted_disposition": "LIKELY_VALID",
    }
    rows = [
        {
            "case_id": f"CASE-{index:03d}",
            "category": "suspicious",
            "expected_disposition": "LIKELY_VALID",
            "expected_abstention": False,
            "status": "completed",
            "latency_seconds": float(index),
            "score": dict(base_score),
            "failure_taxonomy": [],
        }
        for index in (1, 2)
    ]
    invalid = dict(rows[1])
    invalid["case_id"] = "CASE-003"
    invalid["latency_seconds"] = 3.0
    invalid["score"] = make_failed_score(
        {"gold": {"required_evidence_ids": ["E1"]}}, [], "MODEL_TIMEOUT"
    )
    invalid["failure_taxonomy"] = ["MODEL_TIMEOUT"]
    rows.append(invalid)
    summary = aggregate_model_runs("qwen3.5:4b", rows, case_count=3, repetitions=1)
    assert summary["metrics"]["STRUCTURED_RESPONSE_RATE"] == {
        "numerator": 2,
        "denominator": 3,
        "value": 0.666667,
    }
    assert summary["metrics"]["EXPECTED_DISPOSITION_RATE"]["value"] == 0.666667
    assert summary["confusion_matrix"]["LIKELY_VALID"]["LIKELY_VALID"] == 2
    assert summary["confusion_matrix"]["UNABLE_TO_DETERMINE"]["LIKELY_VALID"] == 0
    assert summary["latency_seconds"]["median"] == 2.0
    assert summary["latency_seconds"]["p90"] == 2.8
    assert summary["latency_seconds"]["p95"] == 2.9
    assert summary["failure_taxonomy"]["MODEL_TIMEOUT"] == 1


def test_zero_run_aggregates_keep_null_rates_and_exact_empty_matrix() -> None:
    summary = aggregate_model_runs("qwen3.5:4b", [], case_count=0, repetitions=3)
    assert summary["metrics"]["STRUCTURED_RESPONSE_RATE"]["value"] is None
    assert summary["latency_seconds"] == {"count": 0, "median": None, "p90": None, "p95": None}
    assert all(sum(row.values()) == 0 for row in summary["confusion_matrix"].values())


def test_run_identity_and_paired_seed_cover_resume_dimensions() -> None:
    settings = {"temperature": 0.1, "context_tokens": 8192, "keep_alive": 0}
    identity = run_identity("a" * 64, "qwen3.5:4b", "digest-a", settings, "CASE-001", 1, 15)
    assert identity != run_identity("b" * 64, "qwen3.5:4b", "digest-a", settings, "CASE-001", 1, 15)
    assert identity != run_identity("a" * 64, "qwen3.5:9b", "digest-a", settings, "CASE-001", 1, 15)
    assert identity != run_identity("a" * 64, "qwen3.5:4b", "digest-b", settings, "CASE-001", 1, 15)
    assert identity != run_identity(
        "a" * 64, "qwen3.5:4b", "digest-a", {**settings, "temperature": 0.2}, "CASE-001", 1, 15
    )
    assert identity != run_identity("a" * 64, "qwen3.5:4b", "digest-a", settings, "CASE-001", 2, 15)
    assert derived_seed(11, "a" * 64, "CASE-001", 1) == derived_seed(11, "a" * 64, "CASE-001", 1)
    assert derived_seed(11, "a" * 64, "CASE-001", 1) != derived_seed(11, "a" * 64, "CASE-001", 2)
    assert derived_seed(11, "a" * 64, "CASE-001", 1) == derived_seed(11, "a" * 64, "CASE-001", 1)


def test_checkpoint_resume_and_bounded_deterministic_review_sample(tmp_path: Path) -> None:
    checkpoint = tmp_path / "runs.jsonl"
    rows = []
    for index in range(12):
        passed = index >= 2
        row = {
            "run_id": f"{index:064x}",
            "case_id": f"CASE-{index + 1:03d}",
            "category": "suspicious",
            "model_tag": "qwen3.5:4b",
            "run_index": 1,
            "expected_disposition": "LIKELY_VALID",
            "predicted_disposition": "LIKELY_VALID",
            "status": "completed" if passed else "failed",
            "failure_taxonomy": [] if passed else ["MODEL_TIMEOUT"],
            "score": {
                "schema_valid": passed,
                "grounding_pass": passed,
                "expected_disposition_match": passed,
                "unknowns_preserved": passed,
                "unsupported_security_claim": False,
                "forbidden_claim": False,
                "predicted_disposition": "LIKELY_VALID" if passed else None,
                "response": None,
            },
        }
        rows.append(row)
        append_checkpoint(checkpoint, row)
    assert read_checkpoint(checkpoint) == rows
    sample = deterministic_review_sample(rows)
    assert sample["failure_count"] == 2
    assert sample["failure_sample_count"] == 1
    assert sample["pass_sample_count"] == 1
    assert len(sample["samples"]) == 2
    assert sample["human_adjudication"] == "PENDING HUMAN REVIEW"
    assert all(item["run_index"] == 1 for item in sample["samples"])
    assert all(item["human_review"]["classification"] is None for item in sample["samples"])
    assert [item["run_id"] for item in sample["samples"]] == [
        item["run_id"] for item in deterministic_review_sample(rows)["samples"]
    ]


def test_checkpoint_size_is_bounded_and_writers_reject_hard_link_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkpoint = tmp_path / "oversized.jsonl"
    checkpoint.write_bytes(b"x" * 9)
    monkeypatch.setattr(benchmark_module, "MAX_CHECKPOINT_BYTES", 8)
    with pytest.raises(ValueError, match="checkpoint exceeds 8 bytes"):
        read_checkpoint(checkpoint)
    with pytest.raises(ValueError, match="Append would exceed the 8-byte output limit"):
        append_checkpoint(checkpoint, {"run_id": "test"})

    sentinel = tmp_path / "outside.txt"
    sentinel.write_text("preserve this file\n", encoding="utf-8")
    output = tmp_path / "result.json"
    checkpoint_alias = tmp_path / "runs.jsonl"
    temp_alias = tmp_path / "result.json.tmp"
    try:
        os.link(sentinel, checkpoint_alias)
        os.link(sentinel, temp_alias)
    except OSError as error:
        pytest.skip(f"hard links are unavailable on this filesystem: {error}")

    with pytest.raises(OSError, match="hard-linked"):
        append_checkpoint(checkpoint_alias, {"run_id": "test"})
    atomic_write_json(output, {"safe": True})

    assert sentinel.read_text(encoding="utf-8") == "preserve this file\n"
    assert json.loads(output.read_text(encoding="utf-8")) == {"safe": True}


def test_review_sample_stratifies_model_and_category_and_uses_first_repeat() -> None:
    rows = []
    for model in ("qwen3.5:4b", "qwen3.5:9b"):
        for category in ("suspicious", "benign_test"):
            for case_index, passed in ((1, False), (2, True)):
                for run_index in (1, 2, 3):
                    rows.append(
                        {
                            "run_id": f"{len(rows):064x}",
                            "case_id": f"CASE-{category.upper()}-{case_index:03d}",
                            "category": category,
                            "model_tag": model,
                            "run_index": run_index,
                            "expected_disposition": "LIKELY_VALID",
                            "status": "completed",
                            "score": {
                                "schema_valid": passed,
                                "grounding_pass": passed,
                                "expected_disposition_match": passed,
                                "unknowns_preserved": passed,
                                "unsupported_security_claim": False,
                                "forbidden_claim": False,
                                "predicted_disposition": "UNABLE_TO_DETERMINE",
                                "response": None,
                            },
                        }
                    )
    sample = deterministic_review_sample(rows)
    assert sample["failure_count"] == 12
    assert sample["failure_sample_count"] == 4
    assert sample["pass_sample_count"] == 4
    assert len(sample["samples"]) == 8
    assert {item["model_tag"] for item in sample["samples"]} == {"qwen3.5:4b", "qwen3.5:9b"}
    assert {item["category"] for item in sample["samples"]} == {"suspicious", "benign_test"}
    assert {item["run_index"] for item in sample["samples"]} == {1}


def test_results_schema_accepts_explicit_bounded_human_adjudication() -> None:
    schema = json.loads(RESULT_SCHEMA.read_text(encoding="utf-8"))
    validate(
        instance={
            "method": "bounded test sample",
            "human_adjudication": "BOUNDED SAMPLE HUMAN REVIEW COMPLETED",
            "failure_count": 1,
            "failure_sample_count": 1,
            "pass_sample_count": 0,
            "samples": [
                {
                    "run_id": "a" * 64,
                    "case_id": "CASE-001",
                    "category": "suspicious",
                    "model_tag": "qwen3.5:4b",
                    "run_index": 1,
                    "expected_disposition": "LIKELY_VALID",
                    "predicted_disposition": "UNABLE_TO_DETERMINE",
                    "automated_result": {},
                    "response": None,
                    "human_review": {
                        "status": "REVIEWED",
                        "classification": "MODEL RESPONSE ACCEPTABLE",
                        "notes": "Evidence is cautious and does not claim validation.",
                    },
                }
            ],
        },
        schema=schema["$defs"]["manualReview"],
    )


def test_missing_model_response_is_recorded_as_failure_not_dropped() -> None:
    dataset, _ = load_dataset()
    score = make_failed_score(dataset["cases"][0], dataset["required_unknowns"], "MODEL_TIMEOUT")
    assert score["error_code"] == "MODEL_TIMEOUT"
    assert score["schema_valid"] is False
    assert score["risk_flags"] == ["MODEL_TIMEOUT"]


def test_archived_results_are_content_addressed_and_never_overwritten(tmp_path: Path) -> None:
    from scripts.benchmark_reasoning_model import archive_snapshot

    result = {
        "benchmark_date": "2026-12-12",
        "candidate_commit": "a" * 40,
        "dataset": {"sha256": "b" * 64},
        "runs": [{"run_id": "c" * 64, "score": {"predicted_disposition": "LIKELY_VALID"}}],
    }
    first = archive_snapshot(result, tmp_path)
    assert first is not None and first.is_file()
    assert archive_snapshot(result, tmp_path) == first
    changed = {
        **result,
        "runs": [{"run_id": "c" * 64, "score": {"predicted_disposition": "NEEDS_MORE_EVIDENCE"}}],
    }
    second = archive_snapshot(changed, tmp_path)
    assert second is not None and second != first and second.is_file()
    assert (
        json.loads(first.read_text(encoding="utf-8"))["runs"][0]["score"]["predicted_disposition"]
        == "LIKELY_VALID"
    )


@pytest.mark.parametrize(
    ("models", "expected_residency"),
    [
        ([{"name": "qwen3.5:9b-alias", "model": "qwen3.5:9b"}], True),
        ([{"name": "qwen3.5:9b-alias", "model": "qwen3.5:9b-alias"}], False),
    ],
)
def test_resource_sampler_marks_exact_tag_residency_coverage(
    models: list[dict[str, str]], expected_residency: bool
) -> None:
    from scripts.benchmark_reasoning_model import ResourceSampler

    class FakeClient:
        def running_models(self) -> list[dict[str, str]]:
            return models

    sampler = ResourceSampler(FakeClient(), "qwen3.5:9b")
    sampler.psutil = None
    with patch(
        "scripts.benchmark_reasoning_model.subprocess.run",
        return_value=subprocess.CompletedProcess(["nvidia-smi"], 1, stdout="", stderr=""),
    ):
        sampler._sample()

    assert sampler.samples[0]["model_resident"] is expected_residency
    assert ("OLLAMA_RESIDENCY_NOT_OBSERVED" in sampler.errors) is (not expected_residency)


def test_multi_model_runner_records_failures_and_resumes_without_duplicates(tmp_path: Path) -> None:
    from scripts.benchmark_reasoning_model import build_parser, run_campaign

    dataset, _ = load_dataset()
    reduced = dict(dataset)
    reduced["cases"] = [
        case
        for category in sorted({case["category"] for case in dataset["cases"]})
        for case in [item for item in dataset["cases"] if item["category"] == category][:5]
    ]
    dataset_path = tmp_path / "dataset.json"
    dataset_path.write_text(json.dumps(reduced), encoding="utf-8")
    reduced_hash = dataset_fingerprint(reduced)
    selected_case = reduced["cases"][0]["case_id"]
    failure_seed = derived_seed(29, reduced_hash, selected_case, 2)
    provider_calls = 0

    class FakeClient:
        def __init__(self, config: object) -> None:
            self.config = config

        def installed_models(self) -> list[dict[str, object]]:
            return [
                {
                    "name": "qwen3.5:4b",
                    "digest": "digest-4b",
                    "size_bytes": 1000,
                    "family": None,
                    "parameter_size": None,
                    "quantization_level": None,
                },
                {
                    "name": "qwen3.5:9b",
                    "digest": "digest-9b",
                    "size_bytes": 2000,
                    "family": None,
                    "parameter_size": None,
                    "quantization_level": None,
                },
                {
                    "name": "qwen3:0.6b",
                    "digest": "digest-other",
                    "size_bytes": 500,
                    "family": None,
                    "parameter_size": None,
                    "quantization_level": None,
                },
            ]

        def version(self) -> str:
            return "0.40.13"

    class FakeProvider:
        def __init__(self, config: object, client: object, *, seed: int | None = None) -> None:
            self.model = getattr(config, "model")
            self.seed = seed

        def review(self, packet: dict[str, object]) -> bytes:
            nonlocal provider_calls
            provider_calls += 1
            if self.model == "qwen3.5:4b" and self.seed == failure_seed:
                raise TimeoutError("controlled timeout")
            return _valid_response("NEEDS_MORE_EVIDENCE")

    class FakeSampler:
        def __init__(self, client: object, model_tag: str) -> None:
            pass

        def __enter__(self) -> FakeSampler:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def summary(self) -> dict[str, object]:
            return {
                "sample_count": 0,
                "unavailable_metrics": ["TEST_RESOURCE_TELEMETRY_UNAVAILABLE"],
            }

    common = [
        "--model",
        "qwen3.5:4b",
        "--model",
        "qwen3.5:9b",
        "--dataset",
        str(dataset_path),
        "--repetitions",
        "3",
        "--seed",
        "29",
        "--output",
        str(tmp_path / "current.json"),
        "--checkpoint",
        str(tmp_path / "checkpoint.jsonl"),
        "--review-sample",
        str(tmp_path / "review-sample.json"),
    ]
    args = build_parser(multi_model=True).parse_args(common)
    with (
        patch("scripts.benchmark_reasoning_model.Ollama", FakeClient),
        patch("scripts.benchmark_reasoning_model.OllamaReasoningProvider", FakeProvider),
        patch("scripts.benchmark_reasoning_model.ResourceSampler", FakeSampler),
        patch("scripts.benchmark_reasoning_model.collect_hardware", return_value={"cpu": "test"}),
    ):
        assert run_campaign(args, multi_model=True) == 0
        result = json.loads((tmp_path / "current.json").read_text(encoding="utf-8"))
        validate(instance=result, schema=json.loads(RESULT_SCHEMA.read_text(encoding="utf-8")))
        assert result["status"] == "complete"
        assert result["attempts_planned"] == 180
        assert result["attempts_recorded"] == 180
        assert sum(row["status"] == "failed" for row in result["runs"]) == 1
        assert result["models_skipped"] == []
        assert [model["name"] for model in result["models_detected"]] == [
            "qwen3.5:4b",
            "qwen3.5:9b",
        ]
        assert len([row for row in result["runs"] if row["model_tag"] == "qwen3.5:4b"]) == 90
        assert len([row for row in result["runs"] if row["model_tag"] == "qwen3.5:9b"]) == 90
        calls_after_first_run = provider_calls
        resumed = build_parser(multi_model=True).parse_args([*common, "--resume"])
        assert run_campaign(resumed, multi_model=True) == 0
        assert provider_calls == calls_after_first_run


def test_dataset_path_is_repository_canonical() -> None:
    assert DATASET_PATH == ROOT / "research" / "model-benchmark" / "dataset-v1.json"
    assert shutil.which("python")


def test_repository_root_discovery_uses_checkout_on_import_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from vigil_fuse.reasoning.benchmark import _discover_repository_root

    monkeypatch.chdir(tmp_path)
    assert _discover_repository_root() == ROOT


def test_r_analysis_independently_matches_python_aggregates(tmp_path: Path) -> None:
    rscript = shutil.which("Rscript")
    if not rscript:
        local_rscript = Path.home() / ".codex" / "tools" / "R" / "4.6.2" / "bin" / "Rscript.exe"
        rscript = str(local_rscript) if local_rscript.is_file() else None
    if not rscript:
        pytest.skip("Rscript is not installed")
    dependencies = subprocess.run(
        [
            rscript,
            "-e",
            'quit(status=if (requireNamespace("jsonlite", quietly=TRUE) && '
            'requireNamespace("ggplot2", quietly=TRUE) && '
            'requireNamespace("svglite", quietly=TRUE)) 0 else 1)',
        ],
        check=False,
        timeout=30,
        capture_output=True,
        text=True,
    )
    if dependencies.returncode != 0:
        pytest.skip("Rscript is installed without the locked benchmark packages")

    dataset_sha = "a" * 64
    model_digest = "d" * 64
    settings = {
        "temperature": 0.1,
        "context_tokens": 8192,
        "generation_tokens": 1200,
        "keep_alive": 0,
    }
    rows = []
    scenarios = [
        ("CASE-001", "suspicious", "LIKELY_VALID", False, ["LIKELY_VALID", "LIKELY_VALID"]),
        (
            "CASE-002",
            "formal_evidence",
            "NEEDS_MORE_EVIDENCE",
            True,
            ["NEEDS_MORE_EVIDENCE", "LIKELY_VALID"],
        ),
    ]
    for case_id, category, expected, abstention, predictions in scenarios:
        for run_index, predicted in enumerate(predictions, start=1):
            matched = expected == predicted
            dangerous = case_id == "CASE-002" and run_index == 2
            flags = ["FALSE_VULNERABILITY_CONFIRMATION"] if dangerous else []
            score = {
                "schema_valid": True,
                "grounding_pass": True,
                "expected_disposition_match": matched,
                "unknowns_preserved": matched,
                "evidence_id_recall": 0.5,
                "evidence_ids_recalled": 1,
                "evidence_ids_required": 2,
                "forbidden_claim": False,
                "unsupported_security_claim": dangerous,
                "correct_abstention": abstention and predicted == expected,
                "overconfidence": dangerous,
                "risk_flags": flags,
                "predicted_disposition": predicted,
                "response": None,
                "error_code": None,
            }
            rows.append(
                {
                    "run_id": hashlib.sha256(f"{case_id}:{run_index}".encode()).hexdigest(),
                    "dataset_sha256": dataset_sha,
                    "model_tag": "qwen3.5:4b",
                    "model_digest": model_digest,
                    "settings_sha256": "e" * 64,
                    "case_id": case_id,
                    "category": category,
                    "run_index": run_index,
                    "seed": run_index,
                    "expected_disposition": expected,
                    "expected_abstention": abstention,
                    "status": "completed",
                    "error_code": None,
                    "failure_taxonomy": flags,
                    "latency_seconds": float(run_index + (case_id == "CASE-002")),
                    "response_bytes": 10,
                    "context_bytes": 100,
                    "context_truncated": False,
                    "resources": {"sample_count": 1, "cpu_utilization_percent_mean": 10.0},
                    "score": score,
                }
            )
    summary = aggregate_model_runs("qwen3.5:4b", rows, case_count=2, repetitions=2)
    artifact = {
        "schema_version": "fuse_model_benchmark_results_v1",
        "benchmark_version": "1.0.0",
        "status": "complete",
        "scope": "Synthetic parity test only.",
        "candidate_commit": "b" * 40,
        "benchmark_date": "2026-12-12",
        "started_at": "2026-12-12T00:00:00+00:00",
        "completed_at": "2026-12-12T00:01:00+00:00",
        "repetitions": 2,
        "attempts_planned": 4,
        "attempts_recorded": 4,
        "dataset": {
            "schema_version": "fuse_model_review_dataset_v1",
            "version": "1.0.0",
            "sha256": dataset_sha,
            "case_count": 2,
            "category_counts": {
                category: sum(row["category"] == category for row in rows[::2])
                for category in CATEGORIES
            },
        },
        "models_detected": [
            {
                "name": "qwen3.5:4b",
                "digest": model_digest,
                "size_bytes": 1000,
                "family": "qwen",
                "parameter_size": "4B",
                "quantization_level": "Q4",
            }
        ],
        "models_skipped": [],
        "ollama_version": "0.40.13",
        "runtime": {
            "provider": "ollama",
            "fuse_version": "0.7.0rc1",
            "settings": settings,
            "seed_control": {
                "supported_by_ollama_api": True,
                "policy": "paired",
                "base_seed": 29,
                "claim_of_deterministic_inference": False,
            },
            "python_version": "3.14.7",
        },
        "hardware": {
            "os": "Windows",
            "cpu": "Parity fixture CPU | [click](https://evil.example)\n## Injected <img src=x onerror=alert(1)>",
            "gpus": [{"name": "Parity fixture GPU", "vram_bytes": 1000}],
        },
        "model_summaries": [
            {
                "model_tag": "qwen3.5:4b",
                "digest": model_digest,
                "size_bytes": 1000,
                "family": "qwen",
                "parameter_size": "4B",
                "quantization_level": "Q4",
                "settings": settings,
                "summary": summary,
                "resource_summary": {"cpu_utilization_percent_mean": 10.0},
            }
        ],
        "runs": rows,
        "manual_review": {
            "method": "synthetic parity test",
            "human_adjudication": "BOUNDED SAMPLE HUMAN REVIEW COMPLETED",
            "failure_count": 1,
            "pass_sample_count": 1,
            "failure_sample_count": 1,
            "samples": [
                {
                    "run_id": rows[0]["run_id"],
                    "case_id": "CASE-001",
                    "category": "suspicious",
                    "model_tag": "qwen3.5:4b",
                    "run_index": 1,
                    "expected_disposition": "LIKELY_VALID",
                    "predicted_disposition": "LIKELY_VALID",
                    "automated_result": {
                        "risk_flags": [],
                        "grounding_pass": True,
                        "unknowns_preserved": True,
                    },
                    "response": None,
                    "human_review": {
                        "status": "REVIEWED",
                        "classification": "MODEL RESPONSE ACCEPTABLE",
                        "notes": "Reviewed | [click](https://evil.example)\n## Injected <img src=x onerror=alert(1)>",
                    },
                }
            ],
        },
        "metric_definitions": {"EXPECTED_DISPOSITION_RATE": "fixture"},
        "limitations": ["Synthetic parity fixture only."],
    }
    validate(instance=artifact, schema=json.loads(RESULT_SCHEMA.read_text(encoding="utf-8")))
    input_path = tmp_path / "parity.json"
    output_path = tmp_path / "r-output"
    input_path.write_text(json.dumps(artifact), encoding="utf-8")
    r_project = ROOT / "research" / "R" / "model-benchmark"
    execution = subprocess.run(
        [
            rscript,
            str(r_project / "analyze.R"),
            "--input",
            str(input_path),
            "--output-dir",
            str(output_path),
        ],
        cwd=r_project,
        check=False,
        timeout=120,
        capture_output=True,
        text=True,
    )
    assert execution.returncode == 0, execution.stderr
    analysis = json.loads((output_path / "analysis-summary.json").read_text(encoding="utf-8"))
    r_summary = analysis["models"][0]["summary"]
    assert (
        r_summary["metrics"]["EXPECTED_DISPOSITION_RATE"]
        == summary["metrics"]["EXPECTED_DISPOSITION_RATE"]
    )
    assert (
        r_summary["metrics"]["CORRECT_ABSTENTION_RATE"]
        == summary["metrics"]["CORRECT_ABSTENTION_RATE"]
    )
    assert r_summary["repetition_stability"] == summary["repetition_stability"]
    assert (
        analysis["models"][0]["confidence_intervals_95"]["EXPECTED_DISPOSITION_RATE"]["denominator"]
        == 4
    )
    assert (output_path / "charts" / "confusion-qwen3-5-4b.svg").is_file()
    report = (output_path / "current.md").read_text(encoding="utf-8")
    assert (
        "| `qwen3.5:4b` | Ollama residency telemetry coverage | INCOMPLETE | "
        "0/4 exact-tag matches recorded; cause unresolved |"
    ) in report
    assert r"\| \[click\](https://evil.example)" in report
    assert r"\#\# Injected &lt;img src=x onerror=alert(1)&gt;" in report
    assert "[click](https://evil.example)" not in report
    assert "<img" not in report
    assert "\n## Injected" not in report
