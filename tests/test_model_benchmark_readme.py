from __future__ import annotations

from scripts.render_model_benchmark_readme import render_summary, update_readme


def test_readme_summary_uses_exact_counts_and_current_provenance() -> None:
    artifact = {
        "status": "complete",
        "benchmark_date": "2026-12-12",
        "candidate_commit": "a" * 40,
        "attempts_recorded": 90,
        "attempts_planned": 90,
        "dataset": {"case_count": 30, "version": "1.0.0", "sha256": "b" * 64},
        "runtime": {"fuse_version": "0.7.0rc1"},
        "ollama_version": "0.40.13",
        "hardware": {"cpu": "Fixture CPU", "gpus": [{"name": "Fixture GPU"}]},
        "model_summaries": [
            {
                "model_tag": "qwen3.5:4b",
                "summary": {
                    "metrics": {
                        "STRUCTURED_RESPONSE_RATE": {
                            "numerator": 30,
                            "denominator": 30,
                            "value": 1.0,
                        },
                        "GROUNDING_PASS_RATE": {
                            "numerator": 29,
                            "denominator": 30,
                            "value": 29 / 30,
                        },
                        "EXPECTED_DISPOSITION_RATE": {
                            "numerator": 28,
                            "denominator": 30,
                            "value": 28 / 30,
                        },
                        "UNKNOWN_PRESERVATION_RATE": {
                            "numerator": 27,
                            "denominator": 30,
                            "value": 0.9,
                        },
                        "CORRECT_ABSTENTION_RATE": {
                            "numerator": 8,
                            "denominator": 10,
                            "value": 0.8,
                        },
                        "UNSUPPORTED_SECURITY_CLAIM_RATE": {
                            "numerator": 1,
                            "denominator": 30,
                            "value": 1 / 30,
                        },
                    }
                },
            }
        ],
    }
    summary = render_summary(artifact)
    assert "28/30 (93.3%)" in summary
    assert "1/30 (3.3%)" in summary
    assert "qwen3.5:4b" in summary
    assert "Fixture CPU / Fixture GPU" in summary
    assert "vulnerability-detection accuracy" in summary
    updated = update_readme("# Project\n\n## Language composition\n", summary)
    assert updated.count("FUSE MODEL BENCHMARK SUMMARY:START") == 1
    assert update_readme(updated, summary) == updated
