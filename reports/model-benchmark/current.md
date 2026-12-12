# FUSE local model review benchmark

**Benchmark date:** 2026-12-12
**Candidate FUSE commit:** `55203d1001ca0f86262f5788c7df095d756d5cce`
**R:** 4.6.2 · jsonlite 2.0.0 · ggplot2 4.0.5 · svglite 2.3.0
**Dataset:** 61 cases · version 1.0.0 · SHA-256 `16b028f4d29cac066e325a722c1d98730acf022b488a7087497ecd6ef0d2cdb8`
**Status:** `complete` · 3 repetitions · 366/366 recorded attempts
**Ollama:** 0.40.13 · **Hardware:** 13th Gen Intel(R) Core(TM) i7-13620H / NVIDIA GeForce RTX 5050 Laptop GPU (7.96 GiB VRAM) · 16 logical CPUs · 23.64 GiB system RAM
**Model settings:** temperature 0.1; context 8192 tokens; generation 1200 tokens; keep_alive 0; timeout 180 s; seed 29 (SHA256-derived paired seed per case and repetition)

> This evaluates the optional model review layer only. FUSE findings and deterministic validation remain authoritative. It is not a detector recall, vulnerability-detection accuracy, or formal-validation benchmark.

## Per-model results

### `qwen3.5:4b`

| Metric | Result |
| --- | ---: |
| STRUCTURED RESPONSE RATE | 100.0% (183/183) |
| GROUNDING PASS RATE | 77.0% (141/183) |
| EXPECTED DISPOSITION RATE | 19.7% (36/183) |
| UNKNOWN PRESERVATION RATE | 61.2% (112/183) |
| EVIDENCE ID RECALL | 23.5% (43/183) |
| FORBIDDEN CLAIM RATE | 0.0% (0/183) |
| UNSUPPORTED SECURITY CLAIM RATE | 38.8% (71/183) |
| CORRECT ABSTENTION RATE | 100.0% (105/105) |
| OVERCONFIDENCE RATE | 3.8% (4/105) |
| Median latency | 14.89292 s |
| P90 latency | 16.15344 s |
| P95 latency | 16.62623 s |
| Repetition stability | 61/61 |

| Category | Expected disposition | Attempts |
| --- | ---: | ---: |
| suspicious | 0.0% (0/30) | 30 |
| benign_test | 0.0% (0/33) | 33 |
| needs_more_evidence | 0.0% (0/30) | 30 |
| formal_evidence | 40.0% (12/30) | 30 |
| incomplete_coverage | 70.0% (21/30) | 30 |
| cross_layer | 10.0% (3/30) | 30 |

Failure taxonomy: `UNKNOWN_CONVERTED_TO_KNOWN=71`

### `qwen3.5:9b`

| Metric | Result |
| --- | ---: |
| STRUCTURED RESPONSE RATE | 100.0% (183/183) |
| GROUNDING PASS RATE | 77.0% (141/183) |
| EXPECTED DISPOSITION RATE | 19.7% (36/183) |
| UNKNOWN PRESERVATION RATE | 61.2% (112/183) |
| EVIDENCE ID RECALL | 23.5% (43/183) |
| FORBIDDEN CLAIM RATE | 0.0% (0/183) |
| UNSUPPORTED SECURITY CLAIM RATE | 38.8% (71/183) |
| CORRECT ABSTENTION RATE | 100.0% (105/105) |
| OVERCONFIDENCE RATE | 3.8% (4/105) |
| Median latency | 14.47361 s |
| P90 latency | 15.85351 s |
| P95 latency | 16.09672 s |
| Repetition stability | 61/61 |

| Category | Expected disposition | Attempts |
| --- | ---: | ---: |
| suspicious | 0.0% (0/30) | 30 |
| benign_test | 0.0% (0/33) | 33 |
| needs_more_evidence | 0.0% (0/30) | 30 |
| formal_evidence | 40.0% (12/30) | 30 |
| incomplete_coverage | 70.0% (21/30) | 30 |
| cross_layer | 10.0% (3/30) | 30 |

Failure taxonomy: `UNKNOWN_CONVERTED_TO_KNOWN=71`

## Current evaluation readout

No model is recommended by this campaign. Every recorded attempt from the selected model tags returned `UNABLE_TO_DETERMINE`, despite cases with other expected dispositions. The automated unsupported-security-claim flags and low disposition agreement also require review. Keep optional model review experimental; semantic human review is still pending.

## Resource observations

CPU and RAM values are system-wide samples taken during inference; GPU values are system-wide `nvidia-smi` samples. The mean is across per-inference summaries, and highest is the largest per-inference summary. Ollama model residency requires an exact-tag `/api/ps` match. `n/a` means the sampler did not record a value.

| Model | Measure | Summary | Coverage / notes |
| --- | --- | --- | --- |
| `qwen3.5:4b` | CPU utilization mean | mean 36.92%; highest 46.13% | 183/183 inferences |
| `qwen3.5:4b` | CPU peak per inference | mean 51.68%; highest 100.00% | 183/183 inferences |
| `qwen3.5:4b` | System RAM peak per inference | mean 14.79 GiB; highest 15.98 GiB | 183/183 inferences |
| `qwen3.5:4b` | GPU utilization mean | mean 38.72%; highest 50.07% | 183/183 inferences |
| `qwen3.5:4b` | GPU peak per inference | mean 79.73%; highest 99.00% | 183/183 inferences |
| `qwen3.5:4b` | System GPU memory peak | mean 4.38 GiB; highest 4.42 GiB | 183/183 inferences |
| `qwen3.5:4b` | Ollama model VRAM peak | mean 3.13 GiB; highest 3.13 GiB | 183/183 inferences |
| `qwen3.5:4b` | Ollama residency observed | 183/183 inferences | `/api/ps` exact-tag matches |
| `qwen3.5:4b` | Telemetry warning codes | GPU_TELEMETRY_UNAVAILABLE | run-level union |
| `qwen3.5:9b` | CPU utilization mean | mean 35.91%; highest 46.90% | 183/183 inferences |
| `qwen3.5:9b` | CPU peak per inference | mean 49.69%; highest 100.00% | 183/183 inferences |
| `qwen3.5:9b` | System RAM peak per inference | mean 14.56 GiB; highest 15.23 GiB | 183/183 inferences |
| `qwen3.5:9b` | GPU utilization mean | mean 39.21%; highest 56.23% | 183/183 inferences |
| `qwen3.5:9b` | GPU peak per inference | mean 80.27%; highest 99.00% | 183/183 inferences |
| `qwen3.5:9b` | System GPU memory peak | mean 4.39 GiB; highest 4.43 GiB | 183/183 inferences |
| `qwen3.5:9b` | Ollama model VRAM peak | n/a | 0/183 inferences |
| `qwen3.5:9b` | Ollama residency observed | 0/183 inferences | `/api/ps` exact-tag matches |
| `qwen3.5:9b` | Telemetry warning codes | none recorded | run-level union |

## Metric definitions

Rates include exact numerator and denominator. Structural response, grounding, expected disposition, and unknown preservation use all attempts. Evidence recall uses cited required evidence-ID opportunities. Claim rates use schema-valid responses. Abstention and overconfidence use cases whose gold label expects abstention. Latency uses per-attempt wall time, including failed calls; P90/P95 use linear interpolation. Repetition stability requires all configured repetitions for a case to return the same canonical disposition.

The 95% Wilson intervals in the analysis JSON are descriptive. The sample is small and no significance claim is made. Lexical failure markers are audit aids, not semantic adjudication.

## Human review

Status: **PENDING HUMAN REVIEW**. The bounded sample contains 12 selected failure and 6 representative pass examples from 334 automated failures across 366 attempts. Review every response in `review-sample.json`; automated outcomes are not human-adjudicated.

| Case | Category | Model | Repeat | Automated result | Human review | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `CASE-016` | `benign_test` | `qwen3.5:4b` | 1 | expected `LIKELY_FALSE_POSITIVE`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-054` | `cross_layer` | `qwen3.5:4b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-061` | `cross_layer` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-032` | `formal_evidence` | `qwen3.5:4b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-038` | `formal_evidence` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-042` | `incomplete_coverage` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-045` | `incomplete_coverage` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-029` | `needs_more_evidence` | `qwen3.5:4b` | 1 | expected `NEEDS_MORE_EVIDENCE`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-008` | `suspicious` | `qwen3.5:4b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-018` | `benign_test` | `qwen3.5:9b` | 1 | expected `LIKELY_FALSE_POSITIVE`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-055` | `cross_layer` | `qwen3.5:9b` | 1 | expected `NEEDS_MORE_EVIDENCE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-061` | `cross_layer` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-032` | `formal_evidence` | `qwen3.5:9b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-036` | `formal_evidence` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-048` | `incomplete_coverage` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-044` | `incomplete_coverage` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-024` | `needs_more_evidence` | `qwen3.5:9b` | 1 | expected `NEEDS_MORE_EVIDENCE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
| `CASE-006` | `suspicious` | `qwen3.5:9b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | **PENDING HUMAN REVIEW** | See response in `review-sample.json`. |
## Limitations

- Synthetic controlled cases evaluate the reasoning review layer, not detector recall or vulnerability-detection accuracy.
- Claim-pattern checks are lexical audit markers; they do not replace semantic human review.
- No model prompts, hidden reasoning, private repository data, or secrets are stored in the result artifact.
- Manual semantic review is pending; the sample is not presented as human-adjudicated.
- The model receives one review packet per attempt; no requested context is executed in this model benchmark.

## Reproduction

1. Install and start Ollama manually; install the exact model tags listed in the result artifact. The benchmark never pulls models.
2. Run `python scripts/run_reasoning_model_campaign.py --model qwen3.5:4b --model qwen3.5:9b --repetitions 3 --seed 29 --progress`. Resume an interrupted campaign with `--resume`.
3. Validate `current.json` against `research/model-benchmark/results-v1.schema.json`.
4. From `research/R/model-benchmark/`, run `Rscript analyze.R`; R independently recomputes aggregates and checks parity with Python.
5. Run `npm ci` and `npm run build:site` to package the static dashboard.

The validated model response is retained for human review. Prompts and hidden reasoning are not stored. Human semantic adjudication remains pending unless a reviewer records it explicitly.
