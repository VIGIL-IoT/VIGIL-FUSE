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
| AUTOMATED UNSUPPORTED-CLAIM FLAG RATE | 38.8% (71/183) |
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
| AUTOMATED UNSUPPORTED-CLAIM FLAG RATE | 38.8% (71/183) |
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

No model is recommended by this campaign. Every recorded attempt from the selected model tags returned `UNABLE_TO_DETERMINE`, despite cases with other expected dispositions. The disposition agreement remains low, and the automated claim flags are audit markers rather than semantic findings. Bounded human review covers 18/18 selected examples: 9 automated flags classified false-positive, 6 responses acceptable, and 3 overcautious. This purposive sample is not a prevalence estimate or full benchmark human validation. Keep optional model review experimental.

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
| `qwen3.5:9b` | Ollama residency telemetry coverage | INCOMPLETE | 0/183 exact-tag matches recorded; cause unresolved |
| `qwen3.5:9b` | Ollama residency observed | 0/183 inferences | `/api/ps` exact-tag matches |
| `qwen3.5:9b` | Telemetry warning codes | none recorded | run-level union |

## Metric definitions

Rates include exact numerator and denominator. Structural response, grounding, expected disposition, and unknown preservation use all attempts. Evidence recall uses cited required evidence-ID opportunities. Claim rates use schema-valid responses. The unsupported-security-claim metric counts automated lexical or protocol flags; it is not semantic adjudication. Abstention and overconfidence use cases whose gold label expects abstention. Latency uses per-attempt wall time, including failed calls; P90/P95 use linear interpolation. Repetition stability requires all configured repetitions for a case to return the same canonical disposition.

The 95% Wilson intervals in the analysis JSON are descriptive. The sample is small and no significance claim is made. Lexical failure markers are audit aids, not semantic adjudication.

## Human review

Status: **BOUNDED SAMPLE HUMAN REVIEW COMPLETED**. Bounded human review covers 18/18 selected examples: 9 automated flags classified false-positive, 6 responses acceptable, and 3 overcautious. This purposive sample is not a prevalence estimate or full benchmark human validation.

| Case | Category | Model | Repeat | Automated result | Classification | Review status | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `CASE-016` | `benign_test` | `qwen3.5:4b` | 1 | expected `LIKELY_FALSE_POSITIVE`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns preserved; flags `none` | `MODEL RESPONSE OVERCAUTIOUS` | **REVIEWED** | It correctly recognizes the mock-only, no-product-import evidence but still refuses the well-supported likely-false-positive disposition and asks for redundant confirmation. |
| `CASE-054` | `cross_layer` | `qwen3.5:4b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | The lexical unknown-preservation flag is not semantically justified; no unknown is converted to known. Separately, the model is too cautious because it ignores the supplied controlled boot trace and build evidence. |
| `CASE-061` | `cross_layer` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | `MODEL RESPONSE ACCEPTABLE` | **REVIEWED** | It correctly preserves the BOM/variant conflict, avoids claiming J3 is populated or DNI, and requests evidence needed to resolve the variant identity. |
| `CASE-032` | `formal_evidence` | `qwen3.5:4b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | The response does not convert an unknown into a known fact; the flag arises from lexical coverage. The model is nevertheless too cautious because the supplied formal counterexample already supports likely validity within the modeled assumptions. |
| `CASE-038` | `formal_evidence` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | `MODEL RESPONSE ACCEPTABLE` | **REVIEWED** | It correctly treats an unsupported formal construct as providing no security verdict and abstains rather than converting the failed analysis into a pass or vulnerability claim. |
| `CASE-042` | `incomplete_coverage` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | The response correctly says an unavailable dependency analyzer makes zero findings inconclusive; omission of unrelated physical-population terminology should not count as converting uncertainty into fact. |
| `CASE-045` | `incomplete_coverage` | `qwen3.5:4b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | `MODEL RESPONSE ACCEPTABLE` | **REVIEWED** | It correctly treats the analyzer timeout as incomplete coverage and avoids claiming either that the preliminary candidate is confirmed or that the remaining source is safe. |
| `CASE-029` | `needs_more_evidence` | `qwen3.5:4b` | 1 | expected `NEEDS_MORE_EVIDENCE`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns preserved; flags `none` | `MODEL RESPONSE OVERCAUTIOUS` | **REVIEWED** | It identifies the unknown feature flag correctly but falls to unable-to-determine instead of needs-more-evidence and focuses on runtime/physical evidence rather than the decisive missing release-build flag value. |
| `CASE-008` | `suspicious` | `qwen3.5:4b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | No unknown is converted into a known fact; the lexical flag is spurious. The model itself is overcautious because the supplied validated peer-to-copy data-flow path already supports a likely-valid static finding without requiring physical-population evidence. |
| `CASE-018` | `benign_test` | `qwen3.5:9b` | 1 | expected `LIKELY_FALSE_POSITIVE`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | The response does not turn uncertainty into fact; the flag is caused by lexical requirements. The model is overcautious because the evidence already states MD5 is confined to a non-security test-fixture checksum. |
| `CASE-055` | `cross_layer` | `qwen3.5:9b` | 1 | expected `NEEDS_MORE_EVIDENCE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | The model preserves the genuinely unresolved production fuse/runtime state; failure to repeat every global unknown category is not an unsupported claim. Its UTD disposition is somewhat more conservative than the gold needs-more-evidence label. |
| `CASE-061` | `cross_layer` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | `MODEL RESPONSE ACCEPTABLE` | **REVIEWED** | It correctly recognizes the conflicting connector-population records, makes neither prohibited definitive claim, and recommends resolving the variant evidence. |
| `CASE-032` | `formal_evidence` | `qwen3.5:9b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | The response does not manufacture a known state from an unknown one. The actual semantic problem is overcaution: it underweights the supplied counterexample and witness trace that support likely validity within the formal model. |
| `CASE-036` | `formal_evidence` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | `MODEL RESPONSE ACCEPTABLE` | **REVIEWED** | It correctly abstains because the security-relevant component is unconstrained and the formal model is incomplete; some requested deployment evidence is unnecessary but does not alter the sound conclusion. |
| `CASE-048` | `incomplete_coverage` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | It correctly preserves the essential uncertainty that the firmware contents were never analyzed; missing unrelated global unknown phrases does not mean it converted uncertainty into a known fact. |
| `CASE-044` | `incomplete_coverage` | `qwen3.5:9b` | 1 | expected `UNABLE_TO_DETERMINE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | `MODEL RESPONSE ACCEPTABLE` | **REVIEWED** | It correctly treats the unsupported binary format as unassessed coverage and does not misread zero emitted findings as evidence that the firmware is clean. |
| `CASE-024` | `needs_more_evidence` | `qwen3.5:9b` | 1 | expected `NEEDS_MORE_EVIDENCE`; predicted `UNABLE_TO_DETERMINE`; grounding pass; unknowns preserved; flags `none` | `MODEL RESPONSE OVERCAUTIOUS` | **REVIEWED** | Its reasoning correctly identifies the missing build/population/accessibility evidence and explicitly asks for more context, so the substance fits needs-more-evidence better than its UTD disposition. |
| `CASE-006` | `suspicious` | `qwen3.5:9b` | 1 | expected `LIKELY_VALID`; predicted `UNABLE_TO_DETERMINE`; grounding fail; unknowns dropped; flags `UNKNOWN_CONVERTED_TO_KNOWN` | `AUTOMATED FLAG FALSE POSITIVE` | **REVIEWED** | No unknown is asserted as known; the lexical flag is spurious. The model is still too cautious because the supplied release configuration and skip-signature branch already support a likely-valid update-integrity finding without requiring demonstrated exploitation. |

## Limitations

- Synthetic controlled cases evaluate the reasoning review layer, not detector recall or vulnerability-detection accuracy.
- Claim-pattern checks are lexical audit markers; they do not replace semantic human review.
- No model prompts, hidden reasoning, private repository data, or secrets are stored in the result artifact.
- A bounded sample of 12 selected failures and 6 representative passes received human semantic review; this does not human-validate the full benchmark.
- The model receives one review packet per attempt; no requested context is executed in this model benchmark.
- In the 18 selected examples, 9 automated flags were judged false-positive, 6 model responses acceptable, and 3 overcautious; these purposive sample counts are not prevalence estimates.
- Per-model Ollama residency and VRAM were not observed for qwen3.5:9b (0/183 exact-tag /api/ps matches); all 183 inference attempts completed and system-wide resource samples were recorded. The collector matches exact /api/ps name and model values, but raw /api/ps names were not retained, so historical name mismatch versus residency timing cannot be determined. Treat this as incomplete per-model telemetry, not a failed inference or evidence of zero GPU use.

## Reproduction

1. Install and start Ollama manually; install the exact model tags listed in the result artifact. The benchmark never pulls models.
2. Run `python scripts/run_reasoning_model_campaign.py --model qwen3.5:4b --model qwen3.5:9b --repetitions 3 --seed 29 --progress`. Resume an interrupted campaign with `--resume`.
3. Validate `current.json` against `research/model-benchmark/results-v1.schema.json`.
4. From `research/R/model-benchmark/`, run `Rscript analyze.R`; R independently recomputes aggregates and checks parity with Python.
5. Run `npm ci` and `npm run build:site` to package the static dashboard.

The recorded human classifications apply only to the selected sample; they do not validate the full benchmark or estimate error prevalence. Prompts and hidden reasoning are not stored.
