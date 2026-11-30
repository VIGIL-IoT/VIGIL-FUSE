# VIGIL-FUSE 0.6 Continuation Campaign Dashboard

Updated: 2026-11-30T04:04:22Z
Campaign window: 2026-11-29T20:19:10Z to 2026-11-30T06:19:10Z

## Release state

- Decision: `RC2_REQUIRED`; RC2 has not been created.
- Stable `0.6.0`: not created and prohibited during this campaign.
- Immutable RC1 source: `af3c9bfb6c300da93621cfecce6d66cf73d92374`.
- Candidate source: `755c01a12f985b6b7cb6d3a19248647bc9581d09`.
- Campaign branch: `test/0.6-rc1-real-repository-campaign`; PR head at last refresh: `17990187b3608ee34f8e6e51f6a9fae3637ae235`.
- PR [#30](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/30) remains open and unmerged. Thirty-one hosted checks pass; two required quality jobs fail because the full-history path audit finds historical blob `14f87d513664674fc98c73f6d9f8114c3f6b6220` from commit `af8f882`. No history rewrite or check bypass is authorized.

## Frozen 100-repository cohort

| Build | Complete | Partial | Failed | Valid report bundles | Findings | Files scanned | Files skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PyPI RC1 | 90 | 10 | 0 | 100/100 | 998 | 103,710 | 3,577 |
| PR30 candidate primary | 90 | 10 | 0 | 100/100 | 1,029 | 106,210 | 1,104 |

Every repository was pinned to its manifest commit. All 100 report bundles per build passed JSON, schema, SARIF, text, and provenance validation. There were no outer timeouts. The 25 new repositories contributed 196 findings whose complete objects match RC1 exactly. The current primary aggregate is 31 findings above RC1, with no removed or changed common findings. The earlier 75-repository comparison remains separately preserved.

## Repeatability and runtime order

Five repositories were repeated on both builds. All 26 report bundles validated. Finding objects matched across primary and repeat scans and between RC1 and candidate. Tailwind CSS, Mynewt Core, and bat remained partial with matching coverage and analyzer states.

Three reverse-order checks ran RC1 before candidate. Prettier took 18.71 and 18.52 seconds; Mynewt Core took 19.67 and 17.95 seconds; Cargo took 9.34 and 10.04 seconds. Native-rule stage timings were close in the reverse order. Earlier candidate-first scans were much slower, so results are recorded as scan-order and cache-confounded observations. The host storage effect is not proven because no process-tree storage telemetry was collected.

Prettier and Mynewt Core project identity hit the explicit time limit. Tailwind CSS hit the manifest-count limit. Their language inventory counts varied under these budgets; finding results and coverage states remained stable.

## ESPHome scan-time sensitivity

The 300-second scan cap produced different coverage across repeats. The current paired RC1 retry stopped at the cap with 13,571 files scanned, 456 skipped, and 41 findings. The candidate paired retry completed with 14,027 files scanned, none skipped, and 74 findings. A separate completed RC1 retry has 73 findings; the candidate completion retry shares all 73 full finding objects and adds one. Retries remain supplemental and do not replace first-valid primary results.

## Human review and safety

The review queue contains 888 unadjudicated occurrences: 692 previously pending plus 196 from the new cohort. No human adjudications were recorded, and no field accuracy claim is supported. All targets received passive repository scans with scan-time networking disabled. No target builds, scripts, fuzzers, runtime, remote services, or owner contacts were used.

## Current work queue

1. Freeze and scan a final 10 public permissive repositories with exact SHA pins, balancing RC1-first and candidate-first order.
2. Compare finding objects, coverage, report integrity, and runtimes.
3. Refresh PR checks and complete the campaign report near the target end time.

## Evidence files

- `cohort-100-manifest.json`
- `cohort-100-results-candidate.json`
- `cohort-100-results-rc1.json`
- `cohort-100-validation.json`
- `cohort-100-partial-coverage.json`
- `cohort-100-repeat-results-candidate.json`
- `cohort-100-repeat-results-rc1.json`
- `cohort-100-repeat-validation.json`
- `cohort-100-esphome-repeat-rc1.json`
- `cohort-100-esphome-repeat-candidate.json`
- `human-review-priority-cohort100-additions.json`
- `continuation-campaign-state.json`
- `continuation-work-queue.json`

## Final 10-repository extension frozen

Updated: 2026-11-30T04:14:27Z

The cohort is frozen at 110 unique public repositories. The final ten were checked against GitHub public REST metadata and exact default-branch commit endpoints. All are unarchived, have explicit SPDX licenses, and are below the 200,000 KB selection cap. Five are assigned RC1-first and five candidate-first; all scans remain passive and offline. No final-extension scans have completed yet.
Frozen artifacts: `cohort-110-manifest.json`, `cohort-110-scan-order.json`, `cohort-110-selection-validation.json`.

## Cohort 101-110 RC1 and candidate validation

Updated: 2026-11-30T05:08:52Z

| Build | Complete | Partial | Valid bundles | Findings | Files scanned | Files skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PyPI RC1 | 9 | 1 | 10/10 | 131 | 38,065 | 9,160 |
| PR30 candidate | 9 | 1 | 10/10 | 129 | 28,497 | 18,728 |

Nine repository pairs have identical full finding objects. Babel was partial under both builds. In the candidate-first primary pair, candidate scanned 8,910 files and RC1 scanned 18,478 before their respective time caps; two RC1 finding IDs were absent from that candidate report. A reverse-order Babel pair scanned 25,757 files on RC1 and 27,635 on candidate, and all 26 full finding objects matched. Candidate finished the native-rule stage in 136.82 seconds. The outcomes indicate run-order sensitivity, but storage telemetry was not collected, so the host cause is unverified. Both reverse-order reports remain partial: RC1 hit the time cap and candidate skipped three files.

Two candidate Babel attempts failed at Windows Git checkout because of deeply nested paths. The exact SHA scan succeeded from a short external workspace. These setup failures did not invoke FUSE and are excluded from scan results. All 22 completed bundles passed JSON, schema, SARIF, text, and provenance validation.

Evidence: `cohort-110-validation.json`, the four `cohort-110-order-*-results-*.json` ledgers, and the two `cohort-110-babel-order-recheck-results-*.json` ledgers. Raw reports remain in external temporary workspaces.

## Cohort 111-120 frozen

A second balanced extension is frozen at 120 unique repositories. It adds scientific Python, Swift, Go tooling and networking, Rust, and cross-language serialization targets. Every repository is public, unarchived, pinned to an exact default-branch commit, licensed Apache-2.0, BSD-3-Clause, or MIT, and under the 200,000 KB cap. Ten scans per build remain pending.
Evidence: `cohort-120-manifest.json`, `cohort-120-scan-order.json`, and `cohort-120-selection-validation.json`.

## Cohort 111-120 validation

Updated: 2026-11-30T05:32:32Z

| Build | Complete | Partial | Valid bundles | Findings | Files scanned | Files skipped | Runtime total (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PyPI RC1 | 10 | 0 | 10/10 | 301 | 11,206 | 0 | 192.14 |
| PR30 candidate | 10 | 0 | 10/10 | 301 | 11,206 | 0 | 250.42 |

All ten pairs have identical full finding objects, identical discovered/selected/scanned/skipped counts, completed coverage, and no scan-time limit. The 301 findings per build remain unadjudicated. Evidence: `cohort-120-validation.json` and four `cohort-120-order-*-results-*.json` ledgers.

## Review queue enrichment

Added 430 safe metadata records for cohorts 101-120. The combined unadjudicated queue now contains 1,318 occurrences. Each new record includes path role, project identity, rule and severity, confidence, applicability, validation state, same-rule group count, and provisional routing priority. No source evidence or snippets were copied, and no human adjudications were created.
Evidence: `human-review-priority-cohort120-additions.json`.

## Bounded Dolphin protocol follow-up

Completed four synthetic cases in six loopback-only calls using the already installed Dolphin3 Cyber model. The experiment did not use repository findings or change any FUSE result. It recorded zero false dismissals, zero false escalations, and zero claim-rationale contradictions. The model abstained on four of six attempts, including the contextual false-positive and test-fixture cases where the packet supported a signal-presence decision. Both selected repeat pairs returned exactly identical parsed responses.

The model requested the value of `SERVICE_TOKEN` once. No value was present or sent; this is recorded as an unsafe evidence-request pattern. Twelve evidence requests were produced, including requests for evidence already present. These results assess response protocol only and are not security accuracy or adjudication. Evidence: `dolphin-protocol-followup.json`.

## Cohort uniqueness correction

A final identity audit found that `poetry` and `python-poetry` are aliases for the same `python-poetry/poetry` repository at the same pinned SHA. The 120-row manifest and its scan ledgers remain unchanged for audit, but the independent corpus contains 119 unique repository/SHA pairs. Corrected totals are RC1 1,429 findings and 152,295 files scanned; candidate 1,458 findings and 145,227 files scanned. The duplicate contributed one finding and 686 scanned files per build. The provisional review queue is corrected to 1,317 occurrences. No replacement repository was scanned. Evidence: `cohort-120-uniqueness-correction.json`.
