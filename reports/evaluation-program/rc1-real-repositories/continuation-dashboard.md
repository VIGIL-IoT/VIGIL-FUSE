# VIGIL-FUSE 0.6 Continuation Campaign Dashboard

Updated: 2026-11-30T03:34:57Z
Campaign window: 2026-11-29T20:19:10Z to 2026-11-30T06:19:10Z

## Release state

- Decision: `RC2_REQUIRED`; RC2 has not been created.
- Stable `0.6.0`: not created and prohibited during this campaign.
- Immutable RC1 source: `af3c9bfb6c300da93621cfecce6d66cf73d92374`.
- Candidate source: `755c01a12f985b6b7cb6d3a19248647bc9581d09`.
- Campaign branch: `test/0.6-rc1-real-repository-campaign`; the PR head at the last status refresh was `12db040872381e3972200848530c5101d942102c`.
- PR [#30](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/30) remains open and unmerged. Thirty-one hosted checks pass; two required quality jobs fail because a full-history path audit finds historical blob `14f87d513664674fc98c73f6d9f8114c3f6b6220` from commit `af8f882`. No history rewrite or check bypass is authorized.

## Frozen 100-repository cohort

| Build | Complete | Partial | Failed | Valid report bundles | Findings | Files scanned | Files skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PyPI RC1 | 90 | 10 | 0 | 100/100 | 998 | 103,710 | 3,577 |
| PR30 candidate primary | 90 | 10 | 0 | 100/100 | 1,029 | 106,210 | 1,104 |

Every repository was pinned to its manifest commit. All 100 report bundles per build passed JSON, schema, SARIF, text, and provenance validation. There were no outer timeouts. The 25 new repositories contributed 196 findings whose complete finding objects match RC1 exactly, with no additions, removals, or changed objects.

The current primary aggregate is 31 findings above RC1, with no removed or changed common findings. The new addition cohort has no differential. Earlier 75-repository exact comparison remains in its own artifact and is not rewritten.

## ESPHome scan-time sensitivity

The 300-second scan cap produced different coverage across repeats. The current RC1 paired retry stopped at the cap with 13,571 files scanned, 456 skipped, and 41 findings. The candidate paired retry completed with 14,027 files scanned, none skipped, and 74 findings. A separate completed RC1 retry has 73 findings; the candidate completion retry shares all 73 full finding objects and adds one. Retries remain supplemental and do not replace first-valid primary results.

## Human review

The review queue contains 888 unadjudicated occurrences: 692 previously pending plus 196 from the new cohort. No source evidence or secret-like values were copied, no human adjudication was recorded, and no field accuracy claim is supported.

## Safety boundary

All 100 targets were passive repository scans with scan-time networking disabled. No target builds, scripts, fuzzers, runtime, remote services, or owner contacts were used.

## Current work queue

1. Repeat selected pinned repositories on exact RC1 and candidate artifacts, comparing finding objects, coverage, and report integrity.
2. Assess non-ESPHome partial coverage and performance outliers without changing primary results.
3. Refresh PR checks and continue bounded release validation until the campaign target end.

## Evidence files

- `cohort-100-manifest.json`
- `cohort-100-results-candidate.json`
- `cohort-100-results-rc1.json`
- `cohort-100-validation.json`
- `cohort-100-partial-coverage.json`
- `cohort-100-esphome-repeat-rc1.json`
- `cohort-100-esphome-repeat-candidate.json`
- `human-review-priority-cohort100-additions.json`
- `continuation-campaign-state.json`
- `continuation-work-queue.json`
