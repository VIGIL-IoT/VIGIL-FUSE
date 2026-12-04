# FUSE 0.6 Autonomous Continuation Campaign

## Time
Start: 2026-11-29 20:19:10 UTC. Finalized: 2026-11-30T06:19:18Z. Target window: 10 hours.

## Start state
Main stayed at `10366bf58887ccf143bfaf77e36c1f8e605af631`. PR #30 was open and unmerged. RC1 is `v0.6.0-rc1`, source `af3c9bfb6c300da93621cfecce6d66cf73d92374`.

## PR #30 validation
Original 50 differential: RC1 507 findings, candidate 574, 67 added, zero removed, zero changed. Five parser-stress repositories had no finding delta. No potential regression or unexplained semantic difference was found in that differential.

PR #30 remains open and unmerged. Two required Quality, self-scan, and coverage checks fail because the history path audit finds blob `14f87d513664674fc98c73f6d9f8114c3f6b6220` from `af8f882`. The current tree is sanitized. History rewrite and check bypass remain prohibited.

## Expanded campaign
A final uniqueness audit found the 120-row manifest contained both `poetry` and `python-poetry` for the same repository and SHA. Raw scan ledgers remain preserved. Corrected scope is 119 unique repository/SHA pairs; no replacement repository was scanned. Corrected review queue: 1,317 pending occurrences, zero adjudications.

RC1: 1,429 findings, 152,295 files scanned, 108 complete, 11 partial. Candidate: 1,458 findings, 145,227 files scanned, 108 complete, 11 partial. Both had zero failures and timeouts. Severity counts are raw signals, not adjudicated vulnerabilities.

## Final local checks
Full tests passed: 1,008 passed, 14 skipped, 287 subtests. Coverage passed at 77% against 75%. Ruff, format, mypy, documentation validation, build, Twine, and isolated wheel install plus CLI help passed. The test process needed repository `src` on `PYTHONPATH` and the malformed inherited Git config override disabled.

The bounded Dolphin study used four synthetic cases and six calls. False dismissals, false escalations, and claim/rationale contradictions were zero. It abstained four times, made 12 evidence requests, and repeated exactly on 2/2 selected pairs. One request sought an environment variable value; no value was sent. No real finding was adjudicated.

Controlled Dynamic Evidence used authored fixtures in digest-pinned local Docker. The vulnerable fixture reproduced 2/2 times; fixed and two bounded seeds had no relevant observation. Network was disabled, inputs were read-only, resources bounded, and cleanup verified. No third-party repository was executed.

## Release decision
No merge was performed. No RC2 or stable 0.6.0 release was created or published. Two required historical path-audit checks still block merge and RC2.

See `final-continuation-validation.json` and `cohort-120-uniqueness-correction.json` for corrected counts and evidence.
