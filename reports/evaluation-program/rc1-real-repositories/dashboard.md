# FUSE 0.6.0rc1 Real Repository Campaign Dashboard

Updated: 2026-11-30

## Release identity

- Immutable RC1 tag: `v0.6.0-rc1`
- RC1 source commit: `af3c9bfb6c300da93621cfecce6d66cf73d92374`
- PyPI version: `0.6.0rc1`
- Public wheel SHA-256: `7ddb54322142e2cc4cf4574128bd9ef2b26bdd2345daa7f0ff3db30f57d95df0`
- Campaign branch: `test/0.6-rc1-real-repository-campaign`
- Review PR: [#30](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/30), open against `main`, intentionally unmerged. Hosted checks are tracked on the PR.
- Stable `0.6.0`: not created. RC2: not created.

## Cohort and scan scale

- 50 pinned repositories scanned with the public PyPI RC1 wheel. The cohort grew from 30 to 40, then 50. FUSE scan-time networking was disabled; Git transport fetched the pinned public repositories.
- Repository outcomes: 44 complete, 6 partial, 0 failed.
- 60,554 files selected, 56,981 scanned, 3,573 skipped.
- 507 findings: 0 critical, 70 high, 364 medium, 17 low, 56 informational, 0 unknown.
- Reported FUSE scan runtime: 1,879.53 seconds total, 13.27 seconds median. Slowest baseline: ESPHome at 302.35 seconds.
- First-to-last baseline scan interval: 2 hours, 6 minutes, 45 seconds. This is the scan window, not total task wall time.

Primary category counts:

| Category | Repositories |
| --- | ---: |
| Python | 6 |
| C/C++ | 5 |
| Embedded firmware | 6 |
| RTOS | 4 |
| Go | 7 |
| Rust | 5 |
| Java | 3 |
| JavaScript/TypeScript | 4 |
| Docker-heavy | 4 |
| GitHub-Actions-heavy | 3 |
| Dependency-heavy | 2 |
| Security-related | 1 |

## Findings and provisional review

| Rule | Findings |
| --- | ---: |
| FUSE001 | 328 |
| FUSE002 | 21 |
| FUSE003 | 49 |
| FUSE004 | 1 |
| FUSE-SW001 | 31 |
| FUSE-SW002 | 17 |
| FUSE-SW003 | 3 |
| FUSE-GHA-002 | 56 |
| FUSE-GHA-003 | 1 |

The provisional grouping contains 63 repository-rule groups. Occurrence-level dispositions are 57 likely valid signals, 54 likely false positives, 66 expected signals that are not vulnerability claims, and 330 needing human review. The record remains non-canonical, unadjudicated, and unsuitable for field precision or recall.

Recurring review themes include credential-name heuristics in tests and ordinary source, TLS bypass patterns without reachability context, shell-enabled process calls without dataflow, unsafe YAML calls without input provenance, and workflow or Docker hardening signals that do not establish exploitable vulnerabilities. FUSE002 source values were not copied into the review artifact.

FUSE project identity was unknown for 12 repositories. This is recorded as a possible classification coverage gap, not a confirmed defect.

## Coverage and reliability

- 50/50 baseline bundles passed JSON parsing, report schema validation, SARIF parsing and structure checks, text checks, and provenance parsing.
- Analyzer instances: 333 completed, 33 partial, 2 failed, 382 skipped. No `unsupported` or `unavailable` state was emitted. Skipped does not mean clean.
- The two analyzer failures were Bandit FUSE-SW001 and FUSE-SW003 on malformed Python inputs. The RC1 report was partial, not clean.
- No FUSE crashes or scan-process timeouts. One RIOT Git checkout attempt timed out before FUSE ran, then its pinned checkout was scanned.
- Two repositories hit the 300-second scan cap. A separate 600-second ESPHome retry scanned all 14,027 selected files. A separate RIOT retry scanned 10,681 of 10,682 files, with one too-large file skipped. These retries do not rewrite baseline results.
- Three determinism repositories passed repeatability comparison. Three scans in a second clean public PyPI environment passed.
- Tracked-path review across all 50 checkouts found 37 paths containing spaces and 4 paths with non-ASCII characters. No tabs or newlines appeared in tracked paths. This is structural exposure evidence, not proof every such path was selected by FUSE.

## Release fix and validation

Candidate fix commit: `2979f58eba17ae1bb45f57f132353e4804648915`.

The fix keeps Python AST rules partial on malformed inputs and lets them continue with later files. On Bandit, the candidate retained all 33 RC1 finding identities and added 25 signals from intentionally vulnerable examples, with no removals. Both failed rules became partial. A local candidate wheel reproduced the source candidate report exactly. FastAPI and PyYAML candidate scans matched their RC1 findings and coverage.

Local checks passed: full suite 1,003 passed, 14 skipped, 271 subtests passed; coverage 77% against a 75% threshold; Ruff check and format; mypy; documentation validation; isolated wheel and sdist build; Twine check; candidate wheel installation and `pip check`.

RC1 and candidate self-scans of the same current tree both reported 846 files and 13 identical findings. The older RC-era reference was 835 files and 13 findings. Both current scans had the same RTL and netlist coverage limitations.

## Ground truth and model review

Two passive vulnerable/fixed historical pairs were reviewed. Neither produced a supported discriminating FUSE signal, so no TP/FP/TN/FN or accuracy metrics were computed. See [historical-pair-results.json](historical-pair-results.json).

The already-installed Dolphin model reviewed five safe examples separately. It dismissed none of four expected signal-presence cases, but it retained the reference false positive and made inconsistent vulnerability-claim assertions in all five responses. This is a small advisory experiment only. See [dolphin-review-results.json](dolphin-review-results.json).

## Decision

**RC2_RECOMMENDED.** The scanner did not crash or corrupt reports, and RC1 did not mark the failed Bandit rules clean. The fix recovers missed signals and improves per-rule coverage reporting. A second prerelease validation pass is prudent before stable `0.6.0` review.

## Artifacts

- [Campaign manifest](campaign-manifest.json)
- [Aggregate results](aggregate-results.json)
- [Repository results](repository-results.json)
- [Performance summary](performance-summary.json)
- [Determinism results](determinism-results.json)
- [Clean-install results](clean-install-results.json)
- [Provisional review](provisional-review.json)
- [Historical pairs](historical-pair-results.json)
- [Regression summary](regression-summary.json)
- [Final validation](final-validation.json)
- [Repository structure observations](repository-structure-observations.json)
- [RC1 packaging parity](packaging-parity.json)
- [Final campaign report](final-overnight-report.md)
