# FUSE 0.6.0-RC1 Overnight Real-Repository Campaign

Date: 2026-11-30

## RC1

- Tag: `v0.6.0-rc1`
- Source commit: `af3c9bfb6c300da93621cfecce6d66cf73d92374`
- PyPI version: `0.6.0rc1`
- Public wheel SHA-256: `7ddb54322142e2cc4cf4574128bd9ef2b26bdd2345daa7f0ff3db30f57d95df0`
- Public sdist SHA-256: `3b8d23cf277003a790391bc93870b17c47fe75e8c846e235ea790afffe1f36a0`
- Main remained at `10366bf58887ccf143bfaf77e36c1f8e605af631` during this campaign. The immutable RC1 tag still points to the recorded RC source.
- A live PyPI check confirmed `0.6.0rc1` exists and stable `0.6.0` does not. No stable tag or package was created.

## Campaign

- Branch: `test/0.6-rc1-real-repository-campaign`
- Initial cohort: 30 repositories
- Expansions: 10 and 10, for 50 total
- Baseline attempts: 50 pinned public repositories, each with the public PyPI RC1 wheel
- Repository outcomes: 44 complete, 6 partial, 0 failed
- FUSE scan runtime sum: 1,879.53 seconds
- Median runtime: 13.27 seconds
- Slowest baseline: ESPHome, 302.35 seconds
- The baseline scan window ran from 2026-11-29 17:00:26 UTC to 2026-11-29 19:07:11 UTC, an elapsed 2 hours, 6 minutes, 45 seconds. This is the measured scan interval, not total task wall time.
- The 20 additional repositories were selected to improve TypeScript, Rust, RTOS, Go, Docker metadata, C++ build-system, embedded-tooling, and Kubernetes configuration coverage. Each frozen repository was under the 200,000 KB size limit and had public MIT or Apache-2.0 license metadata.

### Primary category coverage

- Python: 6
- C/C++: 5
- Embedded firmware: 6
- RTOS: 4
- Go: 7
- Rust: 5
- Java: 3
- JavaScript/TypeScript: 4
- Docker-heavy: 4
- GitHub-Actions-heavy: 3
- Dependency-heavy: 2
- Security-related: 1

These counts use the manifest's exclusive primary category. Secondary category counts overlap and are in [aggregate-results.json](aggregate-results.json).

## Scan scale

- Files discovered: 60,554
- Files selected: 60,554
- Files scanned: 56,981
- Files skipped: 3,573
- Source bytes read: [recorded in aggregate-results.json](aggregate-results.json)
- Findings: 507
- Baseline FUSE scan runtime total: 1,879.53 seconds
- Median: 13.27 seconds
- Slowest: ESPHome, 302.35 seconds

The scanner used the generic passive profile with SBOM, vulnerability, firmware, Ghidra, Git history, offline vulnerability, and scan-time network features disabled. Git transport was used only to fetch the pinned public repositories. No target repository was built, executed, fuzzed, or dynamically assessed.

## Findings

- Critical: 0
- High: 70
- Medium: 364
- Low: 17
- Informational: 56
- Unknown: 0

By rule: FUSE001 328; FUSE002 21; FUSE003 49; FUSE004 1; FUSE-SW001 31; FUSE-SW002 17; FUSE-SW003 3; FUSE-GHA-002 56; FUSE-GHA-003 1.

## Coverage

Repository-level outcomes were 44 complete and 6 partial. There were no failed baseline scans. Across the 750 analyzer instances, 333 completed, 33 were partial, 2 failed, and 382 were skipped. No analyzer reported an `unsupported` or `unavailable` status. A skipped analyzer is not a clean result.

Partial repositories:

| Repository | Scanned / selected | Skipped | Baseline limitation |
| --- | ---: | ---: | --- |
| libexpat/libexpat | 154 / 162 | 8 | File-size cap |
| eclipse-threadx/threadx | 3,866 / 3,868 | 2 | Binary/NUL and size caps |
| RIOT-OS/RIOT | 8,802 / 10,682 | 1,880 | 300-second scan cap |
| apache/commons-lang | 687 / 688 | 1 | File-size cap |
| PyCQA/bandit | 212 / 213 | 1 | Binary/NUL input |
| esphome/esphome | 12,346 / 14,027 | 1,681 | 300-second scan cap |

A supplemental 600-second ESPHome attempt scanned all 14,027 files and produced 73 findings. A supplemental RIOT attempt scanned 10,681 of 10,682 files, leaving one file skipped for size and producing 19 findings. These are separate attempts. The original 300-second baseline results remain unchanged.

## Report integrity

All 50 first-valid baseline bundles passed JSON parsing, schema validation, SARIF parsing and structure checks, text report checks, and provenance parsing. There were zero invalid JSON reports, zero schema failures, and zero invalid SARIF reports.

## Reliability

- FUSE crashes: 0
- FUSE process timeouts: 0
- Scan hangs: 0
- Scan-time cap partials: 2
- Git checkout timeout before scanning: 1, on the initial RIOT attempt. Its pinned checkout was later scanned successfully.
- Nondeterminism failures: 0 across three repeated repositories
- CLI regressions: 0

Tracked-path metadata across the 50 checkouts included 37 paths with spaces across 5 repositories and 4 non-ASCII paths across 3 repositories. No tracked paths contained tabs or newlines. Git tree metadata only was used for this check. This confirms the cohort includes such path structures, but does not prove each path was selected by FUSE.

## Provisional review

The 507 occurrences were grouped into 63 repository-rule-severity records. No human adjudications were added, and this review is not canonical.

- Likely valid signals: 57
- Likely false positives: 54
- Expected signals that are not vulnerability claims: 66
- Needs human review: 330
- Insufficient-evidence finding groups: 0

FUSE project identity was unknown for 12 repositories. These are recorded as possible classification coverage gaps, not confirmed defects.

Recurring likely false-positive and scope patterns:

1. FUSE001 credential-name and literal heuristics. 328 findings appeared; 54 occurrences grouped as likely false positives in test, example, or documentation paths. Non-test matches remain in the human-review queue. No credential values were copied into the review artifact.
2. FUSE003 TLS bypass patterns. The rule reports source markers but does not prove that an insecure path is reachable or selected by a consumer.
3. FUSE-SW001 shell-enabled process calls. The rule does not perform taint or caller analysis, so development tooling, tests, and examples need context.
4. FUSE-SW003 unsafe YAML calls. Input provenance and runtime reachability remain unknown.
5. FUSE-GHA-002 floating action references and FUSE-SW002 mutable `latest` image tags are configuration-hardening signals. They do not establish exploitable vulnerabilities.
6. FUSE002 key-material signals remain for human review. Key contents and paths were excluded from the provisional review.

Unadjudicated repository results do not measure field precision or recall.

## Historical ground truth

Two passive vulnerable/fixed pairs were reviewed. No useful discrimination was found, so no accuracy metrics were computed.

- Jenkins CVE-2022-20617 pair: 2 FUSE001 findings in each revision with the same identity, both in YAML test resources. No relevant supported Java command-injection rule matched. Source: [Jenkins Security Advisory 2022-01-12](https://www.jenkins.io/security/advisory/2022-01-12/).
- PyYAML CVE-2020-14343 pair: 2 FUSE001 findings in each revision with the same identity and no FUSE-SW003 findings. The vulnerable/fixed change concerns FullLoader semantics, while FUSE-SW003 reports unsafe call sites. This pair is outside the current rule's scope. Sources: [GitHub Advisory GHSA-8q59-q68h-6hv4](https://github.com/advisories/GHSA-8q59-q68h-6hv4) and [upstream fix commit](https://github.com/yaml/pyyaml/commit/a001f2782501ad2d24986959f0239a354675f9dc).

No TP, FP, TN, FN, precision, recall, specificity, F1, or MCC values were computed from these pairs or from the unadjudicated live cohort.

## Bug found and fix

RC1 scanning of pinned PyCQA/Bandit commit `2d5467c45c3189f4d7d07e8022276bc73a478abd` found that two Python AST rule workers failed after malformed example files raised `ValueError`. The RC1 report marked the rules failed and the scan partial, not clean.

Candidate commit: `2979f58eba17ae1bb45f57f132353e4804648915`.

The fix adds typed `RuleInputError` handling for four Python AST rules, records a bounded partial-coverage count, and continues evaluating later files. It adds positive, negative, and contextual regression controls for the four affected rule families and a worker continuation test.

On the same Bandit SHA:

- RC1: 212 of 213 selected files scanned, 33 findings, FUSE-SW001 and FUSE-SW003 failed.
- Candidate source: 212 of 213 scanned, 58 findings, both rules partial, no rule failures.
- All 33 RC1 finding identities were preserved. The candidate added 25 findings, all in Bandit examples, and removed none.
- A locally built candidate wheel reproduced the candidate source findings, summary, coverage, and project identity exactly.
- Candidate scans of FastAPI and PyYAML matched their RC1 findings and coverage exactly.

The remaining partial status is due to one binary/NUL file skip. The candidate wheel still reports package version `0.6.0rc1` because the version was not changed. It is an unpublished local validation build.

## Regression tests and validation

- Focused tests: 58 passed, 12 subtests passed.
- Full suite: 1,003 passed, 14 skipped, 271 subtests passed, 1 existing anyio deprecation warning.
- Coverage: 77%, meeting the 75% threshold.
- Ruff check: passed.
- Ruff format check: passed.
- Mypy: passed, no issues in 149 source files.
- Documentation validation: passed after dashboard and final report were added.
- `python -m build`: passed in an isolated source archive. Built local wheel and sdist version `0.6.0rc1`.
- `python -m twine check`: passed for both artifacts.
- Clean install of the local candidate wheel: passed. `pip check` found no broken requirements, and the CLI reported `FUSE 0.6.0rc1`.

The first full-suite run had five Git-backed failures because the inherited shell set `GIT_CONFIG_COUNT` while `GIT_CONFIG_VALUE_0` was empty. Git failed before the affected test logic. Removing that malformed override for the test process produced the passing full-suite result above. No product change was made for the environment issue.

## Cross-build, clean install, and determinism

- Public PyPI RC1 wheel and sdist match the immutable tag's 171 package files and schema bytes. A Bandit behavioral subset matched between PyPI RC1 and tagged source.
- A second clean environment installed public PyPI `0.6.0rc1`; scans of Requests, littlefs, and FastAPI matched baseline findings, coverage, summary, project identity, target, and report structure.
- Determinism: Requests, littlefs, and FastAPI each had two identical RC1 scans. Findings, order, coverage, summary, identity, target, SARIF, and manifest hashes matched.

## Dolphin

An already-installed local Dolphin3 Cyber 8B quantized model reviewed five one-line examples. It returned zero false dismissals among four expected signal-presence cases, while retaining the one reference false positive. All five responses marked vulnerability claims as supported while their rationales said the patterns were not vulnerabilities. These five advisory responses do not alter the canonical findings and are not accuracy evidence.

## Dynamic evidence

Controlled authored fixtures were exercised by the project test suite. Third-party repository execution: none. No public repository was built, run, fuzzed, or dynamically assessed.

## RC decision

**RC2_RECOMMENDED.** The fix improves real-repository rule coverage while preserving all prior Bandit finding identities. RC1 did not crash, corrupt reports, or mark the failed rules clean, so the evidence does not require a blocking release halt. A second prerelease pass is prudent before stable `0.6.0` review.

Stable `0.6.0`: not created. RC2: not created.

## Human review queue

- 63 provisional repository-rule groups remain unadjudicated.
- 330 finding occurrences are explicitly marked `NEEDS_HUMAN_REVIEW`.
- All findings remain non-canonical until a human reviews them. The 21 FUSE002 occurrences require sensitive-content handling outside this report.
- Review artifacts: [provisional-review.json](provisional-review.json), [aggregate-results.json](aggregate-results.json), [performance-summary.json](performance-summary.json), and [repository-results.json](repository-results.json).

## Pull request

PR: [#30, RC1 real-repository campaign findings and fix](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/30), open against `main` and intentionally unmerged. Current hosted-check status is available on the PR.
