# VIGIL-FUSE Vulnerable Corpus Iteration Log

The frozen acceptance suite is the protected `validation/vulnerable-corpus` head `cae7474da8bdfc0416c7137ec4c83f2465ad41c6`, manifest SHA-256 `e450c24c8f89142def88825e45d7e3ed285e12fd7fc8fee47727cbd915a6133b`. The corpus has 55 cases. The score below is case completion, not real-world accuracy. Expected unavailable optional analyzer stages remain visible in passing cases and are not counted as skipped cases.

## Iteration 1: Correct source checkout resolution

- Change: made source-mode subprocess scans resolve FUSE from the current checkout.
- Root cause: the first harness run imported an installed RC1 package while scanning the RC2 source tree.
- Targeted result: focused harness checks passed after the source path fix.
- Full corpus result: provisional 55/55, but the report still labeled FUSE as RC1. This result was rejected as invalid evidence.
- Pass/total and score: 55/55 provisional; no score accepted.
- Regressions introduced: stale version metadata in the report.
- Regressions fixed: source subprocess import path.
- Remaining failure categories: report metadata order.
- Next hypothesis: load the current inventory before importing the package version.

## Iteration 2: Report current package metadata

- Change: load the checkout inventory before importing `__version__`; added a regression check for the import order.
- Root cause: importing the version first cached the installed package metadata before the source path was added.
- Targeted result: 15 focused harness tests passed; one existing AnyIO deprecation warning was observed in the earlier Python 3.14 run.
- Full corpus result: source checkout and installed wheel each passed 55/55 against FUSE 0.7.0rc2.
- Pass/total and score: 55/55 per mode; 100% case completion in each mode.
- Regressions introduced: none observed.
- Regressions fixed: incorrect RC1 metadata label.
- Remaining failure categories: cross-platform fixture blob reproducibility and provenance path semantics.
- Next hypothesis: normalize text fixture line endings and resolve provenance paths relative to their declared target.

## Iteration 3: Make fixture and runner inputs reproducible

- Change: normalized five text fixtures to LF with `.gitattributes`, refreshed only their manifest hashes, kept the two binary fixtures byte-exact, resolved provenance paths relative to the firmware target, and covered optional-tool expectation variants.
- Root cause: checkout line-ending conversion changed declared text fixture hashes; provenance arguments were interpreted from the fixture root instead of the target directory.
- Targeted result: fixture blobs matched all 82 declared hashes; manifest and runner tests passed.
- Full corpus result: source and installed modes each passed all 55 cases. Expected findings and statuses were not edited.
- Pass/total and score: 55/55 per mode; 100% case completion in each mode.
- Regressions introduced: none observed.
- Regressions fixed: line-ending drift and target-relative provenance handling.
- Remaining failure categories: full repository regression suite and exact protected-head validation.
- Next hypothesis: run the suite with the Python 3.12 venv activated and the protected corpus pinned by commit.

## Iteration 4: Isolate test process environment failures

- Change: changed only the test process environment by activating the Python 3.12 venv and removing the inherited `GIT_CONFIG_COUNT` entry. No application code, tests, fixtures, or expected outputs were changed.
- Root cause: the first venv run did not put its Scripts directory first on `PATH`, causing safe-process executable mismatches. The activated run then exposed an inherited Codex Git config with an empty `GIT_CONFIG_VALUE_0`, breaking temporary Git repositories.
- Targeted result: scanner contracts passed 57/57 with the venv activated; the previously affected Git and repository tests passed 16/16 after removing `GIT_CONFIG_COUNT` from the test process.
- Full corpus result: source and installed modes each passed all 55 cases against the protected corpus head.
- Full repository result after merging current `main`: 1,789 passed, 22 skipped, 334 subtests passed.
- Pass/total and score: corpus 55/55 per mode, 100% case completion; pytest reported its pass and skip counts separately, with no combined score calculated.
- Regressions introduced: none in product code. Environment-only failures appeared in earlier runs and were resolved by matching CI interpreter and Git environment setup.
- Regressions fixed: process executable mismatch and inherited Git config failures.
- Remaining failure categories: none in the local acceptance suite.
- Next hypothesis: verify current inventory and run the saved reports through the final documentation and CI checks.

## Iteration 5: Final protected-corpus and regression evaluation

- Change: pinned both final corpus runs to protected commit `cae7474da8bdfc0416c7137ec4c83f2465ad41c6` and saved source and installed reports plus drift output.
- Root cause addressed: ensure the acceptance result corresponds to the protected branch head, not the separate draft schema-validation PR.
- Targeted result: corpus validator tests are included in the full pytest run; drift reports `CORPUS_CURRENT`, 14/14 native rules, 56/56 capabilities, 6 optional analyzers, and 14 producer capabilities.
- Full corpus result: source checkout passed 55/55 and installed wheel passed 55/55; both had 0 failed, 0 skipped, and 2 cases with expected unavailable optional stages.
- Pass/total and score: 55/55 per mode; 100% case completion in each mode. Case types: 22 positive, 21 negative, 5 capability, 5 partial, 2 optional, 0 explicit abstention cases.
- Additional frozen checks: native-rule fixtures 40 cases across 14 rules with all reported per-rule F1 values at 100% on synthetic fixtures; security coverage 76 cases with 58 passed, 17 abstentions, 1 explicitly unsupported, and 0 failed; reasoning protocol checks 9/9.
- Regression gates: Ruff passed; mypy found no issues in 185 source files; documentation validation passed for 231 Markdown files; site tests passed 6/6; site build passed with an existing chunk-size warning.
- Regressions introduced: none observed.
- Regressions fixed: no benchmark cases or expectations were changed.
- Remaining failure categories: none in local checks. Protected GitHub CI for the integration PR remains the external final check.
- Next hypothesis: none. Hold the branches for review and verify the required PR checks; do not merge.

## Iteration 6: Canonicalize provenance hashes across platforms

- Change: normalize text manifest hashes to LF and compare support-matrix provenance against both LF and CRLF byte forms while reporting the canonical LF digest.
- Root cause: the first hosted Linux drift check failed because Windows working-tree line endings changed the raw hashes. `git show` confirmed the corpus manifest Git blob hash is `6b81cdb4ce9d7a8d38feb904ff07033a947ee4c659ce30727decd568503302c0` and the support-matrix Git blob hash is `1eb1b4fcf5763bf1a85e410e42c24d038ae6ea1b1033f69f57a67d946d278d9f`; the Windows raw-byte hashes differed although the JSON content and inventory were unchanged.
- Targeted result: corpus tool tests passed 17/17; local drift now reports `CORPUS_CURRENT` with canonical hashes matching the Linux GitHub artifact.
- Full corpus result: source checkout and installed wheel each passed 55/55 against protected corpus commit `cae7474da8bdfc0416c7137ec4c83f2465ad41c6`.
- Full repository result: 1,791 passed, 22 skipped, 334 subtests passed.
- Pass/total and score: corpus 55/55 per mode; 100% case completion, with 0 failed, 0 skipped, and 2 expected unavailable optional stages per mode.
- Regressions introduced: none observed; no corpus cases, expected findings, or thresholds changed.
- Regressions fixed: false corpus review caused solely by LF/CRLF differences.
- Remaining failure categories: hosted checks for the updated pull request head are pending.
- Next hypothesis: verify the hosted drift and regression jobs pass with the canonical hash fix.

## Iteration 7: Satisfy the hosted Python format gate

- Change: applied Ruff formatting to the two newly added Python files; behavior, tests, corpus cases, and expected results are unchanged.
- Root cause: the hosted `Check Python formatting` step failed, and local `ruff format --check` reproduced the failure on the same files.
- Targeted result: corpus tool tests passed 17/17; formatting check, Ruff lint, and mypy passed.
- Full corpus result after the formatting commit: source checkout and installed wheel each passed 55/55; drift reports `CORPUS_CURRENT`.
- Full repository result: 1,791 passed, 22 skipped, 334 subtests passed.
- Pass/total and score: corpus 55/55 per mode; 100% case completion, with 0 failed, 0 skipped, and 2 expected unavailable optional stages per mode.
- Regressions introduced: none observed; formatting only.
- Regressions fixed: the hosted format-gate failure.
- Remaining failure categories: hosted checks for the latest PR head are pending.
- Next hypothesis: push the formatted head and verify all protected checks complete successfully.

## Iteration 8: Format every new Python runner

- Change: formatted the new drift and corpus runner scripts after the repository-wide Ruff check identified them.
- Root cause: the prior formatting check covered only the support module and test file; CI checks the complete repository and found two additional unformatted task files.
- Targeted result: corpus tool tests passed 17/17; repository Ruff lint passed; Ruff format check passed for all 614 Python files; mypy found no issues in 185 source files.
- Full corpus result after the formatting commit: source checkout and installed wheel each passed 55/55; drift reports `CORPUS_CURRENT` with 14/14 rules and 56/56 capabilities.
- Full repository result: 1,791 passed, 22 skipped, 334 subtests passed.
- Pass/total and score: corpus 55/55 per mode; 100% case completion, with 0 failed, 0 skipped, and 2 expected unavailable optional stages per mode.
- Regressions introduced: none observed; formatting only.
- Regressions fixed: the remaining repository-wide Python formatting failures.
- Remaining failure categories: hosted checks for the latest PR head are pending.
- Next hypothesis: push this complete formatting pass and verify the hosted matrix.
