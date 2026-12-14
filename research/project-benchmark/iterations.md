# Benchmark implementation iteration log

The benchmark cases, thresholds, expected outputs, and existing security
coverage artifact remain unchanged. This task has no approved composite score.

## Iteration 0: focused baseline

- Change made: none.
- Root cause addressed: baseline only.
- Targeted tests: `tests/test_repository_benchmark.py tests/test_performance_benchmark.py tests/test_security_coverage.py tests/test_compare_rtl_parsers.py`, 27/27 tests passed and 17 subtests passed. `npm run test:site`, 6/6 passed. `tests/test_active_validation.py tests/test_site_build.py`, 47/47 executed passed and 2 skipped because built `dist` output was absent.
- Full benchmark result: not run.
- Pass/total: 27/27, 6/6, and 47/47 executed; 2 skips. These are separate suites and are not combined into one score.
- Score: not applicable. No single FUSE score is defined.
- Regressions introduced: none.
- Regressions fixed: none.
- Remaining failure categories: no failures in these focused branch baselines; no full cohort measurements yet.
- Next hypothesis: the existing pinned repository harness and parser/coverage artifacts can supply canonical evidence without changing their benchmark cases.

## Iteration 1: installed interpreter provenance

- Change made: the existing repository runner can select a Python executable and run from its installed package; report metadata records `source_tree` or `installed` mode. The strict report schema allows that metadata, and a focused regression checks interpreter selection.
- Root cause addressed: the prior runner always injected the source checkout through `PYTHONPATH`, so it could not fairly measure an installed wheel or a second release.
- Targeted test result: first schema validation run exposed 1 failure because the schema rejected `tool.distribution_mode`. Updated the report contract without changing measured cases or thresholds, then reran `tests/test_repository_benchmark.py`: 14/14 passed and 17 subtests passed.
- Full benchmark result: not run.
- Pass/total: 14/14, 17 subtests passed.
- Score: not applicable.
- Regressions introduced: one schema validation failure on the first iteration.
- Regressions fixed: schema now accepts only `source_tree` or `installed`; the targeted suite passes.
- Remaining failure categories: none in this focused test; package comparison remains unmeasured.
- Next hypothesis: use the installed mode only after a clean wheel environment has been built, and preserve the source-tree run as the current candidate measurement.

## Iteration 2: R/Python numeric parity

- Change made: added the project benchmark schema, Python summary function, and R analysis pipeline with a controlled synthetic parity test.
- Root cause addressed: initial R JSON output rounded numeric precision because jsonlite's default was four significant digits.
- Targeted test result: the first run had 1 failure and 16 passes with 17 subtests passed. The exact mismatch was Python `aggregate_mebibytes_per_second = 0.002604` versus serialized R `0.0026`. Set jsonlite `digits=NA`; the focused R parity test then passed 1/1.
- Full benchmark result: not run.
- Pass/total: after the fix, R parity 1/1; the combined project and existing relevant Python suites later passed 76/76, with 1 skip and 17 subtests passed.
- Score: not applicable.
- Regressions introduced: one R serialization precision mismatch.
- Regressions fixed: R now preserves the Python metric precision in generated JSON.
- Remaining failure categories: no focused failures; the current production-artifact check is skipped until the real artifact exists, and the full cohort remains pending.
- Next hypothesis: validate the static loader against the canonical schema, then run site tests and build before scheduling the long cohort measurement.

## Iteration 3: separate benchmark routes and dashboard parity

- Change made: added `/benchmarks/` and `/benchmarks/fuse/`, kept `/benchmarks/model/`, added a loader that validates canonical JSON and R summary parity, and added a path-filtered R/site workflow that never runs the real repository scans.
- Root cause addressed: scanner performance, controlled fixtures, and model review were not presented on separate routes with a shared canonical source.
- Targeted test result: the first site test run had 3 failures because the new test-only fixture declared three cases but supplied an empty `cases` list. Added three synthetic case rows to that fixture. The site suite then passed 11/11. `npm run build:site` passed and emitted all three benchmark routes. Vite emitted its large-chunk advisory for the existing hero scene chunk (>500 kB).
- Full benchmark result: not run.
- Pass/total: site loader tests 11/11; site build 1/1 command exited 0. No production report artifact exists yet.
- Score: not applicable.
- Regressions introduced: one internally inconsistent synthetic test fixture.
- Regressions fixed: the fixture now satisfies the loader's case-count invariant. No approved security coverage cases or benchmark criteria changed.
- Remaining failure categories: current artifact copy/link checks await the scheduled real run.
- Next hypothesis: after the real artifact is generated, rerun the site build and built-link tests to verify report and chart copying.

## Iteration 4: strict typing and focused regression

- Change made: added the benchmark runner to the repository's Mypy file list and fixed its return and callable types.
- Root cause addressed: strict Mypy initially found 15 errors. One return annotation described a list while the function returned a dictionary, causing cascading typed-index errors; report renderer lambdas lacked an explicit callable type; jsonschema has no installed type stubs.
- Targeted test result: after the fixes, `python -m mypy scripts/run_project_benchmark.py` passed. Ruff check and format check passed. The focused Python regression across project benchmark, repository benchmark, synthetic performance, security coverage, RTL comparison, and active validation passed 76 tests, with 1 skip, 17 subtests, and the existing anyio deprecation warning. `npm run test:site` passed 11/11. `git diff --check` passed. `renv::status()` reported a consistent project.
- Full benchmark result: not run; waiting for coordinator scheduling after the concurrent polish regression.
- Pass/total: Python 76 passed, 1 skipped, 17 subtests; site 11/11; targeted Mypy 1/1; Ruff check and format passed; site build passed once before canonical data exists.
- Score: not applicable.
- Regressions introduced: initial Mypy type errors.
- Regressions fixed: all Mypy errors are resolved. One current-artifact test remains skipped until the frozen repository run generates its input.
- Remaining failure categories: full four-repository run, final artifact/R check, final data-backed site build/link check, and coordinator's complete relevant suite.
- Next hypothesis: after the coordinator clears the timing window, the prepared command should produce the canonical JSON, R aggregates, Markdown, and SVGs; inspect every run failure before retaining results.

## Iteration 5: 0.7.0rc1 cohort baseline

- Change made: no implementation change. Ran and preserved the frozen four-repository cohort against FUSE SHA `d85b8fc3aa242b189b94afef04232e8a10036449` (0.7.0rc1) as the first measurement iteration.
- Root cause addressed: baseline diagnosis only. All four scans and their measured repetitions completed without a cohort timeout, but the overall artifact failed after scans because the global determinism check compared a normalized manifest hash with the raw file hash. R orchestration also passed relative paths that did not resolve in the child process. The package smoke fixture put `main.c` at the fixture root, outside the frozen `**/*` selection.
- Targeted test result: 4/4 scope reports were captured. `mbedtls` and `openthread` completed with exit code 0; `mynewt-core` and `esp-iot-solution` returned 2 after the existing file-size limit skipped 1 and 3 files. Direct R analysis of the saved JSON succeeded after resolving paths. JSON, TXT, SARIF, and PDF generation passed. Package build took 82.067423 seconds, but the installed core-scan smoke check failed because it selected no files.
- Full benchmark result: 4 scopes, 3 measured repetitions per scope, no timeouts. Medians were 57.449599 s (`mynewt-core`), 9.353065 s (`mbedtls`), 21.258327 s (`openthread`), and 47.663751 s (`esp-iot-solution`). The iteration artifact is retained at `reports/project-benchmark/baselines/d85b8fc3aa242b189b94afef04232e8a10036449/iteration-1-orchestration-failure.json` (SHA256 `76b8fd7066ead9a16aaf5ef30b2998c0c0d3aad39ab57544b4ed0796f1c057ab`).
- Pass/total: 4/4 scope outputs; 2/4 scans completed fully, 2/4 retained partial status due to oversized files. Global orchestration and packaging failed and remain visible in the baseline.
- Score: not applicable. No composite FUSE score is defined.
- Regressions introduced: none in FUSE source. The baseline exposed orchestration and package-smoke failures.
- Regressions fixed: none yet.
- Remaining failure categories: normalized manifest comparison, relative R input/output paths, package fixture glob selection, and packaging build timeout handling.
- Next hypothesis: correct these harness defects without changing repository pins, scan patterns, thresholds, expected output, or benchmark criteria, then measure the RC2 source separately.

## Iteration 6: harness failure handling

- Change made: normalized the manifest before comparing its hash, resolved R input and output paths before starting the child process, moved the synthetic installed-package `main.c` beneath `fixture/src`, and recorded package build timeouts as structured failures instead of aborting the report.
- Root cause addressed: false determinism failure from line-ending differences; child-process path resolution; the package smoke fixture being excluded by the existing recursive selection; and an uncaught `TimeoutExpired` at the 900-second build limit.
- Targeted test result: direct R analysis passed on the saved baseline artifact. The timeout regression asserts a 900-second timeout is preserved as `FAIL` with install checks left `NOT_TESTED`. No cohort definition or acceptance value changed.
- Full benchmark result: the later RC1 package-only retry exceeded the configured 900-second build timeout before smoke checks. Its output is treated as a package build timeout, not a repository scan failure; no second cohort was started from that retry.
- Pass/total: manifest/R/package-timeout focused regressions pass; the package-only retry itself timed out at 0/1 completed package builds.
- Score: not applicable.
- Regressions introduced: the timed-out package build is a failed packaging observation and is preserved.
- Regressions fixed: orchestration now retains output on package timeout; path and manifest comparisons are explicit and normalized.
- Remaining failure categories: no compatible release comparison; the final RC2 cohort and complete regression suite are still required.
- Next hypothesis: merge current RC2 main non-destructively, verify FUSE source identity separately from harness identity, and rerun the same frozen cohort once.

## Iteration 7: RC2 cohort and report integration

- Change made: merged RC2 source `fc7890eb297a7fa39d343c10c67659cbde544f97`; recorded source and harness revisions separately; produced the canonical RC2 cohort report, controlled coverage, RTL comparison, package smoke, R analysis, Markdown, and site data. The first raw report is retained with an adjacent README that explains its pre-correction `fuse_sha` field.
- Root cause addressed: the first RC2 report identified the harness merge as the FUSE revision. Verification showed `src/` at harness revision `78b521ac86d87ed33cb96817d57b393dd82e91d7` is byte-identical to `fc7890e`; the corrected report records FUSE SHA `fc7890e` and the harness SHA separately. The frozen manifest SHA is `cb75e3de0a9e5d7b3e97a3bd844dd9b5857f868e0cae4f4adff6a6732a30cfd1`.
- Targeted test result: project artifact, R/Python parity, dashboard loader, generated site, package build, and report generation checks passed. The frozen controlled artifact has 76 cases, 58/59 eligible expected-signal matches, and zero failed cases; this is coverage evidence, not accuracy.
- Full benchmark result: 4/4 repositories and scopes, 1 warmup plus 3 repetitions each, 8,269 files and 76,785,348 bytes, no cohort timeouts. Medians: `mynewt-core` 21.833460 s, `mbedtls` 3.485181 s, `openthread` 8.090896 s, `esp-iot-solution` 18.880822 s. Determinism passed for all four scopes. The first and fourth scans retained partial return code 2 because the configured file-size limit skipped 1 and 3 files respectively; the other two returned 0. Packaging passed in 72.775111 seconds. Formal, 0.6.0 comparison, Linux, and macOS remain `NOT_MEASURED` or `NOT_TESTED`.
- Pass/total: benchmark 4/4 scopes reported with stable determinism; package and four report formats passed; controlled artifact 0 failed / 76 total. Before the renderer correction, the corrected full suite passed 1,779 tests, skipped 23, and failed 0.
- Score: not applicable. The 58/59 fixture result is not a benchmark score.
- Regressions introduced: the first full-suite attempt used the global editable 0.7.0rc1 import and showed 4 version-sensitive failures; the exact four cases passed 8/8 when rerun against feature and clean `fc7890e` with each worktree's `src` path. A later suite run found one stale ignored `dist` copy; rebuilding cleared it. No product regression was reproduced under the correct import context.
- Regressions fixed: all four import-context failures and the stale generated-site failure were resolved by using explicit `PYTHONPATH` and rebuilding site output. Benchmark cases, manifest, fixture outputs, graders, and thresholds remained frozen.
- Remaining failure categories: rendered Markdown still needs a character-integrity check; the browser provider is unavailable in this environment. Full suite and final path/privacy checks remain.
- Next hypothesis: compare generated Markdown with canonical JSON, then validate the final report and complete suite after any renderer fix.

## Iteration 8: R Markdown character preservation

- Change made: replaced the R renderer's double-escaped regex with fixed replacements for pipe, carriage return, and newline; removed the extra empty final Markdown line; added assertions for source-derived text and a single final newline; corrected the R README to require running in the project directory so renv and default paths resolve correctly. Regenerated canonical and archived baseline Markdown, summaries, and charts from their unchanged JSON inputs. Removed trailing whitespace from the vendored renv activation script without changing executable content.
- Root cause addressed: `safe_cell()` double-escaped `\r` and `\n` inside its R regex character class, which matched and deleted letters `r` and `n` throughout output. Canonical JSON bytes and strings were intact. The incorrect R working directory in the README also disagreed with `.Rprofile` activation and `project_root` resolution.
- Targeted test result: R 4.6.1 analysis and `--check` passed with jsonlite 2.0.0, ggplot2 4.0.3, and svglite 2.3.0, checking 5 charts. `tests/test_project_benchmark.py` passed 7/7 with `FUSE_RSCRIPT`; `npm run test:site` passed 11/11; `tests/test_site_build.py` passed 4/4; `npm run build:site` passed. The canonical Markdown and `dist/data/project-benchmark/current.md` are byte-identical (SHA256 `4e0cbcb5f0fc3a2c270366d2fb1b2b64477f92016e35b221b19b86b77200f8ea`) and end with a single newline.
- Full benchmark result: unchanged from iteration 7. Canonical JSON SHA256 remains `ecf573d672f1dd853410b4559f35b2edeb29fff756f8ae143facbfa0dacb031a`.
- Pass/total: final complete pytest passed 1,780, skipped 22, failed 0; 334 subtests passed in 207.85 seconds. Environment was `GIT_CONFIG_COUNT=0`, worktree `src` on `PYTHONPATH`, and R 4.6.1 selected through `FUSE_RSCRIPT`. The sole warning is the existing AnyIO `CallSpec2` deprecation.
- Score: not applicable. The approved benchmark has no composite score.
- Regressions introduced: none observed. The first artifact rendering failed readability but did not change measured JSON or site metrics.
- Regressions fixed: all dropped `r`/`n` characters in canonical and archived Markdown outputs; regression assertions now check source-derived strings.
- Remaining failure categories: formal validation and compatible release comparison remain unmeasured; Linux/macOS remain untested. A GUI visual inspection could not run because CUA reported no browser providers and could not capture the existing Opera window. Site build, loader tests, and byte parity passed.
- Next hypothesis: finish frozen-definition, path/privacy, schema, and full-diff review; commit and push only scoped benchmark changes, then create the authorized draft PR.

## Iteration 9: cross-platform provenance hashes and CI failures

- Change made: added LF-normalized SHA-256 hashing for tracked text inputs and RTL corpus files while retaining raw-byte hashes for wheel and sdist artifacts. Recomputed only the current report's controlled-source and RTL corpus provenance hashes from the unchanged canonical files, then regenerated R outputs and the site copy. Added LF/CRLF parity checks. The optional R fixture test now checks for its locked packages and skips when the generic matrix lacks them; the dedicated renv workflow still runs the R checks. Applied the Ruff formatting requested by CI.
- Root cause addressed: Windows Git checkout converted tracked JSON/RTL files to CRLF while Linux and macOS retained LF. The raw-byte coverage hash therefore differed across operating systems (`01518a...` versus `dbdc78...`). Windows CI also had Rscript without the locked R packages. Ruff reported one newly added test line as unformatted.
- Targeted test result: `tests/test_project_benchmark.py` plus `tests/test_site_build.py` passed 12/12 with the pinned R environment; Node site tests passed 11/11; R `--check` passed all 5 charts; site build passed; Ruff format/check and Mypy passed. The new text-hash test confirms identical hashes for LF and CRLF versions.
- Full benchmark result: the measured RC2 cohort and all scan, package, parser, and fixture results are unchanged. Only provenance hashes and derived summaries were regenerated from the same canonical source files. Coverage hash is now `dbdc7807a15734be0b905954de985c92a866e53f72aac5370468d866903e333f`; normalized RTL corpus hash is `4b3c38086f4d2acdbb8fc9f19389fad45989bca1b6fcdafbe829ab7de840faba`.
- Pass/total: final local full pytest passed 1,783, skipped 22, failed 0; 334 subtests passed in 180.64 seconds. The sole warning remains AnyIO's `CallSpec2` deprecation.
- Score: not applicable. No composite score is defined.
- Regressions introduced: the first hosted CI runs failed with three grouped causes: line-ending-sensitive source hash assertions across Linux/macOS test and wheel jobs; missing locked R packages on Windows test and wheel jobs; and one Ruff format failure. The dedicated R workflow passed.
- Regressions fixed: text provenance hashes are line-ending invariant; the optional R fixture test distinguishes missing packages from an R parity failure; the test file is formatted. No benchmark case, fixture, threshold, grader, or expected security result changed.
- Remaining failure categories: the frozen `sql_injection_c_known_gap` case remains `PARTIAL`/`UNSUPPORTED`, as declared by its source artifact; formal and compatible-release comparisons remain unmeasured, and Linux/macOS cohort performance remains untested. GUI visual inspection remains unavailable in this environment.
- Next hypothesis: commit the portability fix, let the PR workflows rerun, and inspect every remaining hosted failure before keeping further changes.

## Iteration 10: hosted CI closure and frozen known-gap review

- Change made: no implementation change. Recorded the completed hosted run and clarified the PR validation summary after inspecting every visible check on `d6fbaaf`.
- Root cause addressed: the three portability/CI issues from iteration 9 were fixed in `d6fbaaf`; all 39 visible PR checks now report success, with no pending or failed checks.
- Targeted test result: the post-fix local focused checks passed (project/site Python 12/12, Node dashboard 11/11, R parity across five charts, Ruff, Mypy, and site build); the full local suite passed 1,783, skipped 22, failed 0, with 334 subtests.
- Full benchmark result: unchanged from iteration 7. The four pinned repositories and scopes retain their original measurements, determinism results, and partial statuses.
- Pass/total: 39/39 visible hosted checks; full local pytest 1,783 passed, 22 skipped, 0 failed. The controlled fixture remains 58/59 eligible expected-signal matches, not a score.
- Score: not applicable. No composite score is defined.
- Regressions introduced: none observed after the portability fix.
- Regressions fixed: line-ending-sensitive text hashes, the generic Windows R-package assumption, and the Ruff formatting issue. Frozen fixtures, expected values, thresholds, and benchmark criteria remain unchanged.
- Remaining failure categories: `sql_injection_c_known_gap` is retained as the source artifact declares it: `PARTIAL` with observed signal `UNSUPPORTED`. Formal and compatible-release comparisons remain unmeasured; Linux/macOS cohort performance remains untested; GUI visual review remains unavailable.
- Next hypothesis: no further implementation change is justified by the declared known-gap fixture. Keep draft PR #83 open for review and resume the separate RC2 lane only when its owner releases that worktree.

## Iteration 11: benchmark dashboard presentation and load integration

- Change made: matched the FUSE dashboard chart cards to Bklit's roomier spacing and chart treatment; set chart colors, labels, grids, legends, and tooltips from dashboard theme tokens; passed the selected snapshot index and snapshot metadata into the dashboard renderer.
- Root cause addressed: local browser review found the dashboard loader passed only the benchmark and analysis objects to a renderer that also reads `index.snapshots` and `snapshot`, so it stopped after displaying the summary metrics. The chart cards also had tight gaps and low-contrast plot labels against the dark background.
- Targeted test result: `npm run test:site` passed 17/17; `npm run build:site` passed. A local Edge production-preview smoke check loaded the canonical report, selected snapshot, and charts after the integration fix.
- Full benchmark result: not rerun because this iteration changes dashboard presentation and load wiring only. Canonical report data, benchmark inputs, thresholds, and expected outcomes are unchanged.
- Pass/total: site tests 17/17; production site build passed; local desktop dashboard smoke check passed. No composite score applies.
- Score: not applicable. No composite benchmark score is defined.
- Regressions introduced: the first local browser capture exposed the existing renderer argument mismatch; it was fixed before publication. No remaining regression was observed in the desktop smoke check.
- Regressions fixed: the snapshot controls and chart rendering now complete after the report loads; chart cards have more internal padding and separation, with improved plot contrast.
- Remaining failure categories: Vercel's deployment check passed for implementation commit `c8ff1a4`; anonymous page inspection redirected to Vercel login because the preview is protected. The build still reports its pre-existing large hero-scene chunk warning.
- Next hypothesis: no further dashboard code change is justified. The protected preview is ready for inspection in an authenticated Vercel session.
