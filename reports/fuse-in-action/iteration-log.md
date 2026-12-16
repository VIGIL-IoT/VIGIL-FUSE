# RELAI Iteration Log

Scope: static FUSE in Action showcase and its generated evidence. The site has no behavioral benchmark, so benchmark score is not applicable. Existing site tests, build checks, artifact validation, pinned scanner replay, and browser checks are the evaluation suite. Protected corpus definitions and expected outputs remain unchanged.

## Iteration 1: Establish the data-backed showcase

- Change: added the exporter, generated case records, static routes, filtering, report views, and provenance checks.
- Root cause addressed: public pages needed a traceable path from pinned scanner output to each displayed claim.
- Targeted result: first site-test run passed 13 of 16. Three failures came from test assumptions about index versus case fields, VEX exit-code semantics, and negated claim wording. The linter and assertions were corrected without changing corpus cases or expected scanner outputs; the next site-test run passed 16 of 16.
- Full benchmark: none exists. Score: not applicable.
- Regressions introduced: none retained. Regressions fixed: three evaluation-harness mismatches.
- Remaining failures: none in the Node site suite. Next hypothesis: verify build-time routes, headers, and actual static output.

## Iteration 2: Resolve route, coverage, and security-test failures

- Change: used the verified FUSE Vercel origin, added explicit Vercel route assertions, and represented VEX's nonzero exit as incomplete evidence even when its support summary says completed.
- Root cause addressed: tests were expecting a nonexistent canonical host, only the catch-all rewrite, and an incomplete state based solely on support status.
- Targeted result: the first Python site run had three failures; after corrections, `tests/test_site_build.py` and `tests/test_site_security_headers.py` passed 8 of 8.
- Full benchmark: none exists. Score: not applicable.
- Regressions introduced: none retained. Regressions fixed: broken canonical link assumption and the three Python assertions.
- Remaining failures: none. Next hypothesis: use a real mobile viewport and browser interaction checks to find issues static tests cannot see.

## Iteration 3: Browser validation at mobile and desktop sizes

- Change: copied the referenced social banner into `dist`; changed source tokenization to pass line text separately rather than assigning it to the native numeric `li.value` property; added a source-renderer regression assertion.
- Root cause addressed: the case detail renderer threw at runtime for every source excerpt, and the build omitted the banner referenced by page metadata.
- Targeted result: a 390 CSS pixel browser run found no horizontal overflow. All 15 case pages rendered with seven pipeline stages and four report tabs, with no runtime errors. Paired-control comparison, JSON/SARIF/PDF tabs, provenance drawer, and static replay were exercised. Desktop and mobile screens were visually inspected.
- Full relevant suite: Node site tests passed 16 of 16; Python build and security tests passed 8 of 8; exporter verified 15 recorded cases against the 55-case corpus; the pinned scanner replay verified all 15 case IDs; site build passed and included the 1.78 MB banner.
- Full benchmark: none exists. Score: not applicable.
- Regressions introduced: the first browser pass exposed the source-renderer exception and missing copied banner. Regressions fixed: both, then verified in the browser and build.
- Remaining failures: none in supported scan-based records. Next hypothesis: verify whether the full pinned manifest provides additional passively scannable abstention examples.

## Iteration 4: Check candidate partial cases without widening scan behavior

- Change attempted: replace the duplicate Zephyr pair with two manifest cases describing flight-software and radiation-indicator evidence.
- Root cause investigated: the selected snapshot has no explicit `ABSTAINED` or `UNSUPPORTED` outcome, although the prompt asks for several needs-more-evidence examples.
- Targeted result: the recorder rejected the first new case because its manifest invocation is not the approved passive `scan` command. It did not execute that case. The curation was restored, then the original 15 passive scan cases were recorded again and the 15-case replay passed.
- Full benchmark: none exists. Score: not applicable.
- Regressions introduced: none retained. Regressions fixed: restored the original curation and regenerated consistent provenance after the rejected selection.
- Remaining failure category: the current corpus has no explicit abstention/unsupported scan cases and no formal-result cases. Additional non-scan capability cases cannot be presented as actual scanner outputs under the current safe recorder.
- Next hypothesis: add such examples only when the protected corpus contains an approved passive scan case or the recorder gains a separately reviewed, bounded mode for the exact capability command.

## Regression pass before hosted-CI diagnosis

- Targeted and full relevant results: `npm run test:site` passed 16 of 16; the Python site build and security suite passed 8 of 8; `npm run check:fuse-in-action` validated 15 cases against the 55-case corpus; pinned scanner replay verified all 15; `npm run build:site` passed.
- Benchmark result and score: not applicable; no benchmark evaluates this showcase.
- Regressions: none remain in the tested paths. The Vite warning about the existing 535.84 KB hero-scene chunk remains.
- Remaining categories: no explicit abstention or formal-analysis examples in this corpus snapshot; production deployment was not performed.
- Next hypothesis: the Vercel preview and hosted GitHub checks will verify deployment-specific rewrites and headers.

## Iteration 5: Pin hosted verification inputs and remove the current-tree path trigger

- Baseline: detailed PR #94 logs showed the data-verification job and the Python 3.11 static-route test failing in `readSnapshot`; the quality job flagged the sanitizer test's literal Windows path and its exact historical blob. Local baseline passed 16 of 16 site tests, 8 of 8 Python site tests, and the exporter check for 15 cases against the 55-case snapshot.
- Change: read both `fuse_sha` and `corpus_sha` from recorded provenance and check out those exact revisions; assemble the synthetic Windows path in the sanitizer test at runtime; add a workflow regression test; allowlist the exact prior test blob as a historical synthetic path fixture.
- Root cause addressed: the workflow now uses pinned revisions, and the current tracked test no longer embeds a path that looks like a developer machine path. The exact historical blob exception keeps the existing all-object guard intact for current content.
- Targeted result: the focused FUSE in Action tests passed 11 of 11; the complete Node site suite passed 17 of 17; Python build/security tests passed 8 of 8 after the site build completed; exporter validation passed for 15 of 55 cases; workflow YAML parsed; Ruff checks and `git diff --check` passed; site build passed and emitted a valid PNG banner; the tracked-file path scan is clean.
- Full benchmark: none exists. Score: not applicable.
- Regressions introduced: one Python site check ran concurrently with `dist/` being rebuilt and observed a transient missing route; rerunning after the build completed passed 8 of 8. No code regression remained.
- Regressions fixed: pinned corpus checkout and current-tree personal-path false-positive trigger.
- Remaining failure categories: hosted logs showed a separate cross-platform manifest-digest mismatch (recorded CRLF digest `e450c24c...` versus Git LF content `6b81cdb4...`), addressed in Iteration 6; the clean hosted rerun and Vercel preview remain pending; no explicit abstention or formal-analysis records are available in this pinned corpus snapshot.
- Next hypothesis: canonicalizing the manifest digest and committing the generated provenance update will resolve Linux snapshot validation without changing any measured scanner outputs.

## Iteration 6: Make snapshot integrity independent of line endings

- Baseline: the pinned manifest blob has 4,129 LF endings on GitHub while this Windows checkout presents 4,129 CRLF endings. The provenance digest was computed over the CRLF checkout, so the Linux `readSnapshot` digest check failed before corpus-commit validation.
- Change: hash canonical LF text for the pinned manifest, update its recorded digest to the verified LF digest, regenerate the index and 15 case records, and test equivalent LF/CRLF inputs.
- Root cause addressed: manifest provenance now identifies the same text content across Git checkout platforms; the scanner result artifacts remain byte-identical.
- Targeted result: focused FUSE in Action tests passed 12 of 12; the complete Node site suite passed 18 of 18; Python build/security tests passed 8 of 8 after the build; `npm run check:fuse-in-action` validated 15 cases against the 55-case snapshot; Vite build passed; workflow YAML, Ruff, and diff checks passed; `vercel.json` stayed unchanged after the CSP generator check. A structural diff check confirmed the 17 generated JSON changes contain only the canonical manifest digest update.
- Full benchmark: none exists. Score: not applicable.
- Regressions introduced: none observed.
- Regressions fixed: Linux manifest verification mismatch.
- Remaining failure categories: hosted rerun and Vercel preview; no explicit abstention or formal-result scan outputs exist in this corpus snapshot.
- Next hypothesis: after push, the Linux exporter and static-route checks should use the same canonical manifest digest as the Windows build.

## Iteration 7: Satisfy the repository-wide Python formatter

- Baseline: after the integrity and privacy checks passed on the hosted run, `Check Python formatting` failed. The local full-repository Ruff formatter identified only `scripts/run_fuse_in_action.py` as unformatted.
- Change: applied Ruff formatting to that recorder script without changing its logic or any recorded scan result.
- Root cause addressed: the full-repository quality job formats every Python file, not only the new path-check helper.
- Targeted result: `python -m ruff format --check .` passed for all 611 Python files; Ruff lint for the recorder and `git diff --check` passed. The FUSE in Action tests (18/18), exporter validation (15/55), build and Python site tests (8/8) had passed immediately before this formatting-only edit; hosted replay is being rerun.
- Full benchmark: none exists. Score: not applicable.
- Regressions introduced: none expected from formatting-only changes.
- Regressions fixed: repository-wide format gate failure.
- Remaining failure categories: the latest hosted run and preview browser verification are pending; the preview is deployed but currently redirects through Vercel authentication; no explicit abstention or formal-result scan outputs exist in this corpus snapshot.
- Next hypothesis: the formatting-only commit will clear the last local quality failure while hosted matrix jobs complete.

## Iteration 8: Confirm the latest hosted candidate and record the preview access gate

- Baseline: candidate commit `83f49131b2c1ae961d6b7eab3563abf7d40b37b8` was pushed to the Shantanu-authored draft PR #94. Local worktree was clean.
- Change: no implementation changes. Reconciled the prior pending status against completed hosted runs and the live Vercel identity prompt.
- Root cause addressed: the remaining uncertainty was whether the final formatting commit passed the full hosted gates and whether the preview was publicly viewable.
- Targeted result: the PR's `FUSE in Action data verification`, `FUSE CI`, `FUSE CodeQL`, model benchmark analysis, and Vercel preview checks all completed successfully on this exact SHA. The pinned data job checked out FUSE and corpus at the recorded SHAs, revalidated all 15 exports, and replayed all 15 passive scans. Local site tests were 18/18; Python build/security tests were 8/8; exporter validation covered 15 of 55 manifest cases; the build passed. Full-repository Ruff formatting passed for 611 Python files.
- Full benchmark: none exists for the showcase. Score: not applicable. No benchmark definitions, fixtures, expected outputs, or thresholds were changed.
- Regressions introduced: none observed. The hosted static build and checks passed on the candidate SHA.
- Regressions fixed: the prior hosted path-check, manifest line-ending digest, and Python formatting failures were resolved in earlier iterations.
- Remaining failure categories: Vercel Deployment Protection sends the preview to an authenticator verification step, so live hosted visual inspection is pending user sign-in. The pinned corpus contains no explicit abstention/unsupported scan outcome and no formal-result case; this is a real evidence gap, not a site failure.
- Next hypothesis: after the user authenticates to the protected preview, route-level visual checks can finish without altering the scanner or corpus.

## Iteration 9: Clarify the partial hardware control comparison

- Baseline: at PR head `aafd1f9`, the paired hardware control still emitted `FUSE-HW-MEM-001`, the same rule present in the exposure case. The UI called it a candidate under a different rule, which did not match the recorded reports. Before the correction, the site suite passed 18 of 18, the exporter validated 15 cases against 55 corpus cases, and the site build passed.
- Change: describe the paired control as a partial analysis and limit the comparison to the recorded rule counts; add regression assertions for the wording. No cases, findings, expected outputs, benchmark definitions, or thresholds changed.
- Root cause addressed: UI wording overstated the difference between the exposure and partial-control outputs.
- Targeted result: `npm run test:site` passed 18 of 18; `npm run check:fuse-in-action` validated 15 of 55; the Python site build and security tests passed 8 of 8; `npm run build:site` passed with the existing 535.84 KB `hero-scene` chunk warning; Ruff format check passed for 611 files and the targeted Ruff lint passed.
- Full benchmark: no scored behavior benchmark exists for this static showcase. Score: not applicable. The frozen corpus and acceptance criteria were not changed.
- Regressions introduced: none observed. Initial duplicate hosted runs had macOS jobs cancelled before runner assignment; the exact commit later passed the required macOS test and the macOS wheel-install check. The evaluation PDF and Pages workflow passed on retry.
- Regressions fixed: the partial-control comparison now reflects the canonical recorded findings and avoids implying that the remaining candidate came from a different rule.
- Remaining failure categories: production deployment and route-level browser verification are pending merge; this pinned corpus has no abstention outcome or formal-result case.
- Next hypothesis: after the protected merge and Vercel production deployment, route, paired-control, responsive-layout, and browser-console checks will confirm the published static evidence.

## Iteration 10: Distinguish rule context from emitted findings

- Baseline: on `cc31045`, mobile review of `hardware-safe-control` showed four rule IDs in a field labeled “Recorded rule,” while its canonical JSON report contained one emitted finding, `FUSE-HW-MEM-001`. The exporter intentionally includes a case's expected rule and paired signal rules in `rule_ids`; the field was case context, not the run's finding list.
- Change: label the field and case index as “Rule context,” explain that paired signal rules may be included, and state that the canonical report lists findings emitted by this run. Added regression assertions for case fallback metadata and the case index labels. No corpus cases, scanner outputs, benchmark definitions, thresholds, or expected results changed.
- Root cause addressed: a broad case-context list was presented using a singular label that implied every listed rule had emitted a finding in the current run.
- Targeted result: the new static-page assertions passed; `node --test tests/site/fuse-in-action.test.mjs` passed 12/12. The first assertion attempt read the test's intentionally blank generated page rather than the source index; the assertion was corrected to inspect the source page and retained the same requirement.
- Full relevant regression: `npm run test:site` passed 18/18; `npm run check:fuse-in-action` validated 15 recorded cases against 55 corpus cases; `python -m pytest tests/test_site_build.py tests/test_site_security_headers.py -q` passed 8/8; `npm run build:site` passed; Ruff format passed for 611 Python files; targeted Ruff lint and `git diff --check` passed.
- Full benchmark: not applicable; no scored behavior benchmark exists for this static showcase. Score: not applicable. The frozen corpus and acceptance criteria were unchanged.
- Regressions introduced: none retained. The build continues to report the existing 535.84 KB `hero-scene` chunk warning; Python emitted the existing AnyIO/pytest deprecation warning.
- Regressions fixed: the page now distinguishes case rule context from findings actually emitted by the selected run.
- Remaining failure categories: exact-head hosted CI and the updated Vercel preview are pending; production deployment remains gated on merge approval. The pinned corpus still has no abstention outcome or formal-result case.
- Next hypothesis: after the updated preview and required checks pass, mark PR #94 ready; merge only when GitHub's required approval is present, then verify main and production.
