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

## Final regression pass

- Targeted and full relevant results: `npm run test:site` passed 16 of 16; the Python site build and security suite passed 8 of 8; `npm run check:fuse-in-action` validated 15 cases against the 55-case corpus; pinned scanner replay verified all 15; `npm run build:site` passed.
- Benchmark result and score: not applicable; no benchmark evaluates this showcase.
- Regressions: none remain in the tested paths. The Vite warning about the existing 535.84 KB hero-scene chunk remains.
- Remaining categories: no explicit abstention or formal-analysis examples in this corpus snapshot; production deployment was not performed.
- Next hypothesis: the Vercel preview and hosted GitHub checks will verify deployment-specific rewrites and headers.
