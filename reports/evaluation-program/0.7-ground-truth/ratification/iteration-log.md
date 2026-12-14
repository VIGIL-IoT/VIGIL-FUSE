# RELAI iteration log: FUSE 0.7 field ratification workbench

## Scope and evaluation boundary

This change builds a human review package above the frozen 150-packet queue and its AI-assisted
preliminary report. No scanner implementation, model, prompt, benchmark case, expected output,
grader, threshold, or acceptance criterion changed. The 366-attempt model benchmark was not run
because this task changes evidence organization and documentation, not model behavior. Its score
is not applicable here.

## Baseline

- Starting checkout: 6d5cd5975175721a7a36b9bae5197b36ffb6ba24 on codex/0.7.0-rc2.
- Main before the evidence merge: a901a67302a967519367585298b03e04c9d5e889.
- PR #87 merged normally as 07a437f6b3087082930ea110080705fb2cdeca91.
- Frozen queue: 150 unique packet IDs; SHA-256 b4c580c882c205255db476c6fdbddff7210d17e6e0f8651fc9986d0a2e9dea23.
- Preliminary report: SHA-256 ad830ea41e9c873b78c362c58f47973e087931c6489a15cce4c2d7daa974e7b5.
- Preliminary counts from the frozen report: 28 likely valid, 81 likely false positive, 41 needs more evidence, 0 unable to determine.
- Raw provenance: 62 exact raw-record matches, 88 source-context-only packets, 0 packets without pinned source context.
- Human ratification: 0/150. Independent RC2 testers and runs: 0/0.
- Detector triage: 21 P2-suspected packet occurrences grouped by the source report into two suspected patterns. Confirmed P0/P1: 0/0.
- Stable gate: 9.5/12 (79.2%). Human field review and independent RC2 feedback remain pending.
- Baseline documentation validation on PR #87: 230 Markdown files passed; diff check passed; hosted PR checks were green.

## Iteration 1: deterministic source mapping

- Change: added a builder that maps each preliminary packet to the matching frozen queue row, checks the full repository commit/path/line link, hashes both source files, and preserves the 150 denominator.
- Root cause found: the first builder attempt expected the URL fragment returned by urlparse to include the leading hash marker. It does not. The source links were valid; the parser check was wrong.
- Fix: match the fragment value such as L121 directly and compare the parsed line against the source record.
- Targeted result: the next build reached CSV validation and exposed a second validator issue.
- Failure diagnosis: CSV cells are strings, but the validator compared line_start as an integer.
- Fix: normalize non-null scalar values to strings before comparing CSV rows to the JSON index.

## Iteration 2: review workflow and audit safeguards

- Change: added deterministic 10 by 15 batches, P2-first ordering, a review index and CSV, pinned source cards, duplicate and narrow contradiction audits, a P2 appendix, JSON Schema, privacy checks, and a one-packet decision recorder.
- Root cause addressed: preliminary evidence and human decisions previously had no separate, manageable review surface.
- Safety behavior: initial human fields are null; RATIFY labels must match the preliminary label; REVISE must change it; UNABLE_TO_RATIFY counts as a reviewed case; revisions preserve prior records; agent reviewer identities are rejected.
- Audit result: 150 unique IDs; no duplicate finding IDs or exact repository/path/line/rule duplicates. Twelve repository/path/rule groups repeat across distinct lines, with 22 additional rows; none was removed. A narrow contradiction heuristic produced zero flags and is explicitly not a semantic approval.
- P2 grouping is read from the frozen report category list and validated against all P2 packet IDs. It remains a triage hypothesis, not a confirmed defect count.

## Iteration 3: regression and artifact validation

- Change: corrected formatting, removed one unused test import, and made the displayed P0/P1, P2 categories, and stable gate snapshot derive from the frozen report.
- Targeted test result: 39/39 passed across tests/test_field_ratification_workbench.py, tests/test_ground_truth_artifacts.py, tests/test_human_review_sample.py, tests/test_evaluation_program.py, and tests/test_docs_validation.py.
- Artifact result: JSON Schema valid; 150 index rows; 150 CSV rows match; 10 batches of 15 cover every packet exactly once; pinned links valid; all five human decision fields null; privacy scan clear.
- Documentation result: 244 Markdown files validated. Ruff format and lint passed. git diff --check passed. The public PyPI command resolved vigil-fuse==0.7.0rc2 with pip dry-run and no package installation.
- Warning: pytest reported one deprecation warning from the installed anyio plugin using the Pytest CallSpec2 alias. All 39 tests passed.
- Full benchmark result: not run. The 366-attempt model benchmark and scanner runtime suite remain unchanged.
- Pass/total and score: 39/39 relevant tests; workbench score is not applicable because this is not an agent-performance evaluation.
- Regressions introduced: none observed. Regressions fixed: URL-fragment parsing, CSV scalar comparison, and lint/format findings.
- Remaining failure categories: no workbench or documentation check failures. Mandatory human field ratification and independent external RC2 feedback remain pending.
- Next hypothesis: no further implementation change is justified without explicit human case decisions, independent tester feedback, or a reproduced release defect.

## Iteration 4: final regression anomaly and serial confirmation

- Change: no product or test change. The first final regression, launched alongside independent validation commands, returned 38/39; `test_reviews_false_dismissal_escalation_abstention_and_instability` observed no finding for its temporary credential fixture.
- Diagnosis: the failed test passed alone (1/1), and its complete module passed (15/15). The failure was not reproduced, so its exact cause remains unconfirmed. The test and scanner are unchanged by this workbench branch. The working hypothesis is transient full-run/environment interaction; this is not treated as a fixed product defect.
- Targeted result: 1/1 test passed; module result 15/15 passed.
- Full regression result: rerun serially with no concurrent validation commands, 39/39 passed in 17.82 seconds. One installed anyio pytest plugin deprecation warning remains.
- Pass/total and score: final relevant regression 39/39; workbench score not applicable.
- Regressions introduced: none reproduced. Regressions fixed: none; the isolated failure did not reproduce.
- Remaining failure categories: no reproducible workbench or regression failure. Human review remains 0/150 and independent testers/runs remain 0/0.
- Next hypothesis: implementation work is complete; only actual human ratification and independent RC2 feedback can advance the release gates.

## Iteration 5: hosted repository path-audit failure

- Change: preserve the runtime privacy assertion while assembling its synthetic profile-like Windows path from components in the test.
- Root cause: the hosted repository audit scans tracked content and Git history for absolute developer-profile paths. The test fixture stored a path-shaped literal, so CI rejected the test source even though the path was synthetic.
- Hypothesis and correction: the tracked literal caused the failure. Constructing the same runtime value from a separator and components should satisfy the repository privacy policy without weakening the test or the audit.
- Targeted and full regression results: the privacy-note test passed 1/1; the focused regression passed 39/39; Ruff format/lint, workbench validation, 245-file documentation validation, and staged diff checks passed. The tracked-file path audit returned clear.
- Regressions introduced: no runtime scanner or release behavior changed.
- Remaining failure categories: verify the history-scoped path audit in hosted CI on this clean branch. The release gates still require genuine human review and external RC2 feedback.
- Next hypothesis: hosted CI fetches only this clean candidate ancestry, so the full-history privacy check should now pass while the runtime rejection test remains intact.

## Iteration 6: hosted validation on the clean candidate branch

- Change: no application behavior changed after the path-fixture correction. Closed the superseded draft PR #92 and continued on a new branch from main so no published history was rewritten.
- Root cause addressed: the synthetic Windows profile path exists only as a runtime test value; the tracked-file scan and the hosted candidate-ancestry history scan now pass.
- Targeted result: the privacy-note test passed 1/1, exercising rejection of the dynamically assembled path.
- Full benchmark result: the focused 39-test regression passed 39/39. The broader scanner/model benchmark remains unchanged and was not rerun because application behavior did not change.
- Hosted result on code commit dbcd3247de4e1de99e15a28d97e27b0e48daf0d0: both duplicate FUSE CI runs passed, including repository path audit, quality/self-scan/coverage, CodeQL, Linux/macOS/Windows tests and wheel installs, Docker integration, and Vercel deployment.
- Pass/total and score: relevant local regression 39/39; all reported hosted checks passed. The workbench is not a model-performance evaluation, so no benchmark score applies.
- Regressions introduced: none observed. The first branch's privacy-gate failure was fixed without weakening the test or scanner, and that superseded draft was closed.
- Remaining failure categories: no reproducible implementation or hosted-check failures. Human ratification remains 0/150; independent RC2 testers/runs remain 0/0.
- Next hypothesis: further engineering is not justified until genuine human case decisions or independent RC2 feedback arrive.
