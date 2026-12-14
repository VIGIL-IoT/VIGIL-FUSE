# VIGIL-FUSE ground-truth program

This directory separates controlled tests, unsupported cases, historical source pairs, and real field findings awaiting human review. It is an evaluation program, not a release claim. The v1 and v2 synthetic snapshots are tied to protected main baseline `835216d88fdf4bc50718b10cbfb99cfae9e532b0`; no package or release is produced here.

## Current evidence

- `synthetic-cases-v1.json` preserves the original 43 supported authored controls: 23 expected signals and 20 expected no-signals.
- `unsupported-cases-v1.json` preserves the original unsupported SQL case and MATLAB control-flow abstention.
- `synthetic-cases-v2.json` extends that snapshot with the MATLAB precision controls: 58 supported cases, with 32 expected signals and 26 expected no-signals. These labels describe constructed fixtures only.
- `unsupported-cases-v2.json` separates one unsupported SQL case and 17 MATLAB abstentions from true-negative counts.
- The v2 source SHA-256 values normalize CRLF to LF before hashing, so checkout line-ending conversion does not change source identity across platforms.
- `historical-pairs-v1.json` records the apispec `yaml.load` to `yaml.safe_load` change. FUSE 0.6.0 produces no signal for either revision because the unqualified call is outside FUSE-SW003's current semantics. The scanner result is `UNSUPPORTED`; the security assessment is `INSUFFICIENT_EVIDENCE` because the resolved PyYAML version and input trust boundary are not established.
- `human-review-sample-v1.json` contains 150 pending packets sampled from the canonical 8,650 unadjudicated findings across 100 pinned repositories. The sample includes all 94 high-severity findings, 40 medium findings across credential, Python subprocess, and HTTP rules, all 11 low-severity Docker tag findings, and 5 GitHub Actions informational findings. MATLAB findings were absent from the source field aggregate.
- `field-adjudication-v1.json` and `field-adjudication-v1.md` contain a 150-row AI-assisted preliminary source review. They do not change the original pending queue or satisfy human adjudication. The review resolved the 0.6.0 source SHA from its immutable tag because the queue does not store a per-row scanner SHA. It matched 62 raw finding records locally; 88 source reports were unavailable locally. All 150 pinned source locations were inspected.
- `parser-torture.json` records authored parser controls and repeat scans of the initial ten-repository cohort. The expanded twenty-repository cohort and its repeatability results are documented in [`parser-stress-manifest-v1.json`](parser-stress-manifest-v1.json) and [`parser-torture.md`](parser-torture.md). This reaches the requested 20-repository minimum; the sample still does not establish universal parser correctness or field accuracy.

The field sample is deterministic and intentionally non-probabilistic. It prioritizes severity and rule diversity, so it cannot estimate population precision or recall. No real field finding in this sample has received human adjudication. The AI-assisted preliminary review is explicitly separate and all 150 packets remain pending human ratification. The packet generator stores identifiers and locations only; it does not copy finding titles, explanations, evidence strings, source excerpts, credential values, or absolute local paths. Build inclusion, runtime reachability, and exploitability remain unknown until a human reviewer supplies evidence.

## Label meanings

- `TRUE_POSITIVE`, `FALSE_POSITIVE`, `TRUE_NEGATIVE`, and `FALSE_NEGATIVE` apply only to supported detection behavior against the authored synthetic oracle.
- `UNSUPPORTED` means the current scanner does not claim to analyze the case.
- `AMBIGUOUS` means the evidence does not permit a positive or negative label, including deliberate analyzer abstention.
- `INSUFFICIENT_EVIDENCE` means a security interpretation cannot be established from the available source and validation evidence.

Do not combine these categories. Unsupported, ambiguous, incomplete, or pending-human-review cases are excluded from confusion matrices. Do not calculate field precision, recall, F1, specificity, or MCC until independent human labels exist and each reviewed case has a complete, rule-applicable analysis.

## Reproduce

From the repository root, export the current v2 synthetic and unsupported snapshots. The v1 files remain unchanged:

```powershell
python scripts/evaluation/export_synthetic_ground_truth.py
```

Regenerate the field review sample after checking out the sanitized 0.6.0 campaign artifacts locally:

```powershell
python scripts/evaluation/generate_human_review_sample.py `
  --field-campaign-dir <path-to-0.6.0-field-validation> `
  --output reports/evaluation-program/0.7-ground-truth/human-review-sample-v1.json
```

Run the scoped evaluator and packet privacy tests:

```powershell
python -m pytest tests/test_security_coverage.py tests/test_human_review_sample.py
```

The field generator verifies 100 repository identities, uses the canonical attempt for each pinned SHA, checks finding totals against the cohort aggregate, requires 8,650 source signals, and selects a stable 150-item sample using the recorded seed. It reads raw finding JSON but emits only a fixed metadata whitelist.

## Review workflow

For each packet, review the public repository at the recorded commit, inspect the surrounding source locally, and record whether the signal is valid, a false positive, a false negative found by independent review, unsupported, ambiguous, or still lacking evidence. Check sanitization and trust boundaries, tests and examples, generated or vendored status, build inclusion, and runtime reachability. Do not copy credential values into the packet or adjudication rationale. A path or scanner severity alone does not establish deployment or exploitability.
