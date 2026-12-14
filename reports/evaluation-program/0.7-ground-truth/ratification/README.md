# FUSE 0.7 human field-candidate ratification workbench

Status: 0_150_NOT_STARTED. Human reviewed 0/150; unreviewed 150.

This workbench sits above the frozen 150-packet queue and AI-assisted preliminary source review.
It does not change either source file. A decision in this package is a maintainer's human
ratification of a candidate-level disposition. It is not a confirmed vulnerability, a field
precision estimate, or a claim about exploitability.

## Frozen inputs

- Queue: reports/evaluation-program/0.7-ground-truth/human-review-sample-v1.json
- Queue SHA-256: b4c580c882c205255db476c6fdbddff7210d17e6e0f8651fc9986d0a2e9dea23
- Preliminary review: reports/evaluation-program/0.7-ground-truth/field-adjudication-v1.json
- Preliminary review SHA-256: ad830ea41e9c873b78c362c58f47973e087931c6489a15cce4c2d7daa974e7b5
- Workbench base main: 07a437f6b3087082930ea110080705fb2cdeca91
- Denominator: exactly 150 packet IDs. The builder stops if the queue or review has a different
  count or if IDs do not match.

The original queue, AI-assisted preliminary JSON and Markdown report, raw campaign reports, and
pinned repository commits remain source evidence. Keep them unchanged.

## Current preliminary and provenance counts

| Preliminary disposition | Packets |
|---|---:|
| Likely valid static signal | 28 |
| Likely false positive | 81 |
| Needs more evidence | 41 |
| Unable to determine | 0 |

| Source evidence | Packets |
|---|---:|
| Exact raw-record match | 62 |
| Pinned source context only, raw report unavailable locally | 88 |
| Raw record and source context unavailable | 0 |

P2-suspected occurrences: 21, grouped into
2 suspected patterns. These are not confirmed defects.
P0 confirmed: 0. P1 confirmed: 0.

## Review order and batches

The batches contain 15 packets each, for 10 batches total. Review order is deterministic:

1. All P2-suspected occurrences.
2. Remaining needs-more-evidence packets.
3. Remaining likely-valid packets.
4. Remaining likely-false-positive packets.
5. Remaining unable-to-determine packets.
6. Rule, repository, path, line, then packet ID break ties.

This order prioritizes review work. It does not rank risk or alter preliminary outcomes.

- [Batch 01](batches/batch-01.md)
- [Batch 02](batches/batch-02.md)
- [Batch 03](batches/batch-03.md)
- [Batch 04](batches/batch-04.md)
- [Batch 05](batches/batch-05.md)
- [Batch 06](batches/batch-06.md)
- [Batch 07](batches/batch-07.md)
- [Batch 08](batches/batch-08.md)
- [Batch 09](batches/batch-09.md)
- [Batch 10](batches/batch-10.md)
- [P2 suspected detector-triage appendix](p2-detector-triage.md)
- [Duplicate and consistency audit](consistency-audit.md)
- [Machine-readable index](ratification-index.json)
- [Review sheet](ratification-sheet.csv)
- [Current summary](ratification-summary.json)
- [Index JSON Schema](ratification-index.schema.json)

## Human decision taxonomy

- RATIFY_LIKELY_VALID
- RATIFY_LIKELY_FALSE_POSITIVE
- RATIFY_NEEDS_MORE_EVIDENCE
- REVISE_LIKELY_VALID
- REVISE_LIKELY_FALSE_POSITIVE
- REVISE_NEEDS_MORE_EVIDENCE
- UNABLE_TO_RATIFY

For a RATIFY decision, the suffix must match the preliminary disposition. Use a REVISE decision
when the human-selected disposition differs. UNABLE_TO_RATIFY is a completed review if the human
has inspected the packet but cannot support any of the other dispositions. Human confidence
describes confidence in the disposition, not severity.

## Recording one explicit decision

From the repository root, record one packet at a time:

~~~powershell
python scripts/record_field_ratification.py --packet FUSE-REVIEW-001 --decision RATIFY_LIKELY_FALSE_POSITIVE --confidence HIGH --reviewer shaxntanu --notes "State the evidence and reasoning reviewed."
~~~

Replace the example packet and decision with the actual human choice. The command requires one
packet ID, one taxonomy value, confidence, and reviewer. It does not infer or generate a
decision. Revisions require an explicit --replace for that single packet and preserve the prior
decision in its history. Reviewers should not copy secrets, private source, local paths, or
personal contact data into notes.

After a decision, the script refreshes the index, CSV, summary, and batch cards. The frozen source
files are never written by the recording command. Use the index as the canonical record; the CSV
is a generated view and direct edits to it will fail validation.

## Stable release gates

The source report records stable readiness as
9.5/12 (79.2%). The human field gate is
PENDING_HUMAN_RATIFICATION; independent RC2 feedback is PENDING.
RC3 required: NO. The stable candidate was prepared:
false. This workbench does not close either evidence
gate. Do not prepare stable 0.7.0 while a mandatory gate remains open.
