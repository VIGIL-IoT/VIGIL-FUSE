# Preliminary consistency and duplicate audit

This is a deterministic structural and phrase-pattern audit of the frozen preliminary
report. It does not replace human semantic review and does not validate vulnerability claims.

## Duplicate check

- Packet IDs: 150/150 unique.
- Duplicate finding-ID groups: 0.
- Duplicate repository/path/line/rule groups: 0.
- Repeated repository/path/rule groups across distinct lines: 12 groups and 22 additional rows.
- Repeated file/rule groups do not reduce the 150-packet denominator.

## Contradiction heuristic

Checked for: likely-false-positive rationales asserting an active production path; likely-valid
labels paired with an explicit test/fixture source role; and needs-more-evidence rationales
stating that no additional evidence is needed or that the result is fully conclusive.

- Heuristic flags: 0.
- No contradiction matched these narrow patterns.

A zero heuristic count is not a semantic approval. Reviewers must compare the source
context, rule semantics, and preliminary rationale on each card.
