# Corpus update policy

Review this branch when a native rule is added or removed, a rule version changes, a scanner or parser changes its output contract, or a supported language or analysis lane gains meaningful security coverage. Unrelated documentation, website, or packaging changes need no update unless scan behavior changes.

## Pull request process

1. Branch from `validation/vulnerable-corpus`.
2. Add small synthetic fixtures with positive and safe negative controls for deterministic rules.
3. Add abstention, partial, or unavailable cases when they are part of the capability contract.
4. Record rule IDs, counts, analyzer status, coverage, applicability, validation method, and evidence locations in the manifest.
5. Update fixture hashes and `reviewed_against_rule_version` by hand after review.
6. Run `python tools/validate_manifest.py` and the current FUSE corpus runner.
7. Open a pull request with this branch as its base.

CI fails on mismatches and never updates expectations. A maintainer decides whether FUSE regressed or expected behavior legitimately changed.

The corpus branch SHA and manifest SHA-256 in each validation report support recovery and comparison.
