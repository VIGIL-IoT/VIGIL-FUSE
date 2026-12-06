# Initial branch and preservation inventory

Observed on 2026-12-06 against initial main f1c50868859edd676f420a7570de1e03cda1034d. This is the pre-consolidation snapshot, not proof of final merge or deletion readiness. Full commit, changed-file, merge-base and associated-PR records are in branch-inventory.json.

| Branch | Initial SHA | Ahead / behind | Classification | PR |
| --- | --- | --- | --- | --- |
| audit/0.6.1-field-candidate | 48ddb44030e6 | 0 / 75 | ALREADY_MERGED | #52 MERGED |
| codex/accuracy-review-adjudication-queue | b01bfea3fbfe | 0 / 31 | ALREADY_MERGED | #58 MERGED |
| codex/build-applicability-foundation | e44a5257fe5d | 0 / 39 | ALREADY_MERGED | #56 MERGED |
| codex/cpp-semantic-precision | 75a7c9a4cc49 | 0 / 27 | ALREADY_MERGED | #59 MERGED |
| codex/download-artifact-update | 0de6629765be | 0 / 12 | ALREADY_MERGED | #61 MERGED |
| codex/fix-language-composition-snapshots | 5dcbad6d4e51 | 0 / 105 | ALREADY_MERGED | #43 MERGED |
| codex/fix-python-parser-test-path-coverage | a708d37e5d2a | 0 / 89 | ALREADY_MERGED | #49 MERGED |
| codex/group-codeql-actions | b47856682107 | 0 / 20 | ALREADY_MERGED | #60 MERGED |
| codex/maturity-scorecard | d8c310ed1a63 | 0 / 22 | ALREADY_MERGED | #57 MERGED |
| codex/pypi-readme-banner | 76deb53c56b6 | 0 / 102 | ALREADY_MERGED | #44 MERGED |
| codex/readme-fuse-banner | ed0e42621ada | 0 / 108 | ALREADY_MERGED | #42 MERGED |
| codex/update-language-composition | a79b2b290d3c | 0 / 54 | ALREADY_MERGED | #54 MERGED |
| dependabot/github_actions/actions/download-artifact-8.0.2 | b035f96a4421 | 2 / 21 | STALE_AUTOMATION | #32 CLOSED |
| dependabot/github_actions/github/codeql-action/analyze-4.39.5 | 81ff5a7ef13f | 2 / 21 | STALE_AUTOMATION | #31 CLOSED |
| dependabot/github_actions/github/codeql-action/init-4.39.5 | bcd8dc2d1b2f | 2 / 21 | STALE_AUTOMATION | #34 CLOSED |
| feat/evidence-producer-federation | d23abb7ba7a5 | 7 / 0 | RECONCILE_REQUIRED |  |
| feat/matlab-security-analysis | 0acdba3da68f | 0 / 91 | ALREADY_MERGED | #47 MERGED |
| feat/parser-resilience | 2f45b0410136 | 0 / 96 | ALREADY_MERGED | #46 MERGED |
| feat/pitch-deck-pages | b0309e96727b | 2 / 4 | MERGE_REQUIRED |  |
| feat/scan-contracts | 1a44bc7ed183 | 5 / 0 | SUPERSEDED |  |
| feat/universal-crypto-security | 700e2520360f | 5 / 4 | RECONCILE_REQUIRED |  |
| feat/vercel-3d-experience | 8631837dfff6 | 0 / 1 | ALREADY_MERGED | #63 MERGED |
| integration/v1-universal-scanner | 7e295837d1ea | 7 / 0 | RECONCILE_REQUIRED |  |
| main | f1c50868859e | 0 / 0 | MAIN |  |
| release/0.6.0 | 880d161c7d1c | 0 / 110 | ALREADY_MERGED | #41 MERGED |
| test/0.7-ground-truth-corpus | ac9368dc0d18 | 0 / 78 | ALREADY_MERGED | #51 MERGED |
| test/0.7-parser-torture | 7fd34d8bbe6b | 0 / 69 | ALREADY_MERGED | #53 MERGED |
| test/matlab-rule-precision | cbc3d0ccfd5c | 0 / 70 | ALREADY_MERGED | #50 MERGED |
| test/matlab-security-validation | ac1ba0d352d0 | 0 / 82 | ALREADY_MERGED | #48 MERGED |

All ALREADY_MERGED heads are direct ancestors of initial main. This includes MATLAB, parser resilience, remote test/research/audit branches, release/0.6.0, Vercel and existing codex branches. Their valuable work remains reachable. Do not merge Vercel again.

The three stale Dependabot branches each contain two unique commits (version bump and merge). Their exact action pins are already present in main: CodeQL 915412ff23e8b7659517e607487dbeae018f2934 for init/analyze through PR #60, and download-artifact 9000827ccba6bdab643e8b6fd33ac0654aef8333 through PR #61. Their patch semantics are superseded.

feat/scan-contracts is an ancestor of integration/v1-universal-scanner; integrating the latter preserves the former. Federation, scanner foundation and crypto need semantic reconciliation. Pitch integrates last.

## Local-only preservation risks

Do not remove these branches or worktrees until their unique historical evidence has been reviewed and preserved. Ancestry alone does not establish whether code is superseded.

- test/0.6-rc1-real-repository-campaign at afd8e91cce49bd97774241ab6680471ef233b31e: 30 commits not reachable from any origin ref or tag. Historical field/research evidence needs archival review.
- test/0.6.0-field-validation at f58ee8394a14a570ff995ad36da4ff6f23df1e7c: 11 commits not reachable from any origin ref or tag. Historical field/research evidence needs archival review.
- test/0.6.0-post-release-field-validation at 7362d934ba60e347cff47877cb21f390acd6435a: 2 commits not reachable from any origin ref or tag. Historical field/research evidence needs archival review.
- worktrees/VIGIL-FUSE-embedded-applicability at 60a036a9bb19e1aaa1f879320fbbe1a8390de2a8: 1 unpublished commits. Detached embedded applicability feature needs source-equivalence or preservation review.
- worktrees/VIGIL-FUSE-fuse001-unittest-context at 336f799830c2e42f7f3bb2f65bd9a416d2b98a61: 1 unpublished commits. Detached unit-test directory fix needs source-equivalence or preservation review.
- worktrees/VIGIL-FUSE-powershell-bootstrap at 0f9823dae75f7129cfe1bf6c2c62153625c59e20: 1 unpublished commits. Detached Windows PowerShell bootstrap needs source-equivalence or preservation review.
- worktrees/VIGIL-FUSE-software-v2 at 7165c236f49c1f789df07c46db9872ab4a79d790: 15 unpublished commits. Detached software-v2 functionality and validation cohort need semantic review before cleanup.
- checkouts/fuse-julia-research-engine at 733749535a5a8ad92ffb7d012548c5b26a958a06: 1 unpublished commits. Detached Julia research planning feature needs source-equivalence or preservation review.

## Release preservation

The local and remote v0.6.0 annotated tag object is 89b2a3c61d54ce8289b73d4203608c81ed9593e8, targeting 37da6f548a5ac35d5b408968ba1d819ed12b1d67. The published stable GitHub release exists at https://github.com/VIGIL-IoT/VIGIL-FUSE/releases/tag/v0.6.0 and has no uploaded binary assets. Published PyPI metadata exposes:

- vigil_fuse-0.6.0-py3-none-any.whl, 527045 bytes, SHA-256 24fc3528ade354dc26676216e4e6f0267ee21292eb1fd2c706aef1686858d2ac.
- vigil_fuse-0.6.0.tar.gz, 622851 bytes, SHA-256 a0610a88efd503f80f7e4a6c6a5f05ce231b1da12f8c80156b12d6a2a571599c.

The release branch head is already reachable from main. No historical tag, GitHub release or PyPI artifact was changed. Deletion remains gated on final main and clean-worktree checks.

## Local equivalence and privacy review

- Detached commit 336f799 is patch-equivalent to initial main (git cherry marks it minus). Its experiment document and fixture are already represented.
- Detached 0f9823d PowerShell module, entry script and Pester tests have identical blobs on initial main. Current docs extend the bootstrap documentation with the Python setup coordinator.
- Detached 7337495 Julia implementation, manifest, project, tests and research document have identical blobs on initial main. Only the architecture overview differs because main contains later platform extensions.
- Detached 60a036a applicability schema 1.0 is byte-identical on initial main, and current applicability implementation retains all original public APIs plus bounded build-context assessment. Do not import the old implementation over the newer main.
- Detached software-v2 adds adapters, rules, project identity, correlation and provenance already present on initial main with later security hardening. The only absent historical added paths are the unreviewed cohort manifest, an obsolete packaged CITATION resource and test_scan_provenance.py. Canonical attribution now reads CITATION.cff; tests/test_identity_attribution.py and tests/test_output_safety.py cover current metadata/output behavior. Preserve only the historical cohort manifest if required, after privacy review.
- Local-only test/0.6.0-post-release-field-validation has 12 head files containing absolute profile-path patterns, including logs and checkpoints. Do not publish an archive tag or import raw evidence until sanitization and report-integrity implications are reviewed.
- Local-only test/0.6.0-field-validation has one profile-pattern test fixture file. Local-only RC1 campaign head has no matching profile path patterns, but this bounded check does not audit all historical blobs or other secrets.
- Head-only privacy checks do not qualify an archive tag: tags publish ancestor history too. Keep local-only historical worktrees until a safe tracked subset or fully reviewed archival snapshot is preserved.
