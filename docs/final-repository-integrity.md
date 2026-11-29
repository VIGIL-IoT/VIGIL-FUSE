# Final repository integrity pass

Baseline main: `8b090cc66a68df00e44356af5e966007927a534c`.

The [branch parity ledger](../migration/final-branch-cleanup.json) records all 23 historical development branches, their exact tips, patch comparison, semantic disposition, and current implementation/test evidence. Every branch is absorbed, superseded by stronger main, or generated-only. The pre-cleanup Git bundle retains all original refs and complete history outside the repository. Release tags and releases remain intact.

## Connected capabilities

The full canonical test suite exercises the deterministic scanner, schema 1.15 and historical 1.13/1.14 compatibility, bounded inventory and identity, separate finding status fields, CLI and PDF artwork, GUI backend and entry point, Action contract, and agent skill. Existing deep-evidence commands connect evidence graphs, semantic paths, attack paths, cross-layer evidence, dependency reachability, runtime observations, and binary/rootfs evidence. Optional Ghidra, Clang and defensive tool adapters preserve unavailable/partial/failed states. Native AST, SQL, Dockerfile, credential-context and path/output-hardening regressions remain covered.

Reasoning protocol checks use deterministic mock providers. Canonical findings remain immutable, review artifacts remain separate, evidence requests are allowlisted and budgeted, secrets are redacted, and repository tools enforce read-only path boundaries. The coverage registry, FP/FN corpora, gap/maturity evaluation, pinned repository cohorts, snapshot comparison and human adjudication remain connected through the existing evaluation scripts and tests. Real model performance and unavailable physical/tool integrations are not established by these tests.

## Restored README graph

The [language graph](../assets/generated/language-composition.svg) and [inventory](../assets/generated/language-composition.json) are tracked on main. The pinned Linguist container measures the source tree, excluding exactly these two outputs. A source-content fingerprint prevents commit-ID and timestamp churn. CI compares regenerated content with the tracked files and fails on drift without committing anything. A container regression checks output self-exclusion and same-size source changes. See the [methodology](language-composition.md).

The former `generated-metrics` branch is historical generated output only and has no operational consumer. README assets and documentation references use main-relative paths or stable public service/release URLs.
