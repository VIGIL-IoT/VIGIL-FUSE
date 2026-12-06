# ADR-0008: FUSE-owned evidence producer federation

- **Status:** Proposed; review and merge gates remain open
- **Date:** 2026-12-04
- **Scope:** Experimental architecture branch based on `origin/main` at `4afc396`

## Context

FUSE has several useful optional analyzers, each with its own CLI, output format, and coverage semantics. Individual adapters can create inconsistent report boundaries and duplicated scans. An external scanner can also be mistaken for the final vulnerability authority, while missing or partial production can be mistaken for a clean result.

FUSE's differentiating evidence includes source and build applicability, firmware and binary identity, hardware context, coverage, provenance, and explicit unknowns. Reimplementing mature analyzers duplicates their semantics. Running every analyzer on every target adds cost and overlap without establishing independent truth.

## Decision

1. Keep one FUSE-owned producer contract with capabilities, route records, run records, bounded normalized finding and artifact references, coverage, limitations, sandbox metadata, and provenance.
2. Keep FUSE authoritative for normalized finding interpretation, applicability, correlation, policy, coverage, and unknown states. Analyzer severity and verdict remain producer data.
3. Route capabilities through explicit profiles. `standard`, `deep-source`, `binary`, `firmware`, `deep-firmware`, `history`, and `full` select eligible existing adapters during a normal scan; `scan --plan` records the plan without execution. `full` is target-aware and never blindly runs every installed tool.
4. Prefer Joern for deep semantic-flow evidence, Semgrep CE for local source rules, Trivy for active configuration/secret/local-image/SCA capabilities, Ghidra for binary semantics, EMBA for deep firmware when a bounded runner exists, and Gitleaks for Git history. Keep Binwalk for signatures, Syft/OSV as fallback or explicit corroboration, CodeQL for existing semantic workflows/imports, and LIEF for structural metadata.
5. Preserve unavailable, unsupported, failed, timeout, blocked, skipped, and partial states. Missing evidence never becomes clean. Conflicting producer observations stay separate and are not majority-voted.
6. Do not add a mandatory analyzer dependency. Do not install tools or pull images during package installation, planning, or scans. Use user-managed tools and local digest-pinned images where an existing adapter supports Docker.
7. Treat all analyzer output as hostile. Reuse bounded adapters, validate normalized records before graph import, bind producer references to FUSE findings by exact ID/fingerprint/rule/path/line, and never open report artifact paths during graph import.
8. Keep third-party source, rules, databases, and images outside the FUSE distribution. Record upstream repository and license metadata. Repository license metadata does not replace review of databases, rules, binaries, or product terms.

## Consequences and trade-offs

The contract creates a stable boundary for provenance, coverage, and future cross-layer correlation without embedding tool-specific finding models throughout core code. Existing per-tool flags and adapters remain compatible while migration proceeds. Route metadata can report a plan before an analyzer is available.

The initial contract does not implement live Joern or EMBA execution or campaign-specific performance measurement. Trivy filesystem SCA uses an explicit local cache in read-only, no-network Docker execution; database freshness and live Trivy output remain unvalidated. Ghidra and Gitleaks route mappings also need controlled live validation. Host execution remains less isolated than Docker. Profiles can identify capabilities that remain unavailable; reports must show the reason and preserve unknown coverage. Report and graph schema changes require historical compatibility.

## Validation requirements

Before federation readiness, add regression coverage for malformed and oversized output, duplicate records, traversal paths, control characters, failure states, timeouts, incomplete coverage, redaction, artifact identity, determinism, and sandbox claims. Perform controlled live runs only for tools already supplied in a safe, pinned setup. Perform separate hunter and verifier reviews, hosted checks, and representative routing evaluations. Synthetic graph tests do not establish detector accuracy.

## Extension process

Add a producer only for a capability not already covered adequately. Record its official interface and license, version and tool digest, target kinds, cost, execution/network/sandbox behavior, coverage bounds, fallback role, fixture cases, and migration impact. Validate one capability before promoting it into a default profile. Preserve disagreement and unknowns where evidence cannot establish applicability or runtime behavior.
