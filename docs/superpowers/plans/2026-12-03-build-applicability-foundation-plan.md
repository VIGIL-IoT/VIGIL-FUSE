# Build Applicability Foundation Implementation Plan

**Design:** `docs/superpowers/specs/2026-12-03-build-applicability-foundation-design.md`

**Milestone:** Passive source membership and applicability propagation, with no target builds or native vulnerability detector additions.

## 1. Add failing coverage for bounded translation-unit evidence

- Extend compilation database tests for relative path bases, absolute in-target paths, external paths, duplicate translation units, source-list truncation, malformed entries, duplicate JSON keys, oversized fields, and malicious command/argument content.
- Assert that only target-relative source paths are serialized and commands remain absent from reports.
- Assert selection provenance distinguishes explicit input from conventional discovery.
- Run the focused tests and confirm they fail for the missing behavior.

## 2. Implement compilation database context membership

- Add a small immutable model for a translation-unit path and command-entry count.
- Extend `CompilationDatabaseInventory` with deterministic context identity, selection source, source membership, omitted count, and completeness.
- Resolve path identity lexically using the Clang database path bases. Do not expand user-home markers, resolve source symlinks, inspect source existence, or open source paths.
- Reject duplicate JSON object keys. Enforce per-entry path/string, argument count/length, and emitted source count limits while preserving existing byte and entry limits.
- Preflight JSON structural-token and nesting limits before materializing decoded objects. Keep filesystem case semantics unknown, preserve exact path spelling, abstain on case-only aliases, and leave membership incomplete when the project-root prefix matches only after case folding.
- Reject ambiguous Windows drive-relative paths instead of resolving them against an implicit per-drive working directory.
- Keep command/argument text out of serialized output. Positive membership remains explicit even if unrelated database records are partial; a negative result requires complete membership.

## 3. Make PlatformIO selection explicit

- Add selection provenance to the PlatformIO inventory and serialized report.
- Preserve explicit and declared-default selections; infer selection only for a single declared environment.
- When multiple environments have neither explicit nor declared-default selection, expose them as available and report `ambiguous` with no selected environments.
- Update CLI plan output and existing environment-selection tests.

## 4. Version and serialize the FUSE report additions

- Copy the current canonical report schema to 1.18, then add only the new context, membership, and selection fields.
- Update canonical report version plumbing and readers that accept the latest version. Preserve all historical schemas unchanged.
- Serialize the context inventory consistently from scan reports and CLI plans.
- Add schema tests for complete, partial, ambiguous, and absent metadata.

## 5. Add source-level applicability evidence

- Extend applicability analysis to compare safe relative finding paths with the bounded translation-unit list.
- Emit a separate build-inclusion assessment with context identity, state, input digest, matching source identity, and limitations.
- Use `CONFIRMED_INCLUDED` only for exact entries, `NOT_OBSERVED_IN_COMPILE_DATABASE` only when membership is complete, and `UNKNOWN` otherwise. Keep dependency `BUILD_INCLUDED` unknown absent component mapping.
- Keep `Finding.applicability`, severity, policy decisions, and finding count unchanged.
- Version the applicability artifact schema to 1.1 and add compatibility tests.

## 6. Document boundaries and validation

- Update `docs/embedded-applicability.md` with the new source-level semantics and explicit component/header/runtime limitations.
- Run focused tests first, then the full test suite, coverage threshold, Ruff check and format check, mypy, docs/schema validation, rule benchmark, security coverage, and self-scan where available.
- Inspect `git diff --check`, final status, and every changed path. Do not build third-party targets or execute compilation database commands.
- Keep the work on `codex/build-applicability-foundation`; leave it uncommitted unless repository policy or the user's instructions authorize a commit. Do not publish or tag.

## Review boundaries

- Security review must inspect compilation metadata parsing, lexical path normalization, output path privacy, completeness handling, and source joins.
- A C/C++ code review must confirm inclusion evidence does not mutate findings or turn API observations into vulnerability claims.
- If the repository security integration is unavailable, record that limitation and retain local security-focused tests and review.
