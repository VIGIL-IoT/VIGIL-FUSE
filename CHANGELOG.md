# Changelog

## Unreleased

## 0.7.0 - 2026-12-16

### Release

- Promote the qualified 0.7 line, including build and context evidence, bounded RTL and SystemVerilog analysis, and optional formal validation.
- Separate passive producer evidence, authorized active validation, and experimental model review. Expand doctor readiness and report coverage and provenance.
- Preserve the bounded field adjudication and its limitations. Independent RC2 feedback is deferred to post-stable observation by maintainer policy.

See [stable release notes](docs/releases/0.7.0.md) for scope and limitations.

## 0.7.0-rc2 - 2026-12-13

### Fixed

- Require the exact verified SSLyze 7.0.1 image digest before authorized TLS validation can run.
- Keep Ghidra Java readiness at `NOT_PROBED` until the requirement has actually been checked.
- Start the ANTLR per-file parse budget after generated parser initialization while retaining the scan-wide deadline.
- Keep generated controlled-evaluation JSON line endings stable on Windows.

This refreshed candidate follows pre-release qualification of the unpublished RC1 snapshot. It does not represent public RC1 user feedback.

## 0.7.0-rc1 - 2026-12-12

### Added

- Added separate `authorize-target` and `validate` commands for inert planning and explicitly authorized TLS protocol observations with a digest-pinned local SSLyze container.
- Added versioned active-validation artifacts and evidence-graph import that preserve canonical findings and mark cross-layer correlation unresolved.
- Added support-matrix execution classes and documented active-validation boundaries, output, and unverified live status.

### Changed

- Normalized CLI status labels to uppercase for consistency (AVAILABLE, UNAVAILABLE, NOT INSTALLED, VERSION UNAVAILABLE, etc.)
- Consolidated branding constants to a shared `branding.py` module for single-source version and core branding strings
- Updated PDF report to use shared branding constants, ensuring consistency with CLI output
- Improved zero-finding language to distinguish between analyzer failures and profile omissions
- Added human-readable explanations for analyzer statuses in CLI and report outputs
- Reduced CLI discovery preview spam by limiting displayed files and summarizing filtered file counts
- Changed "Finding candidates" to "Findings" in PDF scan summary table for clearer terminology
- Improved setup command help text with detailed descriptions of each mode
- Added usage examples to scan and doctor command help text
- Unified zero-finding semantics across text, PDF, and interactive findings views; bounded PDF analyzer details and improved long-content page breaks
- Expanded `doctor` readiness reporting to separate Docker CLI, local daemon context and status, selected local images, Ghidra, Java compatibility, adapter availability, and live validation; remote Docker contexts are skipped
- Regenerated the site support matrix from the canonical matrix and added a parity regression
- Documented native FUSE analysis, passive producer evidence, non-authoritative AI assessment, and authorized active validation as separate stages

### Fixed

- Fixed contradictory doctor status output for Clang analyzer by normalizing status labels
- Separated analyzer failure from zero findings to prevent false alarms when profiles intentionally exclude analyzers
- Removed duplicate branding strings across multiple files (attribution.py, cli.py, reporting.py, gui/backend.py, sarif.py)

## 0.5.0 - 2026-11-28

### Added

- Consolidated the standalone FUSE competition work into canonical VIGIL-FUSE, including the interactive CLI, desktop GUI, GitHub Action, research workflows, embedded and cyber-physical evidence, applicability analysis, optional PowerShell setup, and the Go/Kubernetes identity-probe foundation.
- Added bounded local Semgrep, existing CodeQL database, Trivy configuration, Trivy secret, explicit container-image, and SBOM inventory adapters with provenance and explicit partial, unavailable, and failure states.
- Added hardware BOM advisory matching, silicon revision context, SPARTA analyst mappings, and external-memory exposure candidates without claiming physical reachability.
- Added canonical report schema 1.15 with bounded project inventory and explicit completeness while retaining 1.13 and 1.14 historical report support.
- Added exhaustive path and feature accounting at [docs/standalone-fuse-final-migration.md](docs/standalone-fuse-final-migration.md), with the machine-readable [parity ledger](migration/full-parity-ledger.json).

### Changed

- Updated installation and usage guidance for the canonical 0.5.0 release. Donor release notes remain historical and do not substitute for canonical VIGIL releases.

### Fixed

- Configured isolated rule-worker pipes for UTF-8 so legacy-encoded source text with non-ASCII control bytes does not fail Python AST checks on Windows.

### Excluded

- The intentionally vulnerable demo application remains outside canonical production main per the user's clarification.

The original standalone release history is preserved in [docs/archive/competition/CHANGELOG.md](docs/archive/competition/CHANGELOG.md).

## 0.4.0 - 2026-11-15

### Security analysis

- Ghidra security-candidate traversal is independently bounded from general binary inventory exports. Reports distinguish inventory completeness from security-rule evaluation completeness.
- Added controlled late-position endpoint regressions after more than 1,500 ordinary strings, with secure HTTPS and MQTTS negative controls and incomplete-coverage reporting at the rule traversal limit.
- Reran pinned ESP-IDF examples for ESP32, ESP32-S3, and ESP32-C6. Inventory remained partial while independent security traversal completed without findings. The rebuilt ELF hashes differ from the immutable November 14 artifacts. See the [separate comparison](reports/evaluation/2026-11-15/binary-detection/README.md).

### Project and release

- PlatformIO context resolves shared sections and ordered multiple parents, handles multiline default environments and inline comments, and reports unresolved interpolation as partial within bounded file, byte, include-depth, and inheritance limits.
- Completed cross-platform release acceptance on Windows, Linux, and macOS through local checks and the hosted CI matrix.
- Froze initial feature development and moved the project to maintenance after the 0.4.0 release.
- Updated ownership attribution to Shantanu and adopted the custom VIGIL-FUSE Restricted Use License, version 1.2. Earlier public MIT grants remain historically valid for copies distributed under those terms.

## 0.3.0 - 2026-11-12

### Changed

- `FUSE001` also reports a non-placeholder literal compared with a password-like input, with positive, secure, placeholder, and prompt-name regression fixtures.
- `FUSE001` filters TinySRP's `DEFAULT_PASSWD` database filename in `tinysrp/t_pwd.h`, while retaining detection of ordinary literals in the same macro.
- `FUSE003` ignores bypass calls in literal inactive C preprocessor branches while retaining findings in unresolved symbolic branches.
- `FUSE001` ignores credential-named filename and reserved-marker constants, including camelCase names, while continuing to report credential-like default literals.
- Separate repository-scan summaries distinguish detected PlatformIO environments from selected environments, and generated plots now describe the metric they display.
- Revised the VIGIL-FUSE Restricted Use License to version 1.1 and added a narrow permission for unmodified official package distributions through PyPI and compatible mirrors. Ownership, legal review, and PyPI policy eligibility remain unresolved.

### Added

- Optional Ghidra 12.2 Headless analysis for one selected ELF, PE, Mach-O, or explicitly mapped raw binary, with bounded FUSE-owned evidence export, schema validation, candidate endpoint cross-reference findings, and an isolated pinned integration workflow.
- A self-contained FUSE-themed Ghidra pipeline figure, integration and attribution guidance, and a controlled local benchmark record with explicit timing and memory measurement limits.
- Added architecture fitness checks for acyclic module dependencies, rule and reporter boundaries, and a paired end-to-end ESP-IDF CLI scan spanning source findings, generated build context, hardware inventory, KiCad netlist parsing, BOM export, and schema-validated reports.
- Added `FUSE-GHA-004` for a bounded allowlist of untrusted GitHub event expressions directly interpolated into step run scripts, with environment-variable and action-input controls.
- Added `FUSE-GHA-003` for an exact `pull_request_target` trigger combined with `actions/checkout` of the pull request head SHA or ref. It is a review candidate and does not claim that later steps execute the checked-out code.
- Deterministic synthetic scan-performance harness with a versioned JSON report schema and a clearly scoped local baseline. The benchmark is descriptive and has no timing gate.
- Pinned repository scans now capture sampled process-tree RSS for each measured run in report schema 1.1, with the sampling interval and completeness recorded separately from scan findings.
- CI renders Markdown Mermaid diagrams with a pinned renderer container and validates the generated SVG files.
- Added a manual Ubuntu and Windows workflow that builds upstream Binwalk v3.1.0 from a pinned commit and checks the FUSE adapter with positive and clean controls. Its Rust build does not promote upstream warnings to errors.
- Verified the Binwalk v3.1.0 adapter workflow on Ubuntu and native Windows: the synthetic gzip positive was identified, the clean control stayed clear, and neither run created extraction output.
- Repeated the pinned four-repository performance cohort across Ubuntu, Windows, and macOS, archived schema-validated reports, and documented same-day timing variability without setting a performance threshold.
- Optional analyzer timeouts and output-limit handling now attempt to terminate the analyzer and its child processes, with regression coverage for both paths.

## 0.2.0 - 2026-10-26

### Changed

- All seven native rules now report rule version `1.1.0`.
- Shared source handling removes line, block, HTML, and configuration comments before rules inspect code.
- `FUSE001` ignores localization paths, UI prompt labels, path and characteristic constants, computed string expressions, placeholders, and recognized test-only source while continuing to scan `.env.test` files.
- `FUSE002` ignores private-key markers in comments and recognized test-only paths.
- `FUSE003` checks code rather than comments or string literals and ignores recognized test-only paths.
- `FUSE004` requires endpoint-specific assignment context or a recognized network call, and ignores comments, test-only source, loopback hosts, and obvious template hosts.
- `FUSE005` requires broker or endpoint context and ignores comments, test-only source, loopback brokers, and obvious template hosts.
- `FUSE006` and `FUSE007` only inspect Kconfig-style filenames and ignore comments and test-only paths.
- The generic profile now scans Berry `.be` scripts used by embedded projects.
- The repository scan reports, aggregate plots, and landing page data are refreshed from the same eight pinned repository snapshots.

### Limits

- These filters reduce known noise but can exclude relevant indicators in localization, test, or nonstandard configuration paths.
- The scanners use lightweight source handling, not language-aware parsing or build-configuration resolution.
- Repository scan signals are not confirmed vulnerabilities and were not validated on hardware.
