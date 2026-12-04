# VIGIL-FUSE 0.7 Overnight Rule Platform Campaign

**Campaign status:** CONTINUE_EVIDENCE_BUILDING
**Report date:** 2026-12-03

## Baseline

- Canonical repository: [VIGIL-IoT/VIGIL-FUSE](https://github.com/VIGIL-IoT/VIGIL-FUSE)
- Base `main` SHA: `08b2004d0ea108299d51bf36f86fa5b6482f4de4`
- Stable release: `v0.6.0` remains unchanged. No release, tag, or package was published.
- The preceding parser, MATLAB, and evidence work was closed or deferred before this feature branch. Main CI and CodeQL were green at the inspected base. No inherited main regression was found.
- The remote `main` branch remains protected. This campaign did not merge or rewrite history.

## Rule Pack Platform

- Rule-pack schema: version 1.0, strict bounded TOML. Packs contain data only; no Python, shell, regex, or user-defined execution is supported.
- Limits include 256 KiB per pack, at most 8 packs and 64 rules per pack, bounded strings and selectors, expression depth 8 and at most 64 expression nodes, at most 16 children per expression, and bounded fact, evaluation, finding, and fixture counts.
- CLI: `rules list`, `rules validate`, `rules test`, and repeatable opt-in `scan --rule-pack`.
- External publisher and maturity claims remain unverified. External rules are effectively EXPERIMENTAL. Hashes identify pack bytes but do not authenticate publishers.
- Provenance carries pack and rule IDs, versions, content hashes, source class, maturity basis, observed facts, and evaluation scope into JSON and SARIF reports.

## Rule Testing

- Fixture system covers positive, negative, contextual, malformed, and deterministic outcomes.
- ESP-IDF pack: 8 of 8 rules tested, 100% synthetic fixture coverage, 2 positive cases, 1 negative case, 1 contextual case, and 1 malformed case. All five passed.
- Synthetic coverage is not a real-world accuracy measure. Rules without evidence-backed validation must remain immature.

## FACT and Composite Engine

- Six deterministic ESP-IDF facts and two same-file composite rules are implemented.
- Supported operators: `all_of`, `any_of`, `none_of`, `not`, and `count_at_least`.
- Truth values are TRUE, FALSE, and UNKNOWN. Missing, duplicate, conflicting, malformed, incomplete, or unsupported configuration evidence does not become a negative fact.
- Facts retain source file, line, parser, input hash, configuration source, applicability, and rule provenance. Composite findings record required and observed facts, unknown facts, scope, and resolution.
- Only `same_file` composite scope is enabled. Component, project, and same-build joins remain deferred until reliable identity evidence is available.

## Embedded Security

- Ecosystem: ESP-IDF. The pack contains six fact rules and two composite configuration candidates.
- The selected rules cover Secure Boot configuration, flash-encryption configuration and development mode, JTAG allowance, and two TLS configuration options. TLS options are recorded as facts only.
- Authoritative Espressif Kconfig, Secure Boot, flash-encryption, ESP-TLS, and security enablement documentation was used. See [embedded rule evidence](embedded-rule-evidence.md).
- OTA signatures, anti-rollback, NVS encryption, secure storage, UART and panic behavior, provisioning, and additional ecosystem rules remain deferred where applicability or deployment semantics were not established.
- Static configuration does not prove deployed firmware, eFuse state, physical debug access, runtime behavior, or network reachability.

## Historical Ground Truth

- Three public Espressif advisory pairs were reviewed with passive source-only scans.
- Accepted scored pairs: 0. Abstentions: 3. TP, TN, FP, and FN are null. Metrics were not computed because FUSE has no applicable C memory-safety detectors for these cases.
- No vulnerable project was built or executed. Details and source hashes are in [historical ground truth](historical-ground-truth.json).

## Build Applicability

- Facts distinguish project configuration from selected build configuration, and generated configuration inputs retain their source label.
- The pack does not claim project or component inclusion, runtime execution, or external reachability from static Kconfig. A richer build-inclusion status model and cross-component joins remain deferred.

## Security Review

- Final Codex Security branch-diff scan: `7283cf22-9d92-45a9-8219-4810f38fc41e`, covering the 70-file implementation snapshot `0734792649ea7bb7dd3c19c67cd6378cacbe439b` against base `08b2004d0ea108299d51bf36f86fa5b6482f4de4`.
- Reportable findings: 0. Deferred candidates: 0. All 70 changed-file review items were closed. The scan and limitations are recorded in [security review](security-review.md).
- Earlier implementation review found and fixed duplicate finding insertion, external pack fixture selection through a reused bundled ID, caller-supplied source-kind metadata, terminal newline spoofing from TOML keys, and inaccurate selected-rule coverage under timeouts. Regression tests cover the fixes.
- The review is static. It does not establish sandbox isolation or device-level behavior. External packs run as local data under the invoking user's permissions.

## Determinism and Performance

- Four identical synthetic scans and three pairwise comparisons produced identical normalized JSON and SARIF outputs, with zero semantic mismatches. Reverse file creation order and pack load order were checked.
- Microbenchmarks measure only a fixed 260-byte synthetic configuration on Windows with Python 3.14.7. Median times: pack loading and semantic validation 1.87 ms, schema validation 2.23 ms, full fact and composite evaluation 123.43 microseconds, and direct composite evaluation 5.39 microseconds.
- These are synthetic microbenchmarks, not repository-scale throughput, field performance, memory limits, or accuracy results. See [determinism](determinism.json) and [performance](performance.json).

## Quality

- Full suite: 1204 passed, 14 skipped, 302 subtests passed. The successful run set `PYTHONPATH=src` and `GIT_CONFIG_COUNT=0` to isolate the test process from Codex-injected Git configuration.
- Ruff: passed. Format check: 495 files already formatted. Mypy: 162 source files, no issues. Documentation validator: 179 Markdown files passed.
- Security coverage registry: 76 cases, 58 passed, 1 explicitly unsupported. Synthetic rule benchmark: 40 cases across 14 native rules; synthetic only. Reasoning protocol checks: 9 of 9 passed; no model performance was measured.
- Wheel and sdist built at version `0.6.0`. Twine validation passed. A fresh isolated install passed `pip check`, package-resource and CLI checks, built-in pack validation and fixtures, and the full installed-package test suite.
- The language-composition inventory was refreshed for the rule-platform files. Its final clean-clone generator check is recorded after the campaign report and inventory update are committed.
- Whole-repository self-scan processed 1019 files and returned 41 candidates: 39 under tests, 1 in a benchmark script, and 1 medium source candidate. The source-only run isolated the source candidate to `reasoning/context.py:434`, where `secret_location` names a redacted report path. This is a false positive, not a credential. Parser and RTL coverage remained partial on the whole-repository run because controlled malformed inputs were unparseable and Verible was unavailable; those results are not called a clean scan.
- An opt-in ESP-IDF self-scan evaluated 30 fact-rule/file selections and 10 composites, recorded 14 facts, and emitted 3 expected synthetic fixture findings. The rule-pack analyzer itself completed; unrelated native and RTL analyzers made the overall scan partial.
- The repository-path audit passed on a clean GitHub clone of the feature branch: 1725 tracked files and fetched branch history. A clone made directly from the shared local object database had 28 extra object candidates while no tracked-file candidate was reported; this local-only discrepancy was not used to rewrite history.

## Pull Request

- Draft PR: [#55](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/55), base `main`, branch `codex/rule-pack-platform`.
- Merge status: pending. The branch was not merged. Review and all protected checks are required.
- At report preparation, Linux and Windows tests, wheel jobs, quality and coverage, CodeQL, dependency audit, and Ghidra integration had passed. Three macOS jobs were still queued or running. The final report records the status for the protected checks before handoff; PR state must be rechecked on the latest head.

## Tool Utilization

- Luna Max: no main-session model selection control was exposed. The Codex Security tool reported its scan runtime as `gpt-6-luna`; Luna Max is not claimed as active.
- GitHub: refreshed canonical state, pushed the feature branch, created draft PR #55, and monitored checks.
- Codex Security: completed the branch-diff review and sealed the no-reportable-findings result above.
- Superpowers: engineering, debugging, and verification workflows were used during the campaign; no additional agents were spawned during this continuation.
- Context7: unavailable and skipped as directed. Official Espressif documentation was used instead.
- Daybreak: access check returned `not_granted`; no Blue or Red Trusted Access is claimed.

## 0.7 Status

**CONTINUE_EVIDENCE_BUILDING**

The declarative platform and one carefully scoped ESP-IDF pack are ready for maintainer review. Historical accuracy, broader applicability, and hardware evidence are not complete.

## Next Five Priorities

1. Add generated-build and component-inclusion evidence with explicit confidence and coverage states.
2. Expand ESP-IDF rules only from verified release-specific semantics and fixtures.
3. Implement and validate applicable C and C++ memory-safety detectors before retrying the abstained advisory pairs.
4. Measure throughput and resource bounds on a representative repository cohort.
5. Complete PR #55 review and protected checks, merge only through normal branch protection, then plan device and provisioning validation.
