# Rule-pack security boundaries and review

## Data and execution boundary

Schema 1.0 packs are bounded TOML data. The loader rejects unknown keys and unsupported schema versions, applies strict UTF-8 parsing, unique identifiers, path validation, and explicit count and string bounds. The evaluator has a closed expression set and never calls pack-defined Python, shell, regex, or file-read logic. Fact paths select files FUSE already discovered and decoded. Packs are opt-in and unavailable for firmware-image and SBOM scans.

Missing, duplicate, conflicting, malformed, unsupported, and incomplete configuration evidence remains UNKNOWN or absent. Composite rules join facts only within one file. Reaching evaluation limits produces partial rule-pack coverage. The report includes source and rule hashes and provenance, but a hash is not publisher authentication. External pack publisher and maturity claims remain unverified, and effective maturity is EXPERIMENTAL.

Limits and output boundaries are documented in [the rule-pack guide](../../../docs/rule-packs.md). The bundled ESP-IDF pack reads static Kconfig text; it cannot prove selected release-build inclusion, eFuse programming, deployed image state, runtime execution, physical debug access, or network reachability.

## Managed diff review

The first Codex Security working-tree diff scan was `a1e5db55-726e-49b1-8037-72ce975095d0`, against base `08b2004d0ea108299d51bf36f86fa5b6482f4de4`. It reviewed the changed-text inventory and sealed with no reportable findings.

Two candidates were validated:

1. Unknown TOML keys containing terminal control characters were considered a terminal-injection candidate. The CLI uses the existing safe terminal escaping path. The focused `safe_terminal_text` test passed. The candidate was suppressed, not reported as a vulnerability.
2. Repeatable `--rule-pack` selection checks the pack-count ceiling before loading pack data only after the original implementation had parsed the list. The existing caller is a local, same-principal CLI/library interface with no untrusted service wrapper, so this was not an externally reachable denial of service. The candidate was classified not applicable to the current deployment model. This branch moves the eight-pack check before opening or parsing any selected pack.

Additional integration review found three issues outside those scan candidates:

- A pack finding was added to the report twice. Regression tests now assert exact finding counts and agreement with analyzer coverage.
- An external pack reusing a bundled pack ID could select bundled fixtures implicitly. Fixture selection now requires `source_kind == "fuse-bundled"`; external packs need an explicit fixture directory.
- Public loader calls accepted caller-supplied `source_kind` metadata. Public byte and file loaders now always mark supplied data `external-local`; only the fixed catalog path marks package resources bundled.

The platform remains a local CLI and library. There is no remote pack registry, multi-tenant service, signature verifier, or lower-privilege service wrapper in this repository. This review does not claim operating-system sandboxing or device-level validation.

Subsequent parser review found a separate low-impact output-forgery case: a quoted TOML key can encode a newline, and the terminal sanitizer preserves newlines. The pack loader and fixture validator now render unknown key names with escaped ASCII quoting. Regression tests exercise both CLI paths and assert that a decoded newline is not emitted to stderr. This is bounded terminal/log output spoofing, not code execution; the final diff review covers the fix.

## Final diff scan

The post-hardening Codex Security diff scan result is recorded in [security-review.md](security-review.md). It covers the final implementation snapshot used for the campaign branch.
