# FUSE development roadmap

FUSE is the inspection and evidence-orchestration tool in the [VIGIL-IoT suite](https://github.com/VIGIL-IoT), and a [VIGIL](https://github.com/VIGIL-IoT) Project. This roadmap follows the [research-backed universal-tool strategy](research/universal-fuse-tool-strategy.md). “Universal” means multiple input types with clear coverage and profile boundaries, not an unsupported claim to analyze every device equally.

## 0. Trusted CLI foundation - implemented baseline

- CLI-first install and scan flow with a terminal illustration, text/JSON/SARIF output, a sibling default report directory, `doctor`, and non-executing `scan --plan`.
- Common finding format with severity kept separate from confidence.
- Seven explicit static rules with redacted evidence, including two ESP-IDF boot-integrity configuration checks.
- Presence-only hardware artifact inventory in JSON and text reports, separate from security findings.
- Vulnerable and secure fixtures plus automated tests for each rule.
- Automated architecture contracts and a paired CLI integration fixture cover the current ESP-IDF source, generated-config, hardware inventory, netlist, BOM, and report path. These checks prove the selected software path only, not physical board behavior or field accuracy.
- Clear source/configuration file limits and no runtime-validation claim.

## 1. Contracts and source-project profiles - implemented baseline

- Current JSON schema is 1.19; retain schemas 1.1 through 1.18 for existing reports. Current reports include bounded identity, separate classifications, explicit inventory completeness, canonical attribution, optional evidence graphs, bounded per-analyzer parser coverage, deterministic facts, rule-pack provenance, passive translation-unit membership, and bounded producer routes/runs with coverage and provenance.
- Add `--output-dir`, TOML configuration/path filters, explicit profiles such as generic source, ESP-IDF, Zephyr, and embedded Linux, and default output reports. Profiles extend file discovery; FUSE006 and FUSE007 are the first platform-specific rules, with broader platform rule families still future work.
- Use parser-aware language rules where syntax or data flow matters; retain FUSE-native IoT configuration checks.
- SARIF 2.1.0 export includes source-root URI bases; parser-aware source checks remain future work.

## 1.1 Selected build context adapters - experimental

- `--build-dir` reads known generated ESP-IDF and Zephyr files from an explicitly selected directory inside the scan target. FUSE does not invoke `idf.py`, CMake, west, project scripts, or dependency resolution.
- ESP-IDF `sdkconfig.h` metadata and the selected `sdkconfig` are recorded, and the existing boot-validation rules inspect the selected generated settings. Result applicability stays `candidate` because a selected build is not proof of deployment.
- Zephyr `.config` or generated `autoconf.h` metadata is recorded when present. `--zephyr-hardening-report` imports the selected build's Zephyr `HARDENCONFIG_JSON` output, preserving the upstream profile, rationale, current value, recommendation, and pass/fail/applicability counts.
- The adapters are experimental, bounded to 4 MiB per context file, and report missing or unreadable generated configuration as partial. Imported hardening output must be inside the selected build directory; FUSE does not invoke `west`, CMake, or project scripts.
- ESP-IDF `dependencies.lock` inventory is implemented behind the optional `esp-idf` extra. It records resolved component metadata, preserves lock and manifest hashes, and leaves manifest freshness unverified.
- `scan --plan` reports recognized ESP-IDF/Zephyr project hints and a bounded preview of selected paths, unsupported file types, and hardware filenames. JSON/text reports retain unsupported type counts and mark the inventory incomplete when discovery hits a budget.
- PlatformIO context follows a bounded `extra_configs` include graph and records declared environments, default selections, allow-listed board metadata, `src_dir`, `build_src_filter`, and config digests without running PlatformIO. A supplied or root `compile_commands.json` is indexed for translation units and compiler families. Commands remain data and are never invoked. The optional native Clang LibTooling stage emits bounded, validated semantic observations and one exact direct `gets` CWE-242 candidate; it remains experimental and has no general data-flow analysis.
- Firmware-like files in common build-output directories are inventoried by path, extension, and size only. They are not verified as firmware and are not passed to Binwalk unless separately selected.
- The GitHub Actions analyzer reports exact workflow-level and job-level `permissions: write-all` scalars, counts recognized non-SHA action references, creates findings for obvious floating branches, flags an exact `pull_request_target` plus `actions/checkout` pull request head-ref pattern, and detects a limited allowlist of untrusted context expressions directly interpolated in step run scripts. It does not parse general expression taint, permission inheritance, shell semantics, sanitization, or whether checked-out code executes.
- A selected or uniquely detected KiCad XML netlist can produce informational debug-interface connectivity candidates. It does not establish PCB routing or physical exposure.
- Explicit CSV/TSV hardware BOM import produces normalized component inventory and a CycloneDX 1.6 hardware BOM artifact. The default filename inventory remains content-blind.
- CycloneDX VEX 1.5/1.6 can annotate dependency findings after exact product PURL, component PURL, and advisory matches. Imported review context never removes or downgrades a FUSE finding. VEX signature verification remains future work.
- An explicit in-toto SLSA statement can be compared with a firmware image SHA-256. A digest match is reported separately from signature, builder trust, and build-policy verification, which FUSE does not perform.
- Implemented: record the selected ESP-IDF `sdkconfig`, the observed `SDKCONFIG_DEFAULTS` order, target-specific default candidates, hashes, and missing or unreadable inputs in the report. Conventional defaults remain candidates when no selected build confirms them. Synthetic tests cover `esp32s3` and `esp32c6` default resolution. The pinned [ESP-IDF generated-build matrix](experiments/esp-idf-generated-build-matrix-2026-10-31.md) now builds the upstream example for `esp32`, `esp32s3`, and `esp32c6` on v5.3.6, v5.5.6, and v6.1, then verifies FUSE's selected context. It does not test physical boards or runtime behavior. Zephyr hardening import remains experimental and requires the project's own JSON output.

## 1.2 Evidence producer federation - experimental

- Added one bounded FUSE-owned producer contract and profile-to-adapter execution for supported existing integrations. `scan --plan` stays plan-only; a normal opt-in profile scan records each selected route and its matching run.
- Current JSON is schema 1.19 and the evidence graph is schema 1.1 with 1.0 import compatibility. Normalized producer references link to FUSE findings; synthetic tests also join producer evidence to build inclusion and hardware topology.
- Trivy filesystem SCA is mapped to independent inventory and advisory routes, requires a supplied local cache, and runs offline with the cache mounted read-only. Parser and route fixtures pass in the pinned sandbox; no live Trivy image or database was available. This remains experimental: controlled producer validation, reviews, hosted checks, and representative routing/performance evaluation remain open. Joern and EMBA runners remain unimplemented. See the [federation guide](evidence-producer-federation.md) and [ADR-0008](decisions/ADR-0008-evidence-producer-federation.md).

## 1.3 Authorized active validation - experimental

- Added a separate `validate` command with inert plan mode and exact-origin, short-lived authorization. Normal `scan` and passive producer profiles do not include active network producers.
- The first active capability is TLS protocol support via the official SSLyze 7.0.1 Docker image pinned by digest. The image must already be local. Execution uses `--pull=never`, bridge networking after authorization, a fixed protocol-only command, resource limits, and a bounded output parser.
- A versioned sidecar binds the source report and finding hashes, target scope, authorization, producer image, coverage, observations, and unresolved correlation. Evidence graph import leaves the canonical finding unchanged.
- Unit fixtures, policy blocks, schema validation, and inert CLI plan checks cover the local contract. No controlled endpoint or Docker execution has been validated live. The capability therefore remains experimental and active federation is partial.
- Nmap, ZAP, Nuclei template workflows, exploit execution, credential attacks, target writes, and physical validation remain planned or unsupported. Metrics for detection and validation must use separate denominators; no accuracy values are claimed.

See the [active validation guide](active-validation.md) and [ADR-0010](decisions/ADR-0010-authorized-active-validation.md).

## 0.3 research-backed foundations - in progress

- Added repository CI on Python 3.11 through 3.14, report-schema validation, wheel and source-distribution builds, and an installed-CLI scan smoke check. The workflow uses read-only repository permissions and SHA-pinned actions.
- The current report contract is schema 1.19. It includes bounded project identity, explicit classifications and inventory completeness, canonical FUSE attribution, bundle report hashes and citation metadata, findings, coverage, build and product context, optional evidence graphs, bounded RTL evidence, parser coverage diagnostics, facts, rule-pack provenance, and bounded translation-unit membership.
- Implemented: opt-in Ghidra 12.2 Headless analysis for one selected ELF, PE, Mach-O, or explicitly mapped raw binary. The separately installed tool produces a bounded evidence artifact, which FUSE validates before normalizing candidate HTTP and MQTT cross-reference findings. Local real-tool evidence covers controlled ELF x86-64, PE x86, and PE x64 samples under JDK 25. The optional Ubuntu integration workflow downloads a SHA-256-pinned upstream release and checks positive and secure controls, report and artifact schemas, redaction, and temporary cleanup. The hosted workflow passed in [run 41523725688](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/41523725688). This is integration evidence for the pinned tool and controlled samples, not field-accuracy or broad firmware-support evidence.
- Implemented: optional analyzer subprocesses remove common credential-named environment variables by default. Exact tool-specific forwarding is opt-in through `FUSE_ANALYZER_ENV_ALLOWLIST`. Each invocation redirects default user, config, cache, data, and temp directories, including Windows home variables, to a short-lived workspace and uses it as the working directory unless an adapter explicitly selects one. Analyzer execution time, captured output, and pipe draining are bounded; timeout and output-limit cleanup uses POSIX process groups or Windows Job Objects, with `taskkill` as a Windows fallback. These defense-in-depth controls do not provide process sandboxing or restrict files, network, memory, or privileges.
- Implemented: `doctor` reports the current OS and architecture alongside Python and optional tools; bounded path and framework previews in `scan --plan`; a shared support matrix; strict no-network OSV mode; shareable target labels; explicit symlink refusal; bounded SBOM detection and matching; a 50 MiB SBOM cap; configurable scan-wide path, directory, source-byte, and time budgets with hard ceilings; and a 512 MiB default firmware cap configurable up to 2 GiB. Also implemented are interruptible per-rule subprocess timeouts with per-rule coverage statuses; conservative rule-owned input prefilters; line-shift-stable SARIF `primaryLocationLineHash` values; bounded analyzer diagnostics; SARIF result truncation accounting; CVSS vector preservation; finding applicability/validation fields; honest incomplete exit statuses; and Binwalk version reporting. Intentional rule-level skips are distinct from partial coverage. A successful signature-only Binwalk run is complete for its documented scope; a truncated saved artifact is partial.
- Implemented `baseline create`, `baseline diff`, `baseline suppress`, and `baseline unsuppress`. Baselines require complete scan reports; diffs retain suppressed counts, mark incomplete scans as exit 2, and do not infer resolved findings when coverage is incomplete. Suppressions are bound to the target label and profile and include a required reason, optional owner, creation time, and optional expiry. Native comparison identity ignores line-number shifts and uses rule, path, category, title, and redacted evidence. A second path-independent identity classifies a file move only when one unmatched old finding and one unmatched current finding agree; ambiguous duplicates remain new and resolved for review. Moves do not carry suppressions to a new path. OSV findings remain path-sensitive.
- Implemented opt-in Git-history scanning with Gitleaks. It scans commits reachable from `HEAD` only when requested, keeps historical exposure separate from working-tree results, never stores raw match or secret fields, and reports shallow history as partial.
- Firmware image size is independently configurable with `--max-firmware-bytes` or `scan.max_firmware_bytes`. Oversized images receive a report and are rejected before hashing or Binwalk analysis.
- The results viewer accepts external links only when they use HTTPS and the exact `github.com` host. The dashboard builder normalizes target labels in the aggregate without rewriting scanner-produced JSON, text, or SARIF reports.
- Implemented a local pinned qualitative corpus of 14 repositories and 15 scopes across ESP-IDF, Zephyr, Arduino, Pico SDK, ESPHome, OpenWrt, Buildroot, and Yocto component repositories. The latest clean-source snapshot at `fe6dfd2` records 18,857 scanned files, 35 raw signals, two skipped files, and per-scope coverage; earlier 78-, 62-, 61-, and 38-signal passes are retained as historical comparisons. This is not a representative accuracy benchmark.
- Implemented in this cycle: add a separate four-project corpus outside the 14-repository tuning set, preserve its initial pinned snapshot, and produce independent JSON/SVG summaries plus manual triage. Fixture-backed refinements now distinguish UI-language names and NMEA parser tokens from credentials, require TLS context for generic `verify=false`, and exclude `Kconfig.net` from netlist inventory. On the same 13,050-file validation corpus, signals fell from 13 to 4 and the hardware filename false positive fell from 1 to 0. This is a regression comparison on observed cases, not a precision or accuracy score. Reports record seven skipped inputs, and holdout results are not mixed into the training dashboard.
- Implemented in this cycle: pin a fresh four-project cohort of MicroPython, MCUboot, FreeRTOS Kernel, and NuttX apps outside both earlier corpora; scan 5,885 files; and produce separate JSON/SVG summaries plus manual triage. The initial seven signals included a prompt-string false positive, three related conditional TLS verification signals, two known test-key files, and one example PPP credential. The prompt false positive guided a narrow FUSE001 refinement; initial and post-change reports remain separate and outside the training dashboard. This cohort is now a regression set, not a blind sample.
- Implemented in this cycle: pin a second independent four-project cohort of Mynewt, Mbed TLS, OpenThread, and ESP-IoT-Solution before the FUSE001 change; scan 8,108 files and retain its reports separately. The pre-change baseline contains 23 raw signals, and two of four scopes are partial. This cohort was not used to select the FUSE001 change and is kept out of the training dashboard.
- Implemented: GitHub private vulnerability reporting is enabled. Repository maintainers still need to monitor incoming reports. Pinned ESP-IDF release and generated-build evidence is recorded in the [matrix experiment](experiments/esp-idf-generated-build-matrix-2026-10-31.md). Remaining: select another independent set before future rule changes use these observed cohorts.
- Implemented: the pinned NIST SARD accepted C CWE-259 API result set now runs as a 76-case FUSE001 catalogue regression. FUSE001 1.9.0 matched 76/76 SARIF target files and emitted 110 findings. The regenerated result records filenames and one-based lines for all 34 additional file observations, whose mixed-path labels do not establish false positives or precision. See the [experiment record](experiments/fuse001-sard-c-catalogue-2026-10-31.md). This does not close independent field-accuracy work.
- Implemented: the public repository has Dependabot alerts and security update PRs, standard secret scanning, and push protection enabled. The pinned Python CodeQL workflow runs `security-extended` on pushes, pull requests, weekly, and manual dispatch. These repository controls had zero current alerts at the last API review; non-provider secret patterns remain disabled.
- Website status: the static site source is archived and deployment is paused. Website availability is not a migration or CI gate.
- Release gate: establish and document the project license and permitted distribution terms before publishing a package or release asset.

## 2. Component inventory and vulnerability matching - first adapters implemented

- Accept project lockfiles/manifests and detect supplied CycloneDX/SPDX inputs; direct SBOM advisory matching is implemented.
- ESP-IDF lock inventory reads a root `dependencies.lock` without running the component manager; a lock entry is not proof of inclusion in a released image.
- Optional Syft and OSV-Scanner subprocess adapters emit CycloneDX, normalize advisory findings, and record tool status/version/artifacts.
- A SHA-256-pinned smoke workflow verified Syft 1.55.0, OSV-Scanner 2.7.0, and Gitleaks 8.30.0 on Linux x86_64, macOS arm64, and Windows x86_64. Positive, clean, no-source, and secret-redaction controls passed. This is adapter integration evidence, not a detector accuracy result; see the [cross-platform experiment](experiments/external-analyzers-cross-platform-2026-10-31.md).
- Optional CycloneDX VEX import annotates exact component and advisory matches. The original finding and threshold behavior remain unchanged.
- Distinguish declared dependencies from components actually present in a firmware filesystem.
- Preserve package identifiers, versions, data source, and matching evidence.

## 3. Firmware intake - identification implemented; extraction deferred

- Explicit firmware mode hashes the image and can run Binwalk signature identification without extraction.
- The pinned Binwalk v3.1.0 adapter workflow passed synthetic gzip, XZ, and CRC-valid U-Boot uImage positives plus clean and invalid-header controls on Ubuntu and Windows; see the [signature matrix experiment](experiments/binwalk-signature-matrix-2026-10-31.md). Hash-pinned Tasmota v16.0.0 and OpenWrt Malta BE `uImage-gzip` artifacts passed their expected gzip and uImage checks on both systems. The same Malta release's SquashFS and ext4 rootfs artifacts produced their expected SquashFS and generic EXT markers. Two official OpenWrt MT7621 images, an initramfs kernel and a SquashFS sysupgrade artifact, also produced their expected uImage and SquashFS markers on Ubuntu and Windows in [workflow 41180343853](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/41180343853). The ext4 identity is established by upstream provenance; Binwalk reports the signature family as generic EXT. See the [Tasmota experiment](experiments/binwalk-real-firmware-2026-10-31.md), [uImage experiment](experiments/binwalk-real-uimage-2026-10-31.md), [SquashFS experiment](experiments/binwalk-real-filesystem-2026-10-31.md), [ext4 experiment](experiments/binwalk-real-ext4-2026-10-31.md), and [MT7621 experiment](experiments/binwalk-openwrt-mt7621-2026-10-31.md). These identification checks do not inspect filesystem contents. Broader firmware, filesystem formats, and device behavior remain future work.
- Optional in-toto SLSA provenance intake compares the statement's subject digest to a selected firmware image. It does not authenticate the statement or claimed builder.
- Add an isolated, bounded extractor only after a disposable worker/container boundary is available.
- Any future extractor must run in a disposable, unprivileged worker with byte, file-count, recursion, time, and memory limits.
- Index extracted files without executing them; track original image and extraction-path provenance.
- Report unsupported formats, extraction failures, and partial coverage.

## 4. Firmware-specific static analysis - initial ESP-IDF rules implemented

- Add tested checks for update/signature configuration, cryptography, debug interfaces, embedded Linux services, and platform defaults. Initial ESP-IDF rules flag explicit bootloader settings that skip app-image validation; they do not evaluate Kconfig dependencies or infer runtime OTA/deep-sleep paths.
- Build platform profiles from evidence, not filename guesses alone.
- Keep board-dependent or runtime-dependent conclusions labeled as requiring review or lab validation.
- Evaluate precision and false-positive patterns against a documented embedded corpus.

## 5. Interoperability and workflows

- Export findings as SARIF and component inventory as CycloneDX; both formats are implemented in the CLI baseline.
- A pinned SHA and least-privilege GitHub Actions example uploads canonical reports, publishes SARIF in a separate job, and restores FUSE's exit status. Additional CI integrations, then HTML, editor, and dashboard adapters for the [VIGIL-IoT suite](https://github.com/VIGIL-IoT), remain future work.
- The FUSE repository has a separate Python compatibility and package-build workflow in `.github/workflows/ci.yml`.
- Keep report exporters independent from rule implementations.

## 6. [VIGIL-IoT suite](https://github.com/VIGIL-IoT) lab loop

- Add an explicit handoff from selected FUSE findings to SPECTRA-32.
- Track static evidence, controlled reproduction, mitigation, FUSE rescan, and overhead measurement as linked but distinct results.
- Do not call a static signal confirmed solely because a related lab scenario is reproducible.

## Rule release gate

1. Every rule has a stable ID, scope, severity, confidence, explanation, potential impact, remediation, and references where appropriate.
2. A vulnerable fixture produces the expected finding with sensitive evidence redacted.
3. A secure fixture produces no finding.
4. Automated tests cover the positive case, negative case, and important exclusions.
5. The rule states when its signal is only static and does not claim runtime exploitability without evidence.
