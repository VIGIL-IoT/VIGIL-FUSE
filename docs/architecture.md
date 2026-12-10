# FUSE architecture

FUSE is a [VIGIL](https://github.com/VIGIL-IoT) Project in the [VIGIL-IoT suite](https://github.com/VIGIL-IoT). It is a Python package with CLI and GUI boundaries. The optional `matlab` extra includes Tree-sitter and the MATLAB grammar for bounded source-only analysis; optional system analyzers remain separate.

The [canonical reconciliation record](consolidation/architecture-reconciliation.md) defines the shared scanner registry, execution policy, subprocess runtime and container isolation used by producer profiles and passive evidence adapters. [Crypto exposure analysis](crypto-expansion.md) adds opt-in inventory, CBOM and authorized TLS observations with separate qualification limits.

## Current system architecture

The [scan-flow figure](figures/fuse-scan-flow.svg) gives a compact overview; its [self-contained HTML source](../site/diagrams/fuse-scan-flow.html) is also available. The figure describes current behavior, while the diagrams below show the implementation detail.

The separate [trust-boundaries figure](figures/fuse-trust-boundaries.svg) focuses on untrusted project input and optional analyzer execution. It distinguishes the default unsandboxed host mode from explicit Docker isolation. Its [editable Diagram Design source](diagrams/fuse-trust-boundaries.html) complements the Mermaid implementation diagrams below.

The [Ghidra pipeline diagram](../site/diagrams/fuse-ghidra-pipeline.html) shows the optional compiled-binary path beside Binwalk. It uses the FUSE site palette and preserves the distinction between the external tools, FUSE normalization, and local report output. [ADR-0006](decisions/ADR-0006-optional-ghidra-headless-adapter.md) records the integration boundary. The separate [benchmark record](experiments/ghidra-adapter-2026-11-03.md) describes one controlled local run and its measurement limits.

The diagrams below describe implemented behavior. A stage marked optional runs only when requested and when its external executable or input is available.

```mermaid
flowchart LR
    Operator[Operator] --> CLI[Local CLI]
    Target[Project tree or selected artifact] --> Identity[Bounded project identity]
    Target --> Discovery[Bounded discovery and input validation]
    CLI --> Discovery
    CLI --> Identity
    Discovery --> Native[Native text rules in worker process]
    Discovery --> Context[Read-only platform and build context]
    Discovery --> Hardware[Hardware filename inventory and selected netlist or BOM]
    Discovery --> Clang[Optional Clang AST evidence]
    Discovery --> Optional[Optional external analyzers]
    Native --> Model[Normalized findings and scan coverage]
    Clang --> Model
    Context --> Model
    Hardware --> Model
    Optional --> Model
    Model --> Reports[Text, JSON, SARIF, identity, and requested inventory artifacts]
    Reports --> Output[Local report bundle with hashes and citation]
```

```mermaid
sequenceDiagram
    actor User as Operator
    participant CLI as FUSE CLI
    participant Scan as Scanner and adapters
    participant Worker as Native rule worker
    participant Report as Reporter
    User->>CLI: select target, profile, and options
    CLI->>Scan: validate settings and discover bounded inputs
    Scan->>Scan: read selected text and metadata only
    Scan->>Worker: send decoded text and relative path
    Worker-->>Scan: return rule findings or explicit failure status
    Scan->>Scan: run only requested optional stages
    Scan->>Report: findings, inventories, and coverage
    Report-->>User: write local text, JSON, and SARIF reports
```

The deployment model is a local command-line process. There is no FUSE server or required cloud service. Optional analyzers are separate executables invoked only when selected. Physical devices, firmware flashing, and network probing are outside the analysis path.

## Evidence stages and authority

FUSE keeps four evidence stages distinct:

1. **Native FUSE core** owns electronics and embedded analysis, including RTL, firmware, hardware files, build context, device configuration, and cross-layer relationships. Its rules report security-relevant candidates with their evidence and coverage.
2. **Passive external producers** add optional software and supply-chain evidence, such as source, dependency, IaC, binary, and history analysis. These tools contribute observations to FUSE reporting; they do not replace the native hardware and firmware analysis or prove that an observation affects a shipped product.
3. **AI-assisted security assessment** is optional and non-authoritative. It uses the existing bounded review protocol and writes a separate artifact. It may assess how the supplied evidence bears on a detection and its security interpretation, but it cannot change canonical findings, severity, scanner confidence, applicability, validation status, or coverage.
4. **Authorized active validation** is a separate, explicitly scoped interaction with a user-supplied target. Ordinary `scan` remains passive and never probes a URL or device discovered in repository content. The existing `crypto tls` command is a narrow opt-in, certificate-verified handshake; the broader finding-linked validation workflow remains under development. See [cryptographic inventory and TLS observations](crypto-expansion.md).

Finding fields answer different questions. Severity describes potential impact; confidence describes the strength of evidence for the detection; applicability asks whether the condition applies to the shipped product; validation status records independent checks. A high-confidence detection can therefore have unknown applicability and remain not validated. A review disposition such as `LIKELY_FALSE_POSITIVE` is contextual evidence, not a suppression and not a mutation of the canonical finding.

The OpenTitan evaluation is a semantic reference, not a claim that any particular candidate is exploitable. The synthetic [detection-versus-validation fixture](../tests/fixtures/detection_validation/opentitan_style_test_key.c) is not OpenTitan source and contains no usable key. It verifies that a private-key boundary marker can remain a raw FUSE002 detection while product applicability and vulnerability interpretation remain unresolved.

Keep evaluation metrics separate as well: detection coverage and precision measure raw observations; security-validation coverage and precision measure adjudication of candidate applicability; active-validation coverage and outcome rates measure explicitly authorized checks. Track false escalations, false dismissals, and abstentions separately. Keep AI review metrics separate from deterministic scanner metrics, and do not collapse these stages into one accuracy score.

The repository also contains a static product website. It is a presentation layer, not a scan service. Vite bundles the site and its local Three.js scene into static files for Vercel. The README and `docs/` remain the canonical technical references; the site must match their current package, schema, capability, and limitation claims:

```mermaid
flowchart LR
    Repo[Git repository] --> SiteSource[Static HTML, CSS, JS, and figures]
    SiteSource --> Vite[Vite build with local Three.js]
    Vite --> StaticSite[Static Vercel output]
    PackageConfig[pyproject.toml] --> LocalInstall[User local Python install]
    LocalInstall --> CLI[vigil-fuse CLI]
    Target[User-selected local project] --> CLI
    CLI --> LocalReports[Local .fuse-results outputs]
    StaticSite -. explains usage, does not run scans .-> CLI
```

The website has no FUSE backend, scan upload, or required third-party runtime asset. WebGL is a lazy visual enhancement; the page content and scan workflow remain available as semantic HTML when it cannot load. A local build does not establish that a Vercel deployment has been published.

```text
CLI
 ├─ validates target, profile, config, and output options
 ├─ scanner inventories hardware filenames, firmware-like paths, and selected text/code files
 ├─ optional platform adapter reads selected build context and imports Zephyr hardenconfig JSON
 ├─ build-context adapter resolves bounded PlatformIO includes and indexes compile database metadata
 ├─ GitHub Actions adapter checks broad permissions, mutable refs, privileged checkouts, and selected script interpolation patterns
 ├─ optional KiCad netlist adapter records debug-interface connectivity candidates
 ├─ optional hardware BOM adapter imports CSV/TSV components and exports CycloneDX HBOM
 ├─ scanner hashes and decodes bounded source inputs with disclosed legacy-encoding fallback
 ├─ isolated rule worker runs each native check under a per-input timeout
 ├─ optional Syft / OSV-Scanner / Binwalk / Gitleaks / Ghidra adapters run as bounded subprocesses
 ├─ product-context adapter correlates exact CycloneDX VEX identities and SLSA subject digests
 ├─ common Finding model carries severity, confidence, evidence, component identity, and review context
 ├─ bounded identity engine scores independent project markers without executing project files
 ├─ reporters emit text, schema 1.19 JSON, SARIF, inventories, coverage, and artifact hashes
 ├─ bundle writer records report hashes and emits canonical FUSE attribution and CITATION.cff
 └─ baseline review consumes canonical JSON reports to compare changes and apply reasoned suppressions
```

## Module responsibilities

- `cli.py`: command-line arguments, terminal illustration, `doctor`, non-executing plan, baseline review commands, output selection, and CI exit thresholds.
- `baseline.py`: bounded JSON report loading, complete-scan baseline creation, line-insensitive and conservative move-aware diff identities, stable shareable target labels, project-bound suppressions, and incomplete-scan safeguards.
- `config.py` and `profiles.py`: validated TOML configuration and file-discovery profiles.
- `input_types.py`: recognized existing CycloneDX/SPDX documents and routes them to the inventory/advisory stage.
- `scanner.py`: deterministic text discovery, path filtering, generated-directory exclusions, unsupported file-type counts, input hashes, symlink and special-file policy, size limits, and text decoding. Its bounded path preview powers `scan --plan` without opening project source files.
- `project_identity.py`: one deterministic classifier for bounded file and directory inventories. The scanner and `repo_dna.py` share this classifier; repository inspection does not launch a second identity walk. It scores name and small-manifest evidence for software, firmware, embedded, hardware, RTL, hybrid, or unknown projects without running code, build tools, package managers, or network requests. Scores are heuristics, and incomplete inspection yields unknown identity.
- `repo_dna.py` and `analysis_router.py`: `inspect` combines broad repository traits with the shared project identity. Its plan is advisory; it never authorizes or launches an analyzer, and active network or exploitation stages remain blocked by policy.
- `attribution.py`: canonical VIGIL/FUSE metadata, packaged citation metadata, and report-bundle provenance hashes for exact report bytes.
- `firmware_inventory.py`: bounded filename and size inventory across source and common build-output directories. It never reads candidate image bytes.
- `github_actions.py`: bounded, line-oriented checks for exact workflow-level and job-level `write-all` permission scalars, inventory of non-SHA action references, findings on obvious floating branch refs, a narrow `pull_request_target` plus `actions/checkout` pull request head-ref candidate, and selected untrusted event expressions directly interpolated into step `run` scripts. Findings remain repository workflow candidates; the adapter does not infer whether checked-out code is executed or whether shell interpolation is exploitable.
- `hardware_netlist.py`: UTF-8 and DTD checks, streaming XML depth and element preflight, then bounded parsing of selected or uniquely detected KiCad netlists for named debug nets attached to connector candidates. It does not infer physical exposure.
- `hardware.py`: filename-only recognition for hardware design, CAD, BOM, HDL, and fabrication artifacts.
- `rtl_analysis.py`: bounded Verilog/SystemVerilog token parsing, optional Verible syntax parsing, literal Yosys inclusion metadata, and normalized RTL security evidence. Python FUSE interprets the evidence; it does not claim a formal proof or an effective FPGA build.
- `build_context.py`: bounded PlatformIO `extra_configs` include resolution, environment and source-filter metadata, and compilation-database indexing. It records metadata only and never invokes PlatformIO, a compiler, or a build command.
- `hardware_bom.py`: explicit CSV/TSV component import and CycloneDX 1.6 hardware BOM generation. Filename discovery remains separate from content parsing.
- `product_context.py`: package URL construction, exact-match CycloneDX VEX annotations, and in-toto SLSA subject digest comparison for firmware. It does not authenticate signatures or trust builders.
- `text_safety.py`: bounds imported metadata and escapes terminal control and bidirectional characters in human-readable CLI output.
- `platform_context.py` and `esp_idf_lock.py`: bounded, read-only ESP-IDF and Zephyr build metadata inspection, including optional parsing of ESP-IDF `dependencies.lock`. They never invoke the build system or component manager.
- `zephyr_hardening.py`: validates a bounded report from Zephyr's upstream hardening tool and maps its failed options into common findings without copying Zephyr's recommendation database.
- `support.py` and `support-matrix.json`: shared, machine-readable capability labels used by reports, `doctor`, and scan planning.
- `rule_execution.py` and `rule_worker.py`: run native rules in a killable Python subprocess, enforce per-rule and scan-wide deadlines, and return explicit per-rule coverage statuses.
- `model.py`: shared source, finding, component, build inventory, hardware inventory, product review, analyzer-status, and scan-result data structures.
- `rules/`: one module per rule plus the explicit rule registry. Rule scanners receive source text in the isolated worker and emit common findings. FUSE003 uses the standard-library Python AST for qualified Requests and HTTPX verification arguments, while retaining bounded lexical checks for other inputs.
- `reporting.py` and `sarif.py`: text, schema-versioned JSON with explicit input-inventory scope, component and VEX context, and SARIF serialization.
- `analyzer_runtime.py`: shared bounded subprocess, best-effort process-tree cleanup, common credential-name environment filtering with exact tool-specific opt-in forwarding, per-run temporary user/config/cache/data/temp paths including Windows home variables, scratch working directories by default, tool-version, artifact-path, and artifact-hash helpers for optional analyzers.
- `dependency_analyzers.py`: optional Syft inventory and OSV vulnerability matching.
- `firmware_analyzer.py`: optional Binwalk signature identification only, with no extraction.
- `ghidra_analyzer.py`: optional Ghidra 12.2 Headless Analyzer discovery, process invocation, bounded artifact validation, and static reference normalization. The Ghidra application is external and is never bundled.
- `history_analyzer.py`: optional redacted Gitleaks history scanning.
- `analyzers.py`: backward-compatible adapter facade used by the CLI. Optional analyzers run as bounded subprocesses separate from native rules and write artifact hashes into the report.
- `schemas/`: machine-readable report schema shipped with the Python package.
- `tests/fixtures/rules/`: vulnerable and secure inputs for each enabled rule.

## Migrated feature families

The canonical source also contains optional layers adapted from the standalone integration repository:

- The Clang LibTooling producer returns bounded call, argument, macro, and translation-unit observations. A strict Python validator owns acceptance and coverage. Exact direct calls named `gets` produce a CWE-242 candidate; other sensitive API observations do not create findings.
- Passive repository inspection records bounded repository traits, component relationships, target metadata, and analysis plans. External adapters run only after explicit selection through a producer profile or analyzer option; repository metadata alone does not start tools or expand scan scope.
- Device Tree, CMSIS-SVD, physical reachability, cFE bus and policy, resilience indicators, digital-twin descriptions, and Renode mock export preserve partial evidence and unknown device state.
- Applicability analysis composes an existing FUSE report and recorded product evidence. It does not rerun a scan or infer deployment, shipment, runtime reachability, or physical exposure.
- The Go/Kubernetes foundation schedules an identity probe under a bounded execution contract. Python validates any returned evidence and remains the security authority.
- Packaged PowerShell setup resources support Windows PowerShell 5.1 without adding a Python runtime requirement. R and Julia sources remain offline research tools; Rust and Zig are not runtime dependencies.
- The shared support matrix and doctor command expose optional-tool availability and stage scope without making external toolchains part of the core scanner.

## Enforced dependency boundaries

The package follows inward dependency direction. The CLI is the composition root. Lower-level data, rule, reporting, and process-boundary modules do not import the CLI or scanner to obtain behavior. These boundaries are checked by `tests/test_architecture_contracts.py` so a future feature cannot silently turn the package into a cyclic module graph.

| Layer | Modules | Allowed dependency direction |
| --- | --- | --- |
| Foundation | `model.py`, `input_types.py`, `limits.py`, `path_safety.py`, `profiles.py`, `target_labels.py`, `text_safety.py` | Python standard library only |
| Rule contract and implementations | `rules/base.py`, individual `rules/*.py` modules | Rule implementations use the shared model and rule contract; they do not import scanner, CLI, reporter, analyzer, or worker modules |
| Rule composition | `rules/registry.py` | Imports the rule contract and concrete rule definitions to build the registry |
| Context and inventory adapters | `build_context.py`, `platform_context.py`, `hardware*.py`, `rtl_analysis.py`, `firmware_inventory.py`, `github_actions.py`, and related metadata modules | Depend on the model and narrow lower-level helpers; they do not call the CLI |
| Execution boundaries | `rule_execution.py`, `rule_worker.py`, `analyzer_runtime.py` | Rule execution uses the model; the worker uses the model and registry; analyzer runtime uses the model and process primitives |
| Optional policy adapter | `policy.py` | Builds a bounded policy view from the model, then invokes a local OPA executable only when a policy is explicitly selected |
| Reporting | `reporting.py`, `sarif.py` | Consumes normalized results and presentation helpers; it does not run scans, rules, or analyzers |
| Reasoning context | `reasoning/context.py` | Builds a bounded packet from one selected canonical JSON finding; it does not run scans or determine finding authority |
| Composition | `scanner.py`, `analyzers.py`, `cli.py` | May connect lower layers to expose a complete scan and command interface |

Architecture tests verify that internal imports remain acyclic, foundation modules stay independent, native rules depend only on the shared contract, the registry includes every rule module, and reporters stay independent from scan and analyzer orchestration. A separate CLI integration test runs both vulnerable and secure ESP-IDF project controls through source scanning, generated build context, hardware inventory, selected KiCad netlist parsing, BOM export, and report serialization. The positive fixture proves that the data path is wired together. The secure fixture prevents these four scoped signals from leaking into the paired control. Neither fixture validates a physical board or estimates field accuracy.

```mermaid
flowchart TD
    CLI[cli.py] --> Scanner[scanner.py]
    CLI --> Config[config.py and profiles.py]
    CLI --> Context[build_context.py and platform_context.py]
    CLI --> AnalyzerFacade[analyzers.py compatibility facade]
    CLI --> Reporters[reporting.py and sarif.py]
    CLI --> ReasoningCLI[reasoning/cli.py]
    CLI --> Baseline[baseline.py]
    Scanner --> Rules[rule_execution.py and rules registry]
    Rules --> Worker[rule_worker.py]
    Worker --> NativeRules[rules modules]
    Scanner --> Inventory[hardware, firmware, and platform inventories]
    AnalyzerFacade --> Runtime[analyzer_runtime.py]
    AnalyzerFacade --> Optional[dependency, firmware, and history analyzers]
    Scanner --> Model[model.py]
    Model --> PolicyInput[Versioned policy input]
    PolicyInput --> OPA[Optional local OPA/Rego]
    OPA --> PolicyResults[Separate policy results]
    CLI --> PolicyInput
    CLI --> PolicyResults
    Model --> Reporters
    Model --> Baseline
    ReasoningCLI --> ReasoningContext[reasoning/context.py]
    ReasoningContext --> TextSafety[text_safety.py]
```

When `scan --policy` is supplied, Python maps the scan result into the fixed policy input contract and runs the selected Rego module through OPA. The policy result is written separately from `findings.json`; policies do not create, suppress, or reprioritize FUSE findings. OPA is not required for a normal scan and FUSE never installs it.

The `reasoning-context` command emits the bounded packet from one exact finding ID and does not call a provider. The optional reasoning provider is separate from deterministic scanning; see [the local reasoning guide](local-reasoning.md) for its existing input and authority limits.

The native-rule worker receives decoded source text and relative paths over a private pipe. It does not import or execute project files. The subprocess exists to enforce timeouts; it does not reduce the worker's operating-system privileges or replace a sandbox for hostile analyzer inputs. Optional analyzers receive per-run temporary default user, configuration, cache, data, and temporary directories, and use a temporary working directory unless an adapter explicitly selects one. Gitleaks retains its selected repository working directory. POSIX process sessions and Windows Job Objects support best-effort cleanup. Host mode remains the default and does not restrict filesystem, network, memory, or privilege access. Explicit Docker mode uses local digest-pinned images, verifies container settings before execution, mounts scan input read-only, and disables network unless online OSV lookup is explicitly allowed. The Docker daemon and selected images remain trusted. See the [threat model](threat-model.md) for trust boundaries and residual risks.

The polyglot boundaries and RTL security-analysis scope are documented in [the FUSE polyglot platform](architecture/polyglot-platform.md) and [RTL analysis guide](rtl-security-analysis.md).

## Rule contract

Each rule has a stable ID, title, severity, confidence, category, explanation, potential impact, remediation, optional references, and a scanner function. Rules should match explicit evidence and avoid extrapolating exploitability. A finding's evidence must be useful and must not disclose literal credentials or private-key material.

Every rule change should include a vulnerable fixture that produces the intended finding and a secure fixture that produces no finding for that rule. The automated tests load fixtures and exercise the rule directly. Scanner and reporter tests cover end-to-end path handling and output shape.

The package-level integration test complements the per-rule tests. It protects composition and report provenance across modules. It does not replace individual rule fixtures, schema validation, cross-platform CI, or independent evaluation.

Policy evaluation uses only allow-listed normalized fields and has separate input and result schemas. See [policy-as-code](policy-as-code.md) for the evidence boundary, result states, custom policy format, and support limits.

## Deliberate boundaries

Native rules analyze selected source/configuration text only. The separate hardware inventory recognizes known formats by filename, records paths and counts, and makes no judgment about hardware security. Firmware candidate inventory records only extension and size. The GitHub Actions analyzer covers a small set of explicit static signals and is not a complete YAML, shell, or event-taint analysis; its workflow findings do not establish exploitability or determine whether checked-out code is executed. The KiCad netlist analyzer reports candidate connectivity only and does not establish physical access. Optional Syft inventories local directory/file inputs; OSV-Scanner matches generated or supplied CycloneDX/SPDX SBOMs or project manifests to known advisories; Binwalk identifies firmware signatures without extraction; Gitleaks inspects commits reachable from `HEAD` when explicitly enabled. The Gitleaks adapter does not retain raw secret values, and it marks shallow history as partial. FUSE does not contact device services, validate credentials, extract or execute firmware, or infer runtime reachability. OSV uses the network unless the user selects its local database or strict no-network mode. The executable adapters have explicit timeouts, streaming output limits, statuses, versions, and output hashes. Firmware parsing is performed by the selected external tool, so use Docker mode for hostile firmware and verify the trusted image before scanning.

Profiles control source discovery and choose the platform context adapter. The experimental `--build-dir` adapter reads only bounded, known files in a user-selected directory. ESP-IDF context records the selected `sdkconfig`, observed defaults-file order, target-specific variants, and file hashes. Conventional defaults remain candidates if the selected build does not identify them. FUSE never evaluates project CMake, runs a build, resolves Kconfig dependencies, or claims the selected output was deployed. ESP-IDF scans can also inventory bounded `dependencies.lock` metadata with the optional PyYAML extra; resolved components are not claimed to be built into or shipped in an image, and manifest freshness is unverified. Zephyr context records its generated configuration, board, and version when available. With `--zephyr-hardening-report`, it can import a bounded JSON report emitted by Zephyr's own hardening tool without invoking `west` or a build. Imported deviations retain Zephyr's profile and rationale, use unknown severity, and remain candidate configuration signals. PlatformIO environments and compilation databases add build-selection context without running commands. An explicit compilation database can also feed the separate optional Clang LibTooling evidence stage. Explicit hardware BOM import is separate from filename inventory and records source provenance in its CycloneDX artifact. Product VEX stays review metadata attached only to exact product, package, and advisory matches; it does not change the finding or its threshold result. SLSA intake compares a selected firmware digest with an attested subject but does not authenticate the statement or builder. The result records profile, selected/skipped files, active rules, project and product context, analyzer status, an input-manifest digest, and artifact paths/hashes. The canonical JSON report is schema-versioned; new adapters must report missing tools, partial coverage, and failures explicitly instead of returning an empty result as if analysis completed. SARIF exports normalized findings for code-scanning tools; CycloneDX remains the component-inventory format.

## Hardware-software boundary

```mermaid
flowchart LR
    Repo[Embedded project repository] --> Files[Recognized hardware and build files]
    Files --> Inventory[Filename and metadata inventory]
    Netlist[User-selected KiCad XML netlist] --> Parser[Bounded parser]
    Parser --> Candidate[Debug-net connectivity candidate]
    Inventory --> Report[Report with scope and limitations]
    Candidate --> Report
    Physical[Physical board, probe, or target device] -. outside FUSE .-> Report
```

FUSE examines files and metadata. It has no hardware connection and does not verify that a candidate net is routed, populated, accessible, or enabled on a physical device.

FUSE and SPECTRA-32 have complementary roles in the [VIGIL-IoT suite](https://github.com/VIGIL-IoT): FUSE inspects candidate weaknesses, while SPECTRA-32 can reproduce selected cases in a controlled lab and measure mitigation overhead.
## Evidence producer federation

The [producer federation guide](evidence-producer-federation.md) documents the single FUSE-owned producer contract, opt-in profile execution, active and planned adapter capabilities, and validation limits. External analyzers contribute bounded evidence references; FUSE retains coverage, provenance, applicability, graph correlation, and unknown-state interpretation. `scan --plan` does not start tools; normal scans only start selected existing adapters whose prerequisites are available.

TLS endpoint validation is registered separately from the passive scanner registry and is invoked only through `validate`. Its `--plan` mode is inert; execution needs an unexpired authorization bound to one canonical HTTPS origin. The first producer records normalized TLS protocol observations in a sidecar artifact and links that artifact to the source finding with unresolved correlation. See [ADR-0010](decisions/ADR-0010-authorized-active-validation.md) and the [operator guide](active-validation.md).
