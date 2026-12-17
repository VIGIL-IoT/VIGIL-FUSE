# FUSE

<p align="center">
  <img src="https://raw.githubusercontent.com/VIGIL-IoT/VIGIL-FUSE/main/docs/figures/vigil-fuse-cybersecurity-scanner-banner.png" alt="VIGIL-FUSE cybersecurity scanner banner" />
</p>

[![CI](https://img.shields.io/github/actions/workflow/status/VIGIL-IoT/VIGIL-FUSE/ci.yml?branch=main&label=CI)](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/VIGIL-IoT/VIGIL-FUSE)](https://github.com/VIGIL-IoT/VIGIL-FUSE/releases)
[![Evaluation report](https://img.shields.io/badge/evaluation-PDF%20report-C84335?logo=adobeacrobatreader&logoColor=white)](https://vigil-iot.github.io/VIGIL-FUSE/)
[![Pitch deck](https://img.shields.io/badge/pitch%20deck-view-C84335)](https://vigil-iot.github.io/VIGIL-FUSE/pitch/)
[![PyPI version](https://img.shields.io/pypi/v/vigil-fuse.svg?logo=pypi&label=PyPI)](https://pypi.org/project/vigil-fuse/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: VIGIL-FUSE Restricted Use v1.2](https://img.shields.io/badge/license-VIGIL--FUSE%20Restricted%20Use%20v1.2-7c3aed)](LICENSE)

## Firmware & Unified Security Engine

FUSE is a local analysis tool for embedded and IoT repositories. It collects bounded source, build, firmware, dependency, hardware, and policy evidence. Native findings remain review candidates: static signals do not prove exploitability, shipment, reachability, or physical exposure.

**Canonical repository:** [VIGIL-IoT/VIGIL-FUSE](https://github.com/VIGIL-IoT/VIGIL-FUSE)

**Source version:** `0.7.0`

**Stable release:** `0.7.0` (publication follows release qualification).

See the [0.7.0 release notes](docs/releases/0.7.0.md) and [release audit](docs/releases/0.7-stable-qualification.md) for scope, evidence, and limitations.

The 0.7.0 promotion follows RC2 technical qualification and bounded delegated field review. Independent user feedback is deferred to post-stable observation by maintainer decision.

The standalone [ShivuXD/FUSE](https://github.com/ShivuXD/FUSE) repository was used for competition and integration work. The canonical repository now carries its adapted production and research features. See the [final migration report](docs/standalone-fuse-final-migration.md) and [machine-readable parity ledger](migration/full-parity-ledger.json) for branch accounting, exclusions, and verification evidence.

## Install and run

FUSE requires Python 3.11 or newer. The base package has no runtime dependencies. Install the `matlab` extra for bounded MATLAB source analysis; MATLAB itself is not required. Install from this checkout to use the current source:

```powershell
python -m pip install .
vigil-fuse --version
vigil-fuse doctor
vigil-fuse scan path/to/embedded-project --plan
vigil-fuse scan path/to/embedded-project --output-dir .fuse-results
```

To enable MATLAB parsing from this checkout, run `python -m pip install ".[matlab]"`.

The `matlab` extra enables bounded MATLAB source analysis without MATLAB itself.

For development, install the optional CLI prompt and development tools:

```powershell
python -m pip install -e ".[dev,cliui,matlab]"
```

The published 0.6.0 release remains unchanged. See [installation](docs/installation.md), [usage](docs/usage.md), [MATLAB security analysis](docs/matlab-security-analysis.md), and [release validation](docs/releasing.md).

## CLI

`vigil-fuse` with no arguments opens the interactive session without scanning. `/help` lists commands. `/target [directory]` shows or changes the current target, `/profile [name]` selects a profile, `/scan` runs a scan, `/plan` previews it, `/findings` sorts, filters, and pages the latest in-memory result, and `/finding <index|id|fingerprint>` opens one finding. Filters can be combined, for example `/findings severity high confidence medium file src/`; `/findings clear` resets them. `/baseline` opens baseline commands. `/doctor`, `/version`, `/clear`, and `/exit` are also available. The findings view does not rescan, search evidence text, or start optional reasoning. The optional `cliui` extra adds command completion and line editing.

Non-interactive commands include `scan`, `doctor`, `setup`, `baseline`, `inspect`, `reason`, `reasoning-context`, `applicability analyze`, the focused `digital-twin`, `flight-bus`, `seu`, and `physical-reachability` commands, the experimental opt-in `crypto inventory`, `crypto tls`, and `crypto catalog` commands, and the experimental `formal-validate-rtl` and `formal-spin-demo` commands. See the [crypto expansion guide](docs/crypto-expansion.md) and [bounded formal validation guide](docs/formal-validation.md) for their limits and formats. Use `vigil-fuse --help` for the exact options.

Declarative rule packs are opt-in through `rules list`, `rules validate`, `rules test`, and `scan --rule-pack`. See the [rule-pack guide](docs/rule-packs.md) for the schema, fixtures, FACT model, composite logic, provenance, and limits.

Reports include JSON, text, and SARIF, with coverage, analyzer statuses, inventories, and artifact hashes. Each report identifies FUSE and the VIGIL project. Report bundles also include `FUSE_SCAN_PROVENANCE.json` with report-file hashes and `CITATION.cff` with the runtime version. The bounded project identity summary in scan reports and `scan --plan` is advisory; its evidence scores are not probabilities and do not enable analyzers. By default, report files go to a sibling `.fuse-results/<target-name>/` directory so a scan does not write into the target. `--output-dir` selects another location. Interactive scans can also offer a PDF report. XeLaTeX uses Times New Roman; a pdfLaTeX-only fallback uses a Times-compatible font. The JSON report preserves separate severity, confidence, applicability, validation, and coverage fields. See the [finding format](docs/finding-schema.md) and [usage guide](docs/usage.md).

The optional [desktop GUI](docs/desktop-gui.md) provides local plans, findings, coverage, baselines, and report export. Launch it with `vigil-fuse-gui` from a Tk-enabled Python environment.

## Analysis layers

- **Deterministic source checks:** conservative rules for credential-like literals, private-key markers, TLS verification bypasses, plaintext HTTP and MQTT endpoints, ESP-IDF image validation settings, Python subprocess shell execution, unsafe YAML loading, explicit dynamic evaluation, and mutable Dockerfile image tags.
- **Build context:** bounded ESP-IDF, Zephyr, and PlatformIO metadata, hardenconfig report intake, dependency lock inventory, and passive `compile_commands.json` indexing. FUSE does not run project build commands or compiler commands.
- **Native C/C++ semantics:** `scan --clang-semantic` opts into the trusted Clang analyzer for an explicit compilation database and carries validated candidates and parse coverage into JSON and SARIF. Commands in the database remain data and are never executed.
- **C/C++ semantics:** an experimental optional Clang LibTooling adapter returns bounded AST observations. Python validates the evidence, and the separate semantic CLI or opt-in `scan --clang-semantic` can include a conservative CWE-242 candidate for validated direct calls named `gets`; other observations remain evidence only and default scans stay unchanged. This does not prove declaration identity, attacker-controlled input, runtime reachability, or exploitability. See [compiler-semantic evidence](docs/cpp-semantic-analysis.md).
- **Firmware and supply chain:** candidate inventory, optional Binwalk signature identification without extraction, optional Ghidra static metadata, Syft SBOM generation, OSV advisory matching, Gitleaks history scanning, VEX review context, and provenance subject digest comparison.
- **Hardware and RTL:** hardware-file inventory, explicit BOM import with CycloneDX HBOM output, selected KiCad XML netlist candidates, and bounded Verilog/SystemVerilog structural checks. The separate formal-validation command applies one versioned debug-authorization property through a narrow custom SMT model or optional bounded Yosys/SymbiYosys flow; `formal-spin-demo` checks one fixed synthetic state machine. A bounded result applies only to its recorded model and assumptions. A net connection does not establish physical access. RTL presence does not prove synthesis, implementation, or activity.
- **Embedded and cyber-physical evidence:** Device Tree and CMSIS-SVD parsing, explicit pin reachability candidates, partial cFE bus observations, resilience indicators, digital-twin descriptions, and constrained synthetic Renode exports. These experimental layers preserve unknowns and do not validate devices.
- **Policy and reasoning:** optional local OPA/Rego evaluation returns separate `PASS`, `FAIL`, or `UNKNOWN` policy state. Optional loopback-only Ollama reasoning explains completed evidence. FUSE remains the finding authority; model output cannot add or change findings.
- **Go and Kubernetes:** an experimental identity-probe and execution foundation. Go schedules work; Python remains the security authority. Job completion is not a security verdict.
- **Research:** offline R and Julia workflows are separate from normal scans. The documented Rust decision is `NO_RUST_NEEDED_YET`; Zig remains `NO_ZIG_NEEDED`. Neither is a production runtime dependency.
- **Deep evidence development:** the explicit `python -m vigil_fuse.deep_evidence` CLI connects versioned graphs, semantic paths, dependency reachability, binary/rootfs metadata, runtime observations, cross-layer candidates, attack paths and policy evidence. Existing scan findings remain separate. See the [deep-engine guide](docs/deep-engine.md) and [independent benchmark program](docs/independent-benchmark.md), including unavailable live-tool coverage and unmeasured accuracy.

The machine-readable [support matrix](src/vigil_fuse/support-matrix.json) reports capability status and execution class, including native, passive external, AI-assisted, active validation, planned, and unsupported layers. Optional tool absence is reported as stage coverage, not a core scanner failure. See [limitations](docs/limitations.md) and the layer-specific guides linked from the [documentation index](docs/usage.md).

## Evidence stages and authority

FUSE separates native electronics and embedded analysis, passive external producers, optional AI-assisted assessment, and explicitly authorized active validation. The support matrix labels each capability with its execution class. A finding can have high confidence that a pattern was detected while its applicability is unknown and its validation status is `not-validated`. AI review writes a separate, non-authoritative artifact and cannot edit canonical findings. Normal `scan` commands stay passive. The separate `validate` command plans or runs the bounded SSLyze TLS producer against one exact authorized HTTPS origin; it writes a separate artifact and never edits a canonical finding. See the [architecture](docs/architecture.md), [authorized active validation guide](docs/active-validation.md), and [local review boundaries](docs/local-reasoning.md).

## Historical NVIDIA regression

The migration record preserves a deterministic scan of `NVIDIA/edk2-nvidia` at commit `cb638768ec174bb2041f87569409c53e4af4292e` (`uefi-202609.1`): 1,223 files selected and scanned, none skipped, discovery complete, and one `FUSE001` review candidate with medium severity, high confidence, unknown applicability, and no validation. It is not a confirmed NVIDIA vulnerability, and the rules were not tuned to reproduce it. See the [full migration record](docs/standalone-fuse-final-migration.md).

## Development and boundaries

```powershell
python -m pip install -e ".[dev,cliui]"
python -m pytest -q
python -m ruff check src tests scripts
python -m mypy
python scripts/validate_docs.py
```

Optional analyzers run only when requested. Host mode is not an OS sandbox; explicit Docker mode is available for supported analyzers. Normal scans do not require or download Ollama, model weights, CUDA, Ghidra, Java, LLVM, OPA, Go, Kubernetes, R, Julia, Rust, Zig, or Docker. Read the [threat model](docs/threat-model.md), [architecture](docs/architecture.md), [C/C++ trust boundary](docs/cpp-semantic-analysis.md), and [local reasoning contract](docs/local-reasoning.md) before enabling optional stages.

The project homepage and evaluation report are maintained separately from the Python package. Release publication does not claim a site deployment; see the [canonical repository](https://github.com/VIGIL-IoT/VIGIL-FUSE) for the source and release status.

FUSE is distributed under the custom [VIGIL-FUSE Restricted Use License, version 1.2](LICENSE), which is not an OSI-approved open-source license. See the license for current permissions and [CITATION.cff](CITATION.cff) for contributor attribution.

Optional [software security adapters](docs/software-security-analysis.md) cover trusted local Semgrep rules, existing CodeQL databases, Docker-isolated Trivy configuration and redacted secret checks, explicit local container images, and bounded SBOM package inventory. Unavailable and partial lanes remain explicit.

<!-- FUSE PROJECT BENCHMARK SUMMARY:START -->
## FUSE engineering benchmark

This measures the FUSE scanner, RTL parsers, validation, reporting, packaging, and platform checks. It is separate from the optional [model review benchmark](site/benchmarks/model/).

FUSE `0.7.0rc2` at `fc7890eb297a7fa39d343c10c67659cbde544f97`; benchmark method `1.2.0`; corpus `a5d859d42a26ddd49dca2dbc266d088c00bc4f9b70dfa511393faa1eb876435e`.

The campaign measured 6 pinned repository scopes and 18,005 files (114,514,690 bytes). Median per-scope throughput was 147.022 files/s and 1.148 MiB/s. Maximum sampled process-tree RSS was 115.188 MiB; no composite FUSE score is calculated.

| Repository | Files | Median | Files/s | MiB/s | Peak RSS | Candidate observations | Coverage |
|---|---:|---:|---:|---:|---:|---:|---|
| apache/mynewt-core | 3,354 | 19.803 s | 169.365 files/s | 1.084 MiB/s | 81.922 MiB | 0 | partial |
| Mbed-TLS/mbedtls | 121 | 3.245 s | 37.292 files/s | 0.875 MiB/s | 73.387 MiB | 0 | completed |
| openthread/openthread | 909 | 7.291 s | 124.679 files/s | 1.715 MiB/s | 75.863 MiB | 5 | completed |
| espressif/esp-iot-solution | 3,886 | 16.669 s | 233.127 files/s | 2.200 MiB/s | 92.516 MiB | 30 | partial |
| home-assistant/core | 94 | 3.437 s | 27.350 files/s | 0.501 MiB/s | 89.352 MiB | 12 | completed |
| verilator/verilator | 9,641 | 28.079 s | 343.355 files/s | 1.211 MiB/s | 115.188 MiB | 3 | completed |

Controlled coverage contains 76 frozen cases: 20 supported, 56 partial, 17 expected abstentions, and 1 unsupported. Expected signal matches were 58/59; this is fixture agreement, not vulnerability accuracy.

RTL parser evaluation covered 23 files in three cohorts. Native and ANTLR timings and structure counts are shown per cohort; parser equivalence is not claimed. Formal status: `MEASURED`; model-incomplete fixture: `NOT_REPRESENTED`.

Active validation policy: 5/5 cases passed; live target runs: 0. These are authorization invariants, not attack-detection accuracy.

Packaging measured a 1,055,641-byte wheel and 1,234,913-byte source distribution. Platform results: windows: tests PASS, wheel PASS, core scan PASS, doctor PASS, linux: tests PASS, wheel PASS, core scan PASS, doctor PASS, macos: tests PASS, wheel PASS, core scan PASS, doctor PASS.

The comparable 0.6.0 and 0.7.0rc2 core runs covered 6 identical scopes. Summed median time was 67.556 s for 0.6.0 and 78.523 s for 0.7.0rc2; the candidate was 16.2% slower. This single Windows machine comparison does not establish cross-platform performance.

Candidate observations are unadjudicated scan telemetry, not confirmed vulnerabilities. The hosted platform matrix is not a cross-platform performance benchmark. Dedicated clean optional-extra install, doctor-state, zero-finding semantics, malformed-input, and cancellation cohorts were not run. The model benchmark remains separate.

See the [canonical machine-readable report](reports/project-benchmark/current.json), [generated report and charts](reports/project-benchmark/current.md), [methodology and reproduction guide](research/project-benchmark/README.md), and [interactive FUSE dashboard](https://vigil-fuse.vercel.app/benchmarks/fuse/).
<!-- FUSE PROJECT BENCHMARK SUMMARY:END -->

<!-- FUSE MODEL BENCHMARK SUMMARY:START -->
## Optional local model review benchmark

The current controlled dataset has **61 cases** (version 1.0.0, SHA-256 `16b028f4d29cac066e325a722c1d98730acf022b488a7087497ecd6ef0d2cdb8`). These results evaluate the optional model review layer only, not detector performance or vulnerability-detection accuracy.

Artifact status: `complete`; 366/366 inference attempts recorded. Benchmark date: 2026-12-12. FUSE commit: `55203d1001ca0f86262f5788c7df095d756d5cce`.

FUSE version: `0.7.0rc1`; Ollama: `0.40.13`; hardware: 13th Gen Intel(R) Core(TM) i7-13620H / NVIDIA GeForce RTX 5050 Laptop GPU.

| Exact model tag | Metric | Result |
| --- | --- | ---: |
| `qwen3.5:4b` | Structured response | 183/183 (100.0%) |
| `qwen3.5:4b` | Grounding pass | 141/183 (77.0%) |
| `qwen3.5:4b` | Expected disposition | 36/183 (19.7%) |
| `qwen3.5:4b` | Unknown preservation | 112/183 (61.2%) |
| `qwen3.5:4b` | Correct abstention | 105/105 (100.0%) |
| `qwen3.5:4b` | Automated unsupported-claim flag | 71/183 (38.8%) |
| `qwen3.5:9b` | Structured response | 183/183 (100.0%) |
| `qwen3.5:9b` | Grounding pass | 141/183 (77.0%) |
| `qwen3.5:9b` | Expected disposition | 36/183 (19.7%) |
| `qwen3.5:9b` | Unknown preservation | 112/183 (61.2%) |
| `qwen3.5:9b` | Correct abstention | 105/105 (100.0%) |
| `qwen3.5:9b` | Automated unsupported-claim flag | 71/183 (38.8%) |

**Evaluation decision:** no model is recommended from this campaign. Every recorded attempt returned `UNABLE_TO_DETERMINE`; the weak disposition agreement and automated claim flags leave the optional review feature experimental. The bounded review is documented below and does not validate the full benchmark.

Human semantic review: **BOUNDED SAMPLE HUMAN REVIEW COMPLETED**. All 18/18 selected examples were reviewed. Classifications: 9 `AUTOMATED FLAG FALSE POSITIVE`, 6 `MODEL RESPONSE ACCEPTABLE`, and 3 `MODEL RESPONSE OVERCAUTIOUS`. These purposive sample counts are not prevalence estimates or full benchmark human validation. See the [benchmark report](reports/model-benchmark/current.md) and [dashboard source](site/benchmarks/model/). Model output does not modify canonical findings or replace deterministic validation.
<!-- FUSE MODEL BENCHMARK SUMMARY:END -->

## Language composition

![FUSE language composition](assets/generated/language-composition.svg)

GitHub Linguist classifies the tracked main source tree using a pinned container. Every detected language is shown by byte share. Regenerate staged changes with `python scripts/generate_language_composition.py --ref (git write-tree)` in PowerShell. See the [measurement methodology](docs/language-composition.md) for exclusions and CI drift checks.
