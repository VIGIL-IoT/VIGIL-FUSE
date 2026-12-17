# FUSE project benchmark

Generated: 2026-12-13T19:13:28+00:00
FUSE: `0.7.0rc2` at `fc7890eb297a7fa39d343c10c67659cbde544f97`
Distribution measured: `installed` (pypi wheel `vigil fuse-0.7.0rc2-py3-none-any.whl` (1,055,641 bytes, SHA-256 `418603921ca1d7a4b1fa888dc32051dea1e50fe7247ea387f421b37e57bd28ac`; https://pypi.org/project/vigil-fuse/0.7.0rc2/))
Benchmark harness: `f3d870f038c5763d2570ee89ae529ea63b6f221d`; source tree `b42f6befa16adfdc8925cc74f63fe4bda3531e86`.
Machine: Windows / AMD64 / Intel64 Family 6 Model 186 Stepping 2, GenuineIntel / 10 physical, 16 logical cores / 23.64 GiB memory / Python 3.14.7
Benchmark method `1.2.0`; corpus `1.0.0` (a5d859d42a26ddd49dca2dbc266d088c00bc4f9b70dfa511393faa1eb876435e); 6 pinned repositories and 6 measured scopes.
Total scanned: 18,005 files and 114,514,690 bytes (109.210 MiB)
Median across repository scopes: 147.0 files/s and 1.1 MiB/s (N=6).
Size-weighted aggregate: 229.3 files/s across summed scope medians.
This purposive engineering cohort does not estimate real-world security accuracy. Candidate observations are not confirmed vulnerabilities.

## Engine measurements

| Repository | Files | Bytes | Skipped | Median | Files/s | MiB/s | Peak sampled process RSS (MiB) | Candidate observations | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| mynewt-core | 3,354 | 22,517,374 | 1 | 19.803 s | 169.4 | 1.1 | 81.92 | 0 | partial |
| mbedtls | 121 | 2,978,642 | 0 | 3.245 s | 37.3 | 0.9 | 73.39 | 0 | completed |
| openthread | 909 | 13,109,413 | 0 | 7.291 s | 124.7 | 1.7 | 75.86 | 5 | completed |
| esp-iot-solution | 3,886 | 38,454,181 | 2 | 16.669 s | 233.1 | 2.2 | 92.52 | 30 | partial |
| home-assistant-core | 94 | 1,807,131 | 0 | 3.437 s | 27.4 | 0.5 | 89.35 | 12 | completed |
| verilator | 9,641 | 35,647,949 | 0 | 28.079 s | 343.4 | 1.2 | 115.19 | 3 | completed |

Each scope used 1 warmups and 3 measured repetitions with a 900.000 s timeout; network access and optional external analyzers were disabled. Process-tree RSS was sampled every 20 ms and can miss shorter peaks.
Candidate observations are unadjudicated engineering telemetry, not vulnerability counts or security accuracy.

### Pinned repository provenance

| Repository | Purpose | Commit | License identifier | License file |
|---|---|---|---|---|
| apache/mynewt-core | Mynewt kernel and system code; hardware and target definitions; networking and NimBLE components | `73c201517aae919ce521f73177d8a91099f6a539` | `Apache-2.0` | `LICENSE` |
| Mbed-TLS/mbedtls | TLS and cryptographic library source; public headers and configuration; programs and examples | `03e1438089654fb884ac48e0f3cd0049cfe2c102` | `NOASSERTION` | `LICENSE` |
| openthread/openthread | OpenThread protocol implementation; platform and example code; public headers and build configuration | `1f6c3ad43306f037dda60cd3e39998772016be10` | `BSD-3-Clause` | `LICENSE` |
| espressif/esp-iot-solution | ESP-IDF components and examples; project configuration and component manifests; board and peripheral integration code | `35b831cfa84d132d66cb88f7b6f131632ed4f726` | `Apache-2.0` | `LICENSE` |
| home-assistant/core | Home Assistant core runtime and MQTT integration; Python dependency metadata; GitHub Actions workflows | `90965000d71f655ebe5c3338da39760627fd3aac` | `Apache-2.0` | `LICENSE.md` |
| verilator/verilator | C++ simulator implementation and internal headers; SystemVerilog regression inputs; GitHub Actions workflows | `2fdcf27f4e83d4978cdb2a2ea3aa934f4d011f4a` | `NOASSERTION` | `LICENSE` |

`NOASSERTION` is GitHub's license API result for the pinned commit and does not state a license conclusion.

### CLI startup overhead

One warmup and five measured direct console-script launches per command. Wall time includes process creation, import, and output handling.

| Command | Status | Warmups | Runs | Median | Min | Max | MAD |
|---|---|---:|---:|---:|---:|---:|---:|
| `vigil-fuse --version` | PASS | 1 | 5 | 0.864 s | 0.848 s | 0.986 s | 0.016 s |
| `vigil-fuse --help` | PASS | 1 | 5 | 0.872 s | 0.819 s | 0.949 s | 0.041 s |

## Controlled security coverage

Cases: 76. Supported: 20. Partial: 56. Expected abstentions: 17. Unsupported: 1.
Expected signal matches: 58 of 59 eligible controlled cases.

| Fixture outcome | Cases | Share |
|---|---:|---:|
| abstained | 17 | 22.4% |
| pass | 58 | 76.3% |
| unsupported | 1 | 1.3% |

| Maturity level | Cases |
|---:|---:|
| 1 | 57 |
| 2 | 19 |

Controlled deterministic fixture outcomes describe exercised signals and abstentions; they are not vulnerability accuracy or field precision. Maturity levels 0-5 describe evidence and validation depth, not probability or accuracy.

## Declared capability coverage

Declared capability labels describe scope and execution class. They are not a measured language-support rate or security score.

| Capability | Label | Execution classes |
|---|---|---|
| attack-paths.graph-query | experimental | NATIVE |
| benchmark.independent | experimental | NATIVE |
| binary.deep-intelligence | experimental | PASSIVE EXTERNAL |
| build-context.esp-idf | experimental | NATIVE |
| build-context.platformio | experimental | NATIVE |
| build-context.zephyr | experimental | NATIVE |
| ci.github-actions-static | basic | NATIVE |
| correlation.cross-layer | experimental | NATIVE |
| crypto.exposure | experimental | NATIVE, ACTIVE VALIDATION |
| cyber-physical.reachability | experimental | NATIVE |
| dependency.function-reachability | experimental | PASSIVE EXTERNAL |
| evidence.graph-v1 | experimental | NATIVE |
| firmware.compiled-binary-analysis | experimental | NATIVE |
| firmware.rootfs-intelligence | experimental | PASSIVE EXTERNAL |
| firmware.signature-identification | experimental | NATIVE |
| flight.cfe-bus | experimental | NATIVE |
| flight.radiation-indicators | experimental | NATIVE |
| formal.bounded-rtl-validation | experimental | NATIVE |
| formal.promela-synthetic-demo | experimental | NATIVE |
| hardware.bom-advisory-review | experimental | NATIVE |
| hardware.digital-twin | experimental | NATIVE |
| hardware.external-memory-bus-candidates | experimental | NATIVE |
| hardware.hbom-import | experimental | NATIVE |
| hardware.kicad-netlist-debug-candidates | experimental | NATIVE |
| hardware.presence-inventory | detected | NATIVE |
| hardware.rtl-security-analysis | experimental | NATIVE |
| history.git-secrets | experimental | NATIVE |
| inventory.compilation-database | detected | NATIVE |
| inventory.esp-idf-lock | experimental | NATIVE |
| inventory.firmware-candidates | detected | NATIVE |
| inventory.sbom-advisories | basic | NATIVE |
| inventory.sbom-detected | detected | NATIVE |
| policy.rego | experimental | NATIVE |
| producer.federation | experimental | PASSIVE EXTERNAL |
| product.vex-context | experimental | NATIVE |
| project.identity | experimental | NATIVE |
| runtime.evidence | experimental | NATIVE |
| runtime.lab-validation | planned | PLANNED |
| software.cicd | basic | PASSIVE EXTERNAL |
| software.codeql | experimental | PASSIVE EXTERNAL |
| software.container | experimental | PASSIVE EXTERNAL |
| software.dependencies | partial | PASSIVE EXTERNAL |
| software.iac | experimental | PASSIVE EXTERNAL |
| software.native | basic | NATIVE |
| software.secrets | partial | PASSIVE EXTERNAL |
| software.semgrep | experimental | PASSIVE EXTERNAL |
| source.clang-semantic | experimental | NATIVE |
| source.embedded-linux | basic | NATIVE |
| source.esp-idf | basic | NATIVE |
| source.generic | basic | NATIVE |
| source.matlab | experimental | NATIVE |
| source.rtl | experimental | NATIVE |
| source.semantic-flow | experimental | PASSIVE EXTERNAL |
| source.zephyr | basic | NATIVE |
| supply-chain.provenance-subject | experimental | NATIVE |
| tls.endpoint-validation | experimental | ACTIVE VALIDATION |

## RTL parser comparison

RTL corpus `project-rtl-v2@f78abb4938f4cdd7c2f09f05dd288f90934dac0efcbbed08389f3d783ff27d2c`, hash `f78abb4938f4cdd7c2f09f05dd288f90934dac0efcbbed08389f3d783ff27d2c`; 23 selected files across three bounded cohorts.
Parse state and extraction counts are reported per cohort. They do not establish parser equivalence or full SystemVerilog grammar support.

| Cohort | Parser | Files | Parse states | Syntax diagnostics | Units | Modules | Ports | Signals | Assignments | Conditions | Processes | Instances | Security evidence | Runtime (ms) |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Maintained parser fixtures | NATIVE | 18 | partial=18 | 0 | 17 | 16 | 47 | 112 | 32 | 15 | 6 | 2 | 9 | 16.616 |
| Maintained parser fixtures | ANTLR | 18 | full=11, partial=7 | 3 | 17 | 16 | 47 | 112 | 28 | 15 | 6 | 2 | 7 | 4704.123 |
| Small real RTL designs | NATIVE | 4 | partial=4 | 0 | 4 | 4 | 143 | 1,807 | 147 | 16 | 5 | 4 | 2 | 286.996 |
| Small real RTL designs | ANTLR | 4 | full=1, partial=3 | 0 | 3 | 3 | 43 | 953 | 147 | 16 | 5 | 4 | 2 | 20229.468 |
| Bounded OpenTitan alert-handler source | NATIVE | 1 | partial=1 | 0 | 1 | 1 | 20 | 70 | 1 | 0 | 0 | 9 | 0 | 20.551 |
| Bounded OpenTitan alert-handler source | ANTLR | 1 | partial=1 | 0 | 1 | 1 | 20 | 70 | 1 | 0 | 0 | 9 | 0 | 7652.315 |

### Structural count differences

Delta is ANTLR count minus native count. Counts describe each parser's output and do not classify a parser as correct.

| Cohort | Structure | Native | ANTLR | Delta |
|---|---|---:|---:|---:|
| Maintained parser fixtures | modules | 16 | 16 | 0 |
| Maintained parser fixtures | ports | 47 | 47 | 0 |
| Maintained parser fixtures | signals | 112 | 112 | 0 |
| Maintained parser fixtures | assignments | 32 | 28 | -4 |
| Maintained parser fixtures | processes | 6 | 6 | 0 |
| Maintained parser fixtures | instances | 2 | 2 | 0 |
| Small real RTL designs | modules | 4 | 3 | -1 |
| Small real RTL designs | ports | 143 | 43 | -100 |
| Small real RTL designs | signals | 1,807 | 953 | -854 |
| Small real RTL designs | assignments | 147 | 147 | 0 |
| Small real RTL designs | processes | 5 | 5 | 0 |
| Small real RTL designs | instances | 4 | 4 | 0 |
| Bounded OpenTitan alert-handler source | modules | 1 | 1 | 0 |
| Bounded OpenTitan alert-handler source | ports | 20 | 20 | 0 |
| Bounded OpenTitan alert-handler source | signals | 70 | 70 | 0 |
| Bounded OpenTitan alert-handler source | assignments | 1 | 1 | 0 |
| Bounded OpenTitan alert-handler source | processes | 0 | 0 | 0 |
| Bounded OpenTitan alert-handler source | instances | 9 | 9 | 0 |

### Pinned external RTL source records

| Cohort | Source | Repository | Revision | License |
|---|---|---|---|---|
| Small real RTL designs | `blinky.v` | fusesoc/blinky | `496eae5e447151c1ca720f995d292e2e99349b22` | MIT |
| Small real RTL designs | `rtl/ibex core.sv` | lowRISC/ibex | `58bb9a30d47324e51f1cb228f87a19273088ee7d` | Apache-2.0 |
| Small real RTL designs | `src/rtl/aes core.v` | secworks/aes | `422caf0c7099b00fff748d903e5494812d4a1dde` | BSD-2-Clause |
| Small real RTL designs | `rtl/i2c master.v` | alexforencich/verilog-i2c | `a65be4045e898a52e791c6ee71f8f79a7cd2e129` | MIT |
| Bounded OpenTitan alert-handler source | `hw/top earlgrey/ip autogen/alert handler/rtl/alert handler.sv` | lowRISC/opentitan | `2336a558b077a7a4ca0b6823bbbeeb41c02c57e7` | Apache-2.0 |

The small real RTL sources are pinned snapshots whose Git blob hashes are checked before parsing. The OpenTitan cohort contains one bounded alert-handler file; no whole-repository scan is implied.

## Formal validation

Evidence: [`docs/releases/0.7-formal-validation.md`](https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/f3d870f038c5763d2570ee89ae529ea63b6f221d/docs/releases/0.7-formal-validation.md), SHA-256 `8f9403ae71f7f9c4a1867ff234b6e56bf50af5ff078473c0c3911b9690c8b407` at harness SHA `f3d870f038c5763d2570ee89ae529ea63b6f221d`; tested FUSE SHA `fc7890eb297a7fa39d343c10c67659cbde544f97`.
Selected regression: 9 modules; 173 passed, 0 failed, 0 skipped in 13.99 s. Bound: 4 transitions.
Solver agreement: 3/3 comparable cases; 2 inconclusive cases are excluded from agreement counts.
Bounded outcomes apply only to the recorded one-bit transition models, assumptions, synchronous reset, and four-transition bound. Bounded no-counterexample is not an unbounded proof or a statement about released hardware. Per-case solver runtime and trace artifact sizes were not reported in the exact-RC2 evidence and remain null.

| Fixture | Backend | Bound | Outcome | Runtime | Trace produced | Artifact bytes |
|---|---|---:|---|---:|---|---:|
| `debug control.sv` | custom smt z3 | 4 | `UNSAT` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control.sv` | custom smt cvc5 | 4 | `UNSAT` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control.sv` | symbiyosys z3 | 4 | `BOUNDED NO COUNTEREXAMPLE` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control.sv` | symbiyosys cvc5 | 4 | `BOUNDED NO COUNTEREXAMPLE` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control unguarded.sv` | custom smt z3 | 4 | `SAT` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control unguarded.sv` | custom smt cvc5 | 4 | `SAT` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control unguarded.sv` | symbiyosys z3 | 4 | `COUNTEREXAMPLE FOUND` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control unguarded.sv` | symbiyosys cvc5 | 4 | `COUNTEREXAMPLE FOUND` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `guard latched.sv` | custom smt z3 | 4 | `SAT` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `guard latched.sv` | custom smt cvc5 | 4 | `SAT` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `guard latched.sv` | symbiyosys z3 | 4 | `COUNTEREXAMPLE FOUND` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `guard latched.sv` | symbiyosys cvc5 | 4 | `COUNTEREXAMPLE FOUND` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no reset.sv` | custom smt z3 | 4 | `UNSUPPORTED` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no reset.sv` | custom smt cvc5 | 4 | `UNSUPPORTED` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no reset.sv` | symbiyosys z3 | 4 | `NOT RUN` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no reset.sv` | symbiyosys cvc5 | 4 | `NOT RUN` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no clock.sv` | custom smt z3 | 4 | `UNSUPPORTED` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no clock.sv` | custom smt cvc5 | 4 | `UNSUPPORTED` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no clock.sv` | symbiyosys z3 | 4 | `NOT RUN` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
| `debug control no clock.sv` | symbiyosys cvc5 | 4 | `NOT RUN` | NOT_REPORTED | NOT_REPORTED | NOT_REPORTED |
Model-incomplete fixture: `NOT REPRESENTED`.

## Active validation policy

Authorization policy invariants: 5/5 passed, 0 failed.
Five deterministic authorization invariants ran locally against synthetic .invalid origins. They exercise policy parsing only and do not make a network connection, invoke Docker, or measure attack detection.
Live target runs in this benchmark: 0.
Historical TLS lab record: `DOCUMENTED INCOMPLETE`; authorization documented as authorized; image digest documented as verified; protocol observations not retained; runtime not retained.

| Policy case | Expected | Observed | Status |
|---|---|---|---|
| valid-authorization | ACCEPTED FOR EXACT SCOPE | ACCEPTED FOR EXACT SCOPE | PASS |
| missing-authorization | REJECTED | REJECTED: Authorization document fields are invalid | PASS |
| expired-authorization | REJECTED | REJECTED: Authorization has expired | PASS |
| wrong-target-scope | REJECTED | REJECTED: Authorization target scope does not match the requested target | PASS |
| scope-digest-mismatch | REJECTED | REJECTED: Authorization target scope is invalid | PASS |

## Other sections

- Active validation: `PASS`. Five deterministic authorization invariants ran locally against synthetic .invalid origins. They exercise policy parsing only and do not make a network connection, invoke Docker, or measure attack detection.
- Determinism: `PASS` across 6 scopes; manifest, finding IDs, coverage, and normalized reports are tracked independently.
- Report generation: JSON `PASS`, TXT `PASS`, SARIF `PASS`, PDF `PASS`.
- Packaging: `PASS`; wheel 1,055,641 bytes, sdist 1,234,913 bytes.
- Cross-release comparison: `MEASURED`; summed medians were 67.556 s on 0.6.0 and 78.523 s on 0.7.0rc2, so the candidate was 16.2% slower. Baseline/candidate ratio 0.860. Both installed wheels ran on the same host, Python version, pinned source commits, scan patterns, and offline core-only configuration. Only scopes with identical selected file counts, byte counts, and skip counts are compared.

## Platform matrix

| Platform | Tests | Wheel install | Core scan | Doctor | pip check |
|---|---|---|---|---|---|
| windows | PASS | PASS | PASS | PASS | PASS |
| linux | PASS | PASS | PASS | PASS | PASS |
| macos | PASS | PASS | PASS | PASS | PASS |

### Optional extra installation checks

| Extra | Clean install | Campaign evidence |
|---|---|---|
| `antlr` | NOT_TESTED | ANTLR parser ran in the RTL comparison; a clean extra install was not run. |
| `cliui` | NOT_TESTED | No clean extra install was run. |
| `matlab` | NOT_TESTED | No clean extra install was run. |
| `esp-idf` | NOT_TESTED | No clean extra install was run. |
| `research` | NOT_TESTED | No clean extra install was run. |

### Dedicated doctor and failure semantics cohorts

Hosted doctor smoke checks passed on Windows, Linux, and macOS. The following dedicated controlled cohorts were NOT_RUN in this project benchmark:

| Cohort | Status |
|---|---|
| Doctor state cases for missing tools, NOT_PROBED, unreachable Docker, and absent models | NOT_RUN |
| Optional analyzer timeout, unavailable, unsupported, failed, and zero finding distinctions | NOT_RUN |
| Zero findings with complete, partial, unavailable, or unsupported coverage | NOT_RUN |
| Malformed RTL/JSON, corrupt binary, invalid config, oversized input, timeout, and cancellation cleanup | NOT_RUN |

### Hosted Python matrix checks

| Platform | Python | Job | Status | Evidence |
|---|---:|---|---|---|
| linux | 3.11 | tests | PASS | [Tests on ubuntu-latest / Python 3.11](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009819828) |
| linux | 3.11 | wheel smoke | PASS | [Wheel install on ubuntu-latest / Python 3.11](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009819973) |
| linux | 3.12 | tests | PASS | [Tests on ubuntu-latest / Python 3.12](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009819966) |
| linux | 3.12 | wheel smoke | PASS | [Wheel install on ubuntu-latest / Python 3.12](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009819954) |
| linux | 3.13 | tests | PASS | [Tests on ubuntu-latest / Python 3.13](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009820228) |
| linux | 3.13 | wheel smoke | PASS | [Wheel install on ubuntu-latest / Python 3.13](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009820061) |
| linux | 3.14 | tests | PASS | [Tests on ubuntu-latest / Python 3.14](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009820112) |
| linux | 3.14 | wheel smoke | PASS | [Wheel install on ubuntu-latest / Python 3.14](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009820172) |
| macos | 3.11 | tests | PASS | [Tests on macos-latest / Python 3.11](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009819846) |
| macos | 3.12 | wheel smoke | PASS | [Wheel install on macos-latest / Python 3.12](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009820040) |
| windows | 3.11 | tests | PASS | [Tests on windows-latest / Python 3.11](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009819982) |
| windows | 3.12 | wheel smoke | PASS | [Wheel install on windows-latest / Python 3.12](https://github.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/49091815200/job/151009819957) |

The hosted checks ran at `fc7890eb297a7fa39d343c10c67659cbde544f97`; the recorded FUSE source tree is `b42f6befa16adfdc8925cc74f63fe4bda3531e86`.

No composite FUSE score is calculated.

## Charts

![Files per second by repository](charts/scan-throughput.svg)

![MiB per second by repository](charts/scan-mib-throughput.svg)

![Scan time versus source size](charts/scan-time-vs-size.svg)

![Sampled process memory by repository](charts/memory-by-repository.svg)

![CLI startup overhead](charts/startup-overhead.svg)

![Controlled fixture outcomes](charts/controlled-coverage.svg)

![Controlled fixture maturity](charts/coverage-maturity.svg)

![Declared capability labels](charts/capability-labels.svg)

![RTL parser coverage states](charts/rtl-parser-comparison.svg)

![RTL extracted structure comparison](charts/rtl-structure-comparison.svg)

![RTL parser runtime by cohort](charts/rtl-runtime.svg)

![Comparable 0.6 and 0.7 core scan times](charts/release-comparison.svg)

![Published wheel size by release](charts/release-package-size.svg)

![Bounded formal outcomes](charts/formal-outcomes.svg)

![Report generation size and time](charts/report-generation.svg)

![Platform and Python checks](charts/platform-matrix.svg)
