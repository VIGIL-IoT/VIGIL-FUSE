# FUSE Formal Hardware Assurance Evaluation

| Field | Value |
|---|---|
| Status | Experimental |
| Campaign | `formal-hardware-assurance-2026-12-11` |
| Property | `FUSE-PROP-RTL-DEBUG-AUTH@1` |
**Machine-readable record:** [`formal-hardware-assurance-2026-12-11.json`](../../reports/experiments/formal-hardware-assurance-2026-12-11.json)

## Scope and interpretation

This evaluation checks whether the initial bounded debug-authorization property changes as expected on safe, mutated, and incomplete fixtures. It also measures parser behavior on five small, pinned external RTL files. External projects were copied as read-only source snapshots with license texts. Their parsing and lexical assertion inventory are not formal validation, and none is reported as secure or vulnerable.

The formal result applies only to the encoded property, source digest, bindings, assumptions, backend, and finite bound in the report. `BOUNDED_NO_COUNTEREXAMPLE` is not an unbounded proof. A counterexample violates the encoded property in the model; it does not by itself establish that the behavior is reachable in a released build or exploitable on hardware.

## Toolchain

| Tool | Observed version | Availability and use |
|---|---|---|
| Python | 3.12.10 | Windows host runtime |
| Z3 | 4.15.5, 64-bit | Custom SMT and SBY solver |
| cvc5 | 1.0.1-dev, commit `77d0bec48`, local modifications | Custom SMT and SBY solver; development build |
| Bitwuzla | 0.9.1 | Evaluation-only SMT-LIB comparison |
| Yosys | 0.71+220, commit `0717fcbab` | Local OSS CAD Suite |
| SymbiYosys | `v0.71-7-gb21f778` | Local OSS CAD Suite |
| SPIN | Not available on `PATH` | No SPIN run in this evaluation |
| MinGW GCC | 6.3.0 | Present on `PATH`; not used for the RTL formal runs |
| Clang | Not available on `PATH` | No Clang run |

Yosys, SBY, Z3, cvc5, and Bitwuzla were used from the official OSS CAD Suite release dated 2026-12-09, extracted into a user-local directory separate from the target tree after checking its digest against the official release API. No global `PATH` change was made. The suite root was supplied explicitly. On Windows, cvc5 required both the suite `bin` and `lib` directories in the child-process DLL search path. Normal scans do not download or invoke these tools. The base package and core CI do not require them.

The current [YosysHQ installation guide](https://yosyshq.readthedocs.io/projects/yosys/en/stable/getting_started/installation.html) lists a prebuilt `windows-x64` OSS CAD Suite target for Windows 10 and 11, while recommending WSL instead of a Cygwin source-build workflow. This evaluation used the prebuilt suite and did not build Yosys from source. Bitwuzla's [official build guide](https://bitwuzla.github.io/docs/install.html) describes Windows builds through MinGW-w64 or MSYS2; those standalone build paths were not exercised.

## Pinned parser-only corpus

Each source snapshot is checked against its pinned Git blob SHA-1 and source SHA-256. The full license text and its digest are retained under [`tests/fixtures/formal_hardware/licenses`](../../tests/fixtures/formal_hardware/licenses). Parsing uses the existing ANTLR SystemVerilog 4.13.2 backend. The evaluator warms parser initialization with a FUSE-owned empty module before timing source rows, then uses a corpus-only 30-second per-file budget. Regular parser calls retain the 8-second default; explicit parser budgets are capped at 30 seconds.

| Category and source | Revision, license | Parse result and time | Assertion inventory | Formal validation |
|---|---|---|---|---|
| Small Verilog, [FuseSoC blinky `blinky.v`](https://github.com/fusesoc/blinky/blob/496eae5e447151c1ca720f995d292e2e99349b22/blinky.v) | `496eae5e447151c1ca720f995d292e2e99349b22`, MIT | Full, module `blinky`; 6.357 s | No assert/assume/cover keywords or macros | `NOT_RUN` |
| RISC-V core, [Ibex `rtl/ibex_core.sv`](https://github.com/lowRISC/ibex/blob/58bb9a30d47324e51f1cb228f87a19273088ee7d/rtl/ibex_core.sv) | `58bb9a30d47324e51f1cb228f87a19273088ee7d`, Apache-2.0 | Partial, `ibex_core`; 128 directives not expanded; 17.485 s | 16 assert macros, 5 cover macros | `NOT_RUN` |
| Crypto block, [secworks AES `src/rtl/aes_core.v`](https://github.com/secworks/aes/blob/422caf0c7099b00fff748d903e5494812d4a1dde/src/rtl/aes_core.v) | `422caf0c7099b00fff748d903e5494812d4a1dde`, BSD-2-Clause | Partial, `aes_core`; 2 directives not expanded; 4.387 s | No assert/assume/cover keywords or macros | `NOT_RUN` |
| FPGA peripheral, [verilog-i2c `rtl/i2c_master.v`](https://github.com/alexforencich/verilog-i2c/blob/a65be4045e898a52e791c6ee71f8f79a7cd2e129/rtl/i2c_master.v) | `a65be4045e898a52e791c6ee71f8f79a7cd2e129`, MIT | Partial, `i2c_master`; 6 directives not expanded; 7.185 s | No assert/assume/cover keywords or macros | `NOT_RUN` |
| OpenTitan security controller, [Earl Grey alert handler](https://github.com/lowRISC/opentitan/blob/2336a558b077a7a4ca0b6823bbbeeb41c02c57e7/hw/top_earlgrey/ip_autogen/alert_handler/rtl/alert_handler.sv) | `2336a558b077a7a4ca0b6823bbbeeb41c02c57e7`, Apache-2.0 | Partial, `alert_handler`; 25 directives not expanded; 10.736 s | 23 assert macros | `NOT_RUN` |

The inventory totals 0 assertion-keyword occurrences, 0 assumption-keyword occurrences, 0 cover-keyword occurrences, 39 assertion-macro occurrences, 0 assumption-macro occurrences, and 5 cover-macro occurrences. These are lexical counts after comments and strings are removed. They do not establish that macros expand to SVA, that properties are enabled in a build, or that statements are semantically valid. Parser coverage was 1 full and 4 partial rows; all 5 emitted one top-level unit. The four partial statuses reflect unexpanded preprocessor directives. The report makes 0 external formal-validation claims.

## Controlled fixture results

All five fixture expectations matched.

| Fixture | Custom SMT | SymbiYosys | Normalized comparison |
|---|---|---|---|
| Safe guard-clearing fixture | Z3 and cvc5 `UNSAT` | Z3 and cvc5 `PASS` at the recorded bounded depth | `AGREEMENT_BOUNDED_NO_COUNTEREXAMPLE` |
| Authorization guard removed | Z3 and cvc5 `SAT` | Z3 and cvc5 `FAIL` with counterexample | `AGREEMENT_COUNTEREXAMPLE` |
| Latched authorization behavior | Z3 and cvc5 `SAT` | Z3 and cvc5 `FAIL` with counterexample | `AGREEMENT_COUNTEREXAMPLE` |
| Missing reset fixture | `UNSUPPORTED` | No SBY run | `INCONCLUSIVE` |
| Missing clock fixture | `UNSUPPORTED` | No SBY run | `INCONCLUSIVE` |

The safe fixture's custom SMT model fingerprint is `2912a661b313fae484472c0921e4fb9387eb61a38fe3acfa754a56e20f6e51ac`. The guard-removed mutation has fingerprint `7fe36bee48dcb574e6910dc82d90824a241baac30a3829388f270a2671ea9155`. For each differential row, Z3, cvc5, and Bitwuzla received matching query bytes, assumptions hash, and four-transition bound. All three agreed on both results. The SBY adapter uses a backend-specific generated-model fingerprint; the artifact records it separately rather than treating it as identical to the SMT fingerprint.

For SBY, the configured semantic bound is four transitions. Engine depth includes one priming sample for reset and `$past` validity. The output records both counts. Missing reset and clock fixtures do not become `PASS`, `UNSAT`, or a clean result.

## Solver measurements

The 8/32/64-bit rows are direct SMT-LIB modular-increment fixed-point microbenchmarks. They are not FUSE RTL-model coverage at those widths. Each width used identical query bytes across the three solvers, and all returned `UNSAT`.

| Width | Query generation | Z3 | cvc5 | Bitwuzla | Query SHA-256 prefix |
|---:|---:|---:|---:|---:|---|
| 8-bit | 0.000026 s | 0.094 s | 0.094 s | 0.080998 s | `13c1fa7162d9` |
| 32-bit | 0.000016 s | 0.203 s | 0.109 s | 0.083243 s | `3d88976e97ec` |
| 64-bit | 0.000014 s | 0.094 s | 0.109 s | 0.079131 s | `064fad0d494c` |

The FUSE state-transition case used the supported one-bit model and a four-transition bound. RTL parse took 0.011989 s, model generation took 0.000244 s, and direct Z3, cvc5, and Bitwuzla times were 0.094 s, 0.109 s, and 0.127195 s. All returned `UNSAT` with matching query fingerprint. The SBY runs returned bounded no-counterexample with Z3 in 1.594 s and cvc5 in 1.688 s. These are one-run observations on one machine; peak memory was not measured and the timings do not justify a stable solver ranking.

Bitwuzla agreed with Z3 and cvc5 on these fixtures and microbenchmarks. The small workload showed no dependable runtime advantage, so Bitwuzla remains evaluation-only and is not a FUSE runtime backend.

## Repeatability

Two consecutive runs used the same fixture expectations, model fingerprints, inventories, parser statuses, unit names, and solver outcomes. After excluding runtime and timestamp fields, both runs produced stable digest `d8970c94980c488e40c68f290dbe9e6ef95474c88a45a7e193a17ea12b69b978`. The excluded fields are listed in the machine-readable report, including per-source parser and solver/version-probe durations. No user-specific absolute toolchain path is stored in that report.

## Limits and conclusion

The corpus confirms one complete parse for a tiny Verilog module and partial top-level unit coverage for four larger modules. It exposes the current boundary at unexpanded preprocessor directives; it does not establish general SystemVerilog support, successful project elaboration, or an external security property. The controlled fixtures show that the current bounded property detects the tested guard removal and refuses to pass when reset or clock information is absent. The custom model uses two-state Boolean values; four-state X/Z semantics, asynchronous reset behavior, multiple clocks, target build selection, physical exposure, and released-device behavior are not established.

The implemented route is useful for explicit, small, bounded debug-control questions and reproducible counterexamples. Its scope and real-world validation are insufficient for default-on use. Keep the capability experimental and opt-in.
