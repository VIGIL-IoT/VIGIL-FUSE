# Bounded Formal Validation Smoke Record

**Date:** 2026-12-11
**Base SHA:** `61656f742332f4a5eaa50df9bd44ae54eb785fcc`
**Branch:** `codex/formal-validation`

This record captures controlled smoke runs for the experimental implementation. Solver durations are single-run observations, not benchmarks.

## Solver environment

- Project-local Python environment: Python 3.12.10.
- Z3 CLI: 5.5.0, official Windows x64 package SHA-256 `973a2821a7df4e4f2df78ca689f8380cad98a7a119f4449f80aa141d6001ee5a`.
- cvc5 CLI: 1.5.0, official Windows x64 package SHA-256 `0a7a62acbe96f09834ff1b537594a7d459ad96db0cd722eaf85456515ad80043`.
- Evaluation-only Python packages: `z3-solver` 5.5.0.0, cvc5 1.5.0, and PySMT 0.10.0. The cvc5 Python plugin check failed in PySMT; the standalone cvc5 CLI passed.
- The official [SPIN source repository](https://github.com/nimble-code/Spin) was pinned at `e21106ff7e58afe79275b3ca10179556afa97aa2`. It built as SPIN 6.5.3 under WSL with GCC 13.3.0 and Bison 3.8.2. The FUSE Windows CLI run used the repository's official SPIN 6.5.2 x64 archive; the archive SHA-256 was `8b411c23d2d05db8c26fddc30729e021977b0411d8fa4f0e8115ea9a7b9c9b70`.
- The SPIN CLI run used Cygwin 3.6.12 and Cygwin GCC 14.4.0 from an isolated temporary root. Cygwin Setup 2.941's detached signature was verified against the published Cygwin key fingerprint `56405CF6FCC81574682A5D561A698DE9E2E56300`; its signed package metadata verified the package hashes. The official [Cygwin installation guide](https://cygwin.com/install.html) describes the signed setup/package flow.

## RTL-to-SMT cross-solver results

The `formal-validate-rtl` CLI ran each fixture with bound 4 and both local solver executables. The command emitted separate `.smt2` and JSON files in the system temporary directory.

| Fixture | Fixture SHA-256 | FUSE result | Z3 | cvc5 | Query SHA-256 | SMT-LIB bytes | Z3 seconds | cvc5 seconds |
| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `guard_clearing.sv` | `d3dbf6a8579c0c417a1aeefad6182334979fa99407baf69e59f9101cf5906a98` | `UNSAT` | `UNSAT` | `UNSAT` | `2912a661b313fae484472c0921e4fb9387eb61a38fe3acfa754a56e20f6e51ac` | 1406 | 0.120177 | 0.088655 |
| `guard_latched.sv` | `f2823f30acab1e75b638915b21fc9a662b6e0cc886c9aab281333a08394d68b4` | `SAT` | `SAT` | `SAT` | `ec4d6e069fe8cbd3a1af5c7074cbff454e5ae59336562240e138dafb412d84fd` | 1318 | 0.277588 | 0.223680 |

The `UNSAT` fixture assigns `debug_enable` only while `auth_ok` is true. The `SAT` fixture latches a prior authorized `debug_req` and can retain it when the guard is false. These outcomes validate the stated encoding and bound only. They do not establish a property for arbitrary RTL, an effective build, or a deployed device.

## SPIN result

The `formal-spin-demo` CLI completed using SPIN 6.5.2 and Cygwin GCC 14.4.0. It returned exit code 0 and status `COUNTEREXAMPLE`, with no diagnostic code. The model digest was `5ce06e7c8ca2fcb98bbd79b7733271f77cebe6ff92d9e94bea2630bb454df002`. SPIN found the intentionally unsafe transition to `DEBUG_ALLOWED` before `authentication_succeeded`.

A separate WSL build from the pinned official source commit reported SPIN 6.5.3. That source-build check and the Windows CLI run are different artifacts and are reported separately.

## Scope not measured

No full real-world RTL corpus, OpenTitan formal property, performance benchmark, memory benchmark, Bitwuzla run, or SymbiYosys run was performed. The formal RTL subset remains experimental. The ordinary scanner and its findings were not changed by these smoke commands.
