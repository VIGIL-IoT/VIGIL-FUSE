# ADR-0012: Bounded Formal Validation

**Status:** Accepted for an experimental, opt-in implementation
**Date:** 2026-12-11

## Context

FUSE already separates discovery, structured evidence, contextualization, validation, and final assessment. Selected candidates can benefit from reproducible solver questions, but translating arbitrary RTL into a full hardware model would require preprocessing, elaboration, clock/reset semantics, hierarchy, widths, and build selection that the current analyzer does not establish.

The implementation therefore starts with an explicit, narrow one-bit sequential RTL subset and a separate synthetic Promela model. Normal scans do not invoke a solver or change finding state.

## Decision

- FUSE lowers the supported RTL subset from its own RTL IR into a small Boolean transition model. It does not expose ANTLR parser types to the formal layer.
- FUSE serializes deterministic SMT-LIB 2 with generated symbols, a SHA-256 fingerprint, and a separate JSON sidecar. The sidecar records assumptions and provenance, but no original RTL or source expressions.
- Z3 and cvc5 are independent optional CLI backends. Both receive the same query through fixed argument lists and the existing bounded host-tool runner. Disagreement is preserved rather than resolved by preference.
- SAT and UNSAT are finite-bound outcomes for the encoded model. There is no proof artifact and no automatic security finding.
- SPIN operates only on a FUSE-authored fixed Promela demonstration. Arbitrary RTL is not converted to Promela.
- Solver, adapter, and live-validation readiness are reported separately, with a derived summary.

## Solver abstraction evaluation

Direct SMT-LIB serialization was selected over PySMT as the core abstraction. The model language is deliberately small, and FUSE needs stable, reviewable solver input plus the ability to run two independent command-line solvers over identical bytes. This keeps the formula contract owned by FUSE and avoids making a solver binding part of the FUSE Python environment.

PySMT 0.10.0 was installed only in the isolated Python 3.12.10 evaluation environment alongside `z3-solver` 5.5.0.0 and `cvc5` 1.5.0. `pysmt-install --check` recognized Z3 but its cvc5 check failed when PySMT called `cvc5.Solver()` without the constructor argument required by the installed cvc5 Python binding. Direct Z3 and cvc5 executables both accepted the generated SMT-LIB and agreed on both controlled fixtures. The Python bindings are therefore not project dependencies.

## Alternatives and future tools

- **PySMT:** not selected as the core abstraction because the required serializer and two CLI backends are small, the SMT-LIB file is the audit artifact, and the tested PySMT/cvc5 Python integration had an API mismatch.
- **Bitwuzla:** defer a backend until a concrete bit-vector workload shows a useful independent comparison or performance need. It can be evaluated later against the same serialized SMT-LIB. See the [official Bitwuzla project](https://github.com/bitwuzla/bitwuzla).
- **SymbiYosys:** prefer evaluating it for broader RTL properties when FUSE can establish the selected build, frontend/preprocessor settings, and supported synthesis semantics. It offers a hardware-oriented formal flow that is more suitable than extending this restricted lowerer into an incomplete project elaborator. See the [official SymbiYosys project](https://github.com/YosysHQ/sby).
- **SPIN/Promela:** retained only as a synthetic finite-state/protocol demonstration. A future product adapter must define a separate source model and provenance contract before it can validate user evidence.

## Limitations

The RTL adapter supports one module, scalar ANSI ports, one resettable `always_ff` target, a small Boolean expression grammar, and a finite bound from 1 to 10. It rejects signed declarations, inherited packed widths, and module items beyond simple signal declarations and the selected process rather than guessing their semantics. It does not model buses, arithmetic, multiple state variables, multiple writers, preprocessing, includes, hierarchy, generated RTL, full SystemVerilog elaboration, gate-level behavior, timing, or physical exposure. Asynchronous reset events are not modeled as independent mid-trace events; the reset is constrained at state zero and the recognized procedural transition is encoded under the documented subset.

SPIN checks the fixed example only. Neither solver results nor the synthetic SPIN counterexample validate a vulnerability in a target repository. Details and exact observed outputs are in the [smoke evidence record](../experiments/formal-validation-smoke-2026-12-11.md).
