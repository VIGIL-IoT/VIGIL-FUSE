# Bounded Formal Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in RTL bounded-checking prototype with reproducible SMT-LIB, two optional solver backends, and a synthetic SPIN model.

**Architecture:** Lower a narrow SystemVerilog fragment from FUSE-owned `RTLUnitIR` into a bounded one-bit transition model. Serialize one deterministic SMT-LIB problem, run installed Z3/cvc5 executables through FUSE's bounded process runner, and emit a separate result sidecar. Keep Promela/SPIN synthetic and separate.

**Tech Stack:** Python 3.11+, existing ANTLR SystemVerilog parser and RTL IR, standard-library SMT-LIB serialization, optional Z3/cvc5 CLI, optional SPIN plus C compiler, pytest.

**Spec:** `docs/superpowers/specs/2026-12-11-bounded-formal-validation-design.md`

**Execution:** Native, because the model, lowering, solver adapters, and sidecar interfaces are tightly coupled and require one consistent interpretation of bounds and result semantics.

## Files and responsibilities

- Create `src/vigil_fuse/formal_validation.py` for model types, bounded SMT-LIB serialization, solver adapters, result semantics, and artifact validation.
- Create `src/vigil_fuse/rtl_formal.py` to lower the documented supported subset from `RTLUnitIR` without importing ANTLR types.
- Create `src/vigil_fuse/promela_validation.py` for the synthetic FSM model and bounded SPIN invocation.
- Modify `src/vigil_fuse/cli.py` for an opt-in formal command and doctor readiness reporting.
- Modify `src/vigil_fuse/support-matrix.json` and the formal/RTL documentation to label this feature experimental and state its limits.
- Add focused tests under `tests/test_formal_validation.py`, `tests/test_rtl_formal.py`, `tests/test_promela_validation.py`, and doctor/CLI tests.
- Add `docs/decisions/ADR-0012-bounded-formal-validation.md` with tool and architecture decisions.

## Task 1: Define the bounded model and SMT-LIB contract

- [x] Add a failing test for stable symbol mapping, bit-vector declarations, bound expansion, and formula fingerprinting.
- [x] Add a failing test that only declared input ports can vary, reset is constrained active at time zero, and the property is checked at time zero plus each later step.
- [x] Add a failing test that an unmodeled internal signal is rejected rather than treated as a free input.
- [x] Add a failing test for invalid bounds, variable counts, formula size, and unsupported widths.
- [x] Implement immutable Boolean expression, assignment, transition-system, and property types in `formal_validation.py`.
- [x] Implement deterministic SMT-LIB generation using one-bit bit-vectors, explicit initial reset value, per-step inputs, and the existential violation property.
- [x] Run `python -m pytest -q tests/test_formal_validation.py` and confirm the generated query parses in the repository's own deterministic assertions.

## Task 2: Lower supported RTL IR

- [x] Add a failing test for reset-to-zero plus guard-controlled assignment yielding a supported transition model.
- [x] Add a failing test that an always-enforced guard has no counterexample through the configured bound, while a latch-on-auth pattern has a finite counterexample.
- [x] Add negative tests for conditional/preprocessor tokens, unsupported RHS expressions, multiple writers, missing reset, and packed buses wider than one bit.
- [x] Implement the bounded statement/condition walk in `rtl_formal.py` over `RTLUnitIR.syntax` and its normalized tokens only.
- [x] Run `python -m pytest -q tests/test_rtl_formal.py tests/test_antlr_rtl_parser.py`.

## Task 3: Add bounded Z3 and cvc5 adapters

- [x] Add failing tests for exact `sat`, `unsat`, and `unknown` parsing; malformed output; nonzero exit; timeout; output-limit error; missing binary; and disagreement.
- [x] Implement local CLI adapters using `resolve_host_executable`, `inspect_tool_version`, and `run_bounded_host_tool`, with fixed argument arrays, temporary SMT-LIB files, bounded runtime/output, and no shell.
- [x] Implement optional counterexample value retrieval with generated SMT symbols and bounded parsing.
- [x] Test adapters with bounded host-tool doubles and run official Z3/cvc5 cross-solver CLI cases.
- [x] Run `python -m pytest -q tests/test_formal_validation.py`.

## Task 4: Add artifact and CLI surface

- [x] Add failing tests for a JSON sidecar that links a supplied candidate identifier without changing a `Finding`, excludes raw source/expressions, and records hashes, assumptions, bound, solver provenance, and status.
- [x] Add a `formal-validate-rtl` CLI command that accepts an explicit source file, target signal, guard signal, bound, solver choice, candidate ID, and output path.
- [x] Require successful ANTLR parsing and a supported IR lowering; otherwise emit a bounded `UNSUPPORTED` artifact and non-clean process exit.
- [x] Write deterministic `.smt2` plus JSON output using existing safe path/write helpers; do not add normal scan-time network or target execution.
- [x] Run focused CLI, safety, parse-resilience, and artifact tests.

## Task 5: Add synthetic Promela/SPIN prototype

- [x] Add tests for deterministic Promela output, explicit assumptions, the safety assertion, and missing-tool outcomes.
- [x] Implement a fixed three-state authorization FSM; do not translate arbitrary RTL.
- [x] Invoke SPIN and its generated C verifier only through fixed bounded commands; require a discovered C compiler and record both versions.
- [x] Run the synthetic check with an official upstream SPIN binary and local compiler; the FUSE CLI returned the expected counterexample status.

## Task 6: Doctor, support matrix, ADR, and documentation

- [x] Add doctor tests for independent binary/version/adapter/validation stages and one derived summary, including missing tools.
- [x] Add Z3, cvc5, SPIN, and C-compiler readiness without making optional tools a core scanner requirement.
- [x] Add formal capabilities to the support matrix and document the command, result semantics, bit-width restriction, timeouts, and unsupported cases.
- [x] Add ADR-0012 with the PySMT, direct SMT-LIB, SPIN, Bitwuzla, and SymbiYosys evaluation.
- [x] Run focused formal, RTL, doctor, docs, and packaging checks.

## Task 7: Empirical validation and final review

- [x] Verify local solver/compiler versions and run the same guard-safe and guard-bypass problems through Z3 and cvc5.
- [x] Verify solver agreement and record exact input fingerprints, bounds, versions, and runtime; do not claim benchmark performance from a smoke test.
- [x] Run the synthetic SPIN model and record the C compiler/version.
- [x] Run `python -m ruff check src tests scripts`, `python -m mypy`, `python -m pytest -q`, `python scripts/validate_docs.py`, and a wheel/package smoke check.
- [x] Inspect final diff and ensure no binaries, caches, credentials, or target source are committed.
- [x] Commit coherent implementation slices and push the tested `codex/formal-validation` branch; open a draft PR only after the branch is reviewable.

## Final review outcome

The fresh whole-branch review found no Critical issues and five Important RTL/formula-boundary issues. They were fixed in `765457e` with focused regressions. One Minor remains deferred: counterexample-query augmentation can exceed the nominal 64 KiB SMT input cap by a small bounded amount.

Final full-suite result: 1,646 passed, 21 skipped, and 331 subtests passed. The clean installed-wheel smoke passed with 1,644 passed, 23 skipped, and 331 subtests passed. Ruff, mypy, documentation validation, and wheel/sdist builds passed.

## Review focus

- Formula correctly models transition priority, reset initialization, and the distinction between `SAT`, `UNSAT`, `UNKNOWN`, `TIMEOUT`, and unsupported input.
- The lowerer refuses ambiguous or unsupported RTL instead of silently dropping behavior.
- Solver commands cannot be controlled by target source, and all external work is bounded.
- JSON/SMT artifacts are deterministic, bounded, and free of raw source expressions.
- Optional tool absence does not affect ordinary `scan` or the core test suite.
