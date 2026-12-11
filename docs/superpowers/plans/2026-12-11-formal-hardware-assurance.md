# Formal Hardware Assurance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task by task. Steps use checkbox syntax for tracking.

**Goal:** Extend FUSE's opt-in bounded RTL validation with a normalized property and backend contract, a temporary-workspace Yosys/SymbiYosys route, reproducible traces, and empirical corpus evidence. The host tools are time- and output-bounded but do not run in an OS sandbox.

**Architecture:** Keep the current FUSE-owned SMT route for its explicit one-bit subset, add a property catalog and normalized artifact, then delegate broader supported RTL BMC to an optional SBY adapter. Findings remain immutable. External tool output becomes compact evidence only after provenance, bounds, assumptions, and trace parsing are validated.

**Tech Stack:** Python 3.11+, existing FUSE RTL IR and parser, SMT-LIB, Z3, cvc5, optional Yosys/SymbiYosys and Bitwuzla, pytest, Ruff, mypy, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-11-formal-hardware-assurance-design.md` (derived from the provided user brief).

## Global Constraints

- The prior formal-validation work merged as PR #68, and the assurance foundation merged as PR #70. This evaluation branch starts at the verified PR #70 merge commit `1170a5b78437eee3023e8f539b4c8cd58765f845`. The user explicitly directed this work to be merged to `main`; publish through a normal PR and merge only after required checks pass. Do not rewrite history or bypass branch protections.
- Formal execution remains explicit and opt-in. Ordinary scans never invoke external solvers.
- No target build scripts, downloaded source-controlled tools, or generated permanent edits to target repositories.
- Bound source size, parser work, generated harness and query size, wall-clock time, stdout/stderr, trace size, and retained signals.
- Never map a bounded PASS/UNSAT result to an unbounded security proof.
- Preserve SAT/UNSAT or SBY-native status, assumptions, method, bound, backend versions, and model fingerprints.
- Unsupported or incomplete models remain inconclusive. No finding is modified or marked safe by formal results.
- No heavy solver requirement in the base install or every OS/Python CI job.

## Review Focus

- Clock and reset polarity, timing, and `$past` alignment between custom SMT and SBY. Tests must compare the same property on `guard_latched.sv` and `guard_clearing.sv`.
- Bounded PASS versus proof. Tests must assert the normalized bounded status is not `PROPERTY_PROVEN`.
- Four-state and unknown input semantics. Tests must ensure X/Z or incomplete models do not become pass results.
- Candidate/property applicability must use structural evidence and binding checks, not only signal names. Tests must reject name-only candidates and mismatched source paths.
- Malformed VCD, oversized output, timeouts, and solver disagreement. Tests must preserve bounded resource behavior and reject ambiguous traces.

---

### Task 1: Define normalized contract and versioned properties

**Files:**
- Create: `src/vigil_fuse/formal_contracts.py`
- Test: `tests/test_formal_contracts.py`
- Modify: `src/vigil_fuse/formal_validation.py` only where an adapter is needed

**Interfaces:**
- Produces: immutable `FormalOutcome`, `PropertyDefinition`, `PropertyBinding`, `FormalBackendRun`, and `FormalValidationArtifact` values plus a deterministic property registry.
- Initial property ID: `FUSE-PROP-RTL-DEBUG-AUTH@1`, with explicit target, guard, clock, reset, method, and assumptions.

- [x] Write tests for stable property IDs/metadata, exact bindings, missing structural evidence, and bounded-versus-proof outcome mapping.
- [x] Run `python -m pytest tests/test_formal_contracts.py -q`; expected new tests fail because the contract is absent.
- [x] Implement the minimal typed contract and registry. Include a second metadata-only property only if its applicability conditions are explicit and falsifiable.
- [x] Run `python -m pytest tests/test_formal_contracts.py tests/test_formal_validation.py -q`; expected all tests pass.
- [x] Commit as `feat(formal): define hardware validation contract`.

### Task 2: Add the bounded SymbiYosys adapter

**Files:**
- Create: `src/vigil_fuse/sby_backend.py`
- Create: `tests/test_sby_backend.py`
- Create: `tests/fixtures/formal_hardware/debug_control.sv`
- Modify: `src/vigil_fuse/analyzer_runtime.py` only if existing bounded execution lacks a required safe capability

**Interfaces:**
- Consumes: a validated property binding and selected module from FUSE RTL IR.
- Produces: generated harness/configuration, backend-native result, bounded run metadata, and raw trace path confined to a temporary work directory.

- [x] Test deterministic harness and `.sby` generation with fixed input ordering and no original source modification.
- [x] Test one-clock, active-low synchronous-reset assumptions, invalid reset/clock bindings, directives/includes, unsupported clock domains, and untrusted executable paths.
- [x] Test fixed argv, timeout, output cap, solver selection, native PASS/FAIL/UNKNOWN/ERROR parsing, and cleanup on success/failure.
- [x] Run the new tests and confirm intended failures before implementation.
- [x] Implement only the bounded BMC route first. Do not use target-controlled scripts or commands.
- [x] Run `python -m pytest tests/test_sby_backend.py tests/test_formal_contracts.py -q`; expected all tests pass.
- [x] With official local tools, run the example and both existing guard fixtures through SBY. Expected one counterexample and one bounded no-counterexample result.
- [x] Commit as `feat(formal): add bounded SymbiYosys backend`.

The semantic transition bound is one less than SBY's engine depth because the
first sampled clock is reserved for reset and `$past` validity. Record both.


### Task 3: Normalize traces and result artifacts

**Files:**
- Modify: `src/vigil_fuse/sby_backend.py`
- Modify: `src/vigil_fuse/formal_contracts.py`
- Create: `src/vigil_fuse/schemas/formal-validation-v2.schema.json`
- Test: `tests/test_sby_backend.py`, `tests/test_formal_contracts.py`

**Interfaces:**
- Consumes: bounded SBY run result and raw trace bytes plus validated property binding.
- Produces: a stable FUSE trace summary and schema-validated artifact. The artifact has no raw RTL, raw solver log, or machine-specific absolute path.

- [x] Add VCD tests for scalar values, aliases, unknown values, malformed definitions, time ordering, oversized files, excess signals, and missing target values.
- [x] Add artifact tests for method, assumptions, depth, backend/solver versions, hashes, normalized status, limitations, and trace digest.
- [x] Run tests and observe failures for missing normalizer/schema behavior.
- [x] Implement a bounded scalar VCD parser and deterministic trace rendering. Do not retain full VCD by default.
- [x] Run `python -m pytest tests/test_sby_backend.py tests/test_formal_contracts.py -q`; expected all pass.
- [x] Commit as `feat(formal): normalize validation traces and artifacts`.

### Task 4: Integrate CLI routing and doctor readiness

**Files:**
- Modify: `src/vigil_fuse/cli.py`
- Modify: `src/vigil_fuse/formal_validation.py`
- Modify: `tests/test_formal_cli.py`
- Modify: doctor tests discovered during implementation

**Interfaces:**
- Consumes: current `formal-validate-rtl` command and the new normalized adapters.
- Produces: backward-compatible explicit backend selection (`custom SMT`, `SymbiYosys`, `both`, or evidence-driven `auto`) and separate Yosys/SBY/solver readiness stages with one derived summary.

- [x] Add tests that existing `formal-validate-rtl` arguments keep their current behavior and status codes.
- [x] Add tests for backend routing, unavailable optional tools, no silent fallback from an incomplete model, and `doctor` stage/summary independence.
- [x] Run the tests and observe failures before changing CLI behavior.
- [x] Implement opt-in routing. `auto` chooses only from established model capabilities and tool readiness, and records the choice.
- [x] Run focused CLI/doctor/formal tests; expected all pass with no external tools required.
- [x] Commit as `feat(formal): route RTL properties to available backends`.

### Task 5: Bind candidates and import graph evidence

**Files:**
- Modify: `src/vigil_fuse/evidence_graph.py`
- Modify: `src/vigil_fuse/formal_contracts.py`
- Test: `tests/test_evidence_graph.py`
- Test: `tests/test_formal_cli.py`

**Interfaces:**
- Consumes: a source report, exactly one selected finding, its canonical fingerprint/hash, and a valid formal artifact.
- Produces: an evidence-artifact node and bounded finding/property/validation/trace relationships without changing the finding record.

- [x] Test unique finding binding, source mismatch, candidate hash mismatch, duplicate/unknown fields, and graph roundtrip.
- [x] Test that importing formal evidence leaves all finding fields byte-for-byte unchanged.
- [x] Run tests and observe failures before implementing the importer.
- [x] Implement deterministic graph import using existing node/edge vocabulary where possible. Keep trace cycles in one compact artifact, not one graph node per cycle.
- [x] Run `.venv/Scripts/python.exe -m pytest tests/test_evidence_graph.py tests/test_formal_cli.py tests/test_formal_contracts.py tests/test_sby_backend.py tests/test_formal_validation.py -q`; 128 passed.
- [x] Commit as `feat(formal): link validation artifacts to findings`.

### Task 6: Differential, mutation, and real-world evaluation

**Files:**
- Create: `tests/fixtures/formal_hardware/`
- Create: `scripts/evaluate_formal_hardware_corpus.py`
- Create: `docs/experiments/formal-hardware-assurance-2026-12-11.md`
- Modify: relevant formal tests and fixtures

**Interfaces:**
- Consumes: the normalized property/backends and pinned read-only external corpus snapshots.
- Produces: machine-readable evaluation rows plus a report with pinned source commits, parser/formal coverage, outcomes, timeouts, unsupported cases, and runtime.

- [x] Add safe/mutated debug fixtures and false-confidence cases. Removed authorization guards produce counterexamples; incomplete reset/clock models remain inconclusive.
- [x] Differentially run identical bounded property instances on Z3, cvc5, and Bitwuzla. Comparisons match assumptions, bound, and query fingerprint; no conflicts occurred.
- [x] Pin small Verilog, RISC-V, crypto, FPGA peripheral, and OpenTitan security-controller snapshots with exact revisions and license text.
- [x] Inventory assertion/assumption/cover keywords and macros. External corpus rows remain parser-only with formal validation `NOT_RUN`.
- [x] Run the corpus twice and compare deterministic non-runtime fields; stable digests match.
- [x] Benchmark 8/32/64-bit direct solver queries and the one-bit state-transition case. Record setup friction separately from solver runtime.
- [x] Add the machine-readable evaluation report at `reports/experiments/formal-hardware-assurance-2026-12-11.json` and the human report at `docs/experiments/formal-hardware-assurance-2026-12-11.md`.
- [x] Run focused formal, parser, and corpus tests; deterministic fixtures pass and external corpus rows remain explicitly unvalidated.
- [x] Commit the bounded runtime corrections and corpus evaluation as `fix(formal): bound configured tool and parser probes` and `test(formal): add differential and corpus evaluation`.

### Task 7: Documentation, CI, packaging, and final review

**Files:**
- Modify: `docs/formal-validation.md`
- Modify: `docs/decisions/ADR-0012-bounded-formal-validation.md` or add a successor ADR
- Modify: `src/vigil_fuse/support-matrix.json` and generated support-matrix output if required
- Modify: `.github/workflows/ci.yml` only for a separate optional formal job
- Modify: package verification scripts only if required

- [x] Document property IDs/versions, applicability, reset/clock/X-Z limits, backend routing, exact result semantics, installation, security interpretation, and evidence graph usage.
- [x] Record why custom SMT, Yosys/SBY, and SPIN own distinct responsibilities, and the measured Bitwuzla decision.
- [x] Keep core CI and base package independent of optional formal tools. No CI change was needed: current core CI and base dependencies do not require formal tools.
- [ ] Run Ruff, mypy, focused parser/formal/graph tests, full suite, docs validation, build, clean base-install smoke, and optional formal-tool smoke where available.
- [ ] Inspect final diff, generated artifacts, target immutability, path/secret scan, and clean status.
- [ ] Create coherent commits, push the tested branch, and open a PR against `main`. Merge through the normal repository flow after required checks pass, as explicitly directed by the user.

## Review Focus

- Redo semantic comparison for reset and clock sampling rather than comparing backend status labels alone.
- Check SBY's actual exit/status/trace files instead of trusting stdout text.
- Review untrusted path handling, generated config, subprocess cleanup, process timeout, and bounded trace parsing.
- Confirm unsupported source cannot become a favorable result through preprocessing omissions or black boxes.
- Confirm artifacts and graph imports cannot alter findings or leak source, absolute paths, or raw solver output.
