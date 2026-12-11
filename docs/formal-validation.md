# Hardware Formal Validation (Experimental)

FUSE can formally validate selected RTL security properties under explicit models and assumptions. This workflow is opt-in. The `formal-validate-rtl` command supports the custom SMT route, the optional Yosys/SymbiYosys route, or comparison of both for the supported debug property. `formal-spin-demo` checks one FUSE-authored synthetic Promela state machine. These commands do not run during `scan`, change a `Finding`, or confirm a vulnerability.

## Property and applicability

The initial versioned property is `FUSE-PROP-RTL-DEBUG-AUTH@1`: a modeled debug-enable state must not be asserted when the sampled authorization guard is false. Its contract requires explicit target, guard, clock, and reset bindings plus structural evidence for the selected debug-control behavior. Signal names alone do not establish applicability. The optional `--candidate-id` is a caller-supplied label; it does not resolve or alter a FUSE finding.

The evidence-graph importer can attach a validated artifact to one uniquely selected finding after checking the source report and fingerprint. It adds separate artifact, property, validation, and optional trace relationships while leaving the finding record unchanged.

## Run a bounded RTL check

Install FUSE with its optional ANTLR parser extra. Install Z3 and/or cvc5 separately for the custom SMT route. The Yosys/SymbiYosys adapter is optional and requires local Yosys, SBY, and a supported solver. FUSE does not download or install these tools during a scan.

```powershell
vigil-fuse formal-validate-rtl .\tests\fixtures\formal\guard_clearing.sv `
  --target debug_enable --guard auth_ok --bound 4 --solver both `
  --backend both --toolchain-root C:\tools\oss-cad-suite `
  --candidate-id debug-auth-demo `
  --output .\formal-result.json --smt2-output .\formal-query.smt2
```

`--backend` accepts `custom-smt`, `symbiyosys`, `both`, or `auto`. The default is `custom-smt`. `--solver` accepts `z3`, `cvc5`, or `both`; the latter requires both selected solvers to agree. `--backend both` compares the custom SMT and SBY routes for the same source, bindings, assumptions, and transition bound. A disagreement remains inconclusive. `auto` chooses only an applicable route whose required tools are available. It does not fall back after a runtime error.

## Model and execution limits

The custom SMT route accepts one module with scalar ANSI ports, one single-writer `always_ff` target, a reset-first branch assigning a one-bit constant, nested `if`/`else`, and a small Boolean expression grammar. It models declared one-bit inputs as unconstrained Boolean inputs, constrains the recognized reset active at state zero, and starts the target at its reset-assigned value. The bound is 1 to 10 transitions, default 4. Custom SMT solver timeouts are 1 to 30 seconds, default 5. Query and output sizes, source size, variables, expression depth, and assignments are bounded.

The SBY route accepts one supported debug-control property with one positive-edge clock, an active-low synchronous reset, and explicit target and guard bindings. It uses a generated harness and copied source in a temporary workspace, checks bounded SBY status and trace files, and does not edit the target source. The timeout is bounded to 1 to 30 seconds, default 10. The route performs bounded model checking, not induction or an unbounded proof. Its engine depth includes a priming sample, which is recorded separately from the semantic transition bound. It rejects unsupported or ambiguous clocks, resets, source directives, and bindings instead of guessing the target build configuration.

The toolchain root must be outside the current working tree and target tree. FUSE builds a restricted child-process `PATH` from selected tool locations and the supplied suite. Generated inputs, process output, and traces are bounded. This is not an operating-system sandbox: Yosys, SBY, and the solver run with the current user's privileges. Use a trusted toolchain and only run it on RTL you are willing to have parsed by those host tools. The ordinary analyzer Docker mode does not sandbox this backend; selecting it fails closed without launching host tools or falling back to another execution mode.

The custom SMT model uses two-state Boolean values. It does not represent SystemVerilog `X` or `Z`; the SBY route also does not establish four-state equivalence to simulation or silicon. Four-state numeric literals are rejected by the adapter. Asynchronous reset events, multiple clocks, unknown reset sequencing, hierarchy, and selected build elaboration are outside the supported contract. Unsupported packed buses, arithmetic, multiple state writers, includes, preprocessor conditionals, and other unmodeled constructs do not become a passing result. Solver timeouts remain distinct from unsupported or incomplete models.

## Outcome semantics

The artifact keeps normalized FUSE outcomes separate from backend-native labels such as `SAT`, `UNSAT`, `PASS`, and `FAIL`:

- `COUNTEREXAMPLE_FOUND` means a validated violating trace exists in the encoded model and finite bound.
- `BOUNDED_NO_COUNTEREXAMPLE` means no violating trace was found within the encoded model and bound. It is not `PROPERTY_PROVEN`.
- `PROPERTY_PROVEN` is reserved for a method that establishes an unbounded property; the current RTL adapter does not produce it.
- `UNKNOWN`, `TIMEOUT`, `UNSUPPORTED`, `TOOL_ERROR`, `MODEL_INCOMPLETE`, and `VALIDATION_CONFLICT` remain inconclusive. Missing reset or clock evidence cannot become a favorable result.
- For the custom SMT route, `SAT` means a violating assignment was found and `UNSAT` means none exists within this encoded model and finite bound. These labels do not establish a property for all time or for a compiled design.
- `SOLVER_DISAGREEMENT` is reported if requested solvers return different definitive outcomes. FUSE does not select the more favorable result.
- The SBY route normalizes a `PASS` to `BOUNDED_NO_COUNTEREXAMPLE` and a validated `FAIL` trace to `COUNTEREXAMPLE_FOUND`. Invalid or incomplete traces do not become counterexample evidence.
- The sidecar sets `proof_artifact` to null. Solver output is not a proof certificate or security assessment.

A counterexample violates the encoded property under its assumptions. It does not by itself establish reachability in a released build or practical exploitability on hardware.

## SPIN example

```powershell
vigil-fuse formal-spin-demo --output .\spin-demo.json
```

This runs one FUSE-authored three-state Promela authorization example. It intentionally has an unauthenticated transition and is not translated from RTL or a scanned project. SPIN and a local C compiler are optional. The result applies only to that fixed model and configured search.

## Tool readiness and reproducible evidence

`vigil-fuse doctor --format json` reports producer/tool presence, adapter availability, and live-validation readiness as separate stages, plus a derived summary. Yosys, SBY, toolchain-root configuration, and solver readiness are separate facts. SPIN, its C compiler, and live validation are likewise separate readiness facts. These optional tools are not Python runtime dependencies. Ordinary scans do not call them and continue to use the existing RTL scan path.

The [formal hardware assurance evaluation](experiments/formal-hardware-assurance-2026-12-11.md) records pinned parser-only source snapshots, licenses, assertion-macro inventory, mutation cases, solver agreement, setup friction, timings, and a deterministic report digest. External corpus parsing is not formal validation: those rows are explicitly `NOT_RUN`. The [machine-readable report](../reports/experiments/formal-hardware-assurance-2026-12-11.json) carries per-row hashes and results.

## Backend responsibilities

FUSE owns the narrow property contract, exact bindings, deterministic custom SMT query, bounded subprocess policy, normalized artifact, and conservative interpretation. The custom SMT route is useful for small FUSE-owned models and direct solver comparison. Yosys/SymbiYosys owns supported RTL parsing, preparation, and bounded hardware model checking; FUSE does not grow a second general elaborator. SPIN remains for explicit protocol or FSM models, not automatic RTL translation. Bitwuzla was measured as an evaluation solver, but it is not integrated as a runtime backend because the bounded benchmark showed no reliable advantage.

For upstream tool semantics and installation, see the [Yosys installation guide](https://yosyshq.readthedocs.io/projects/yosys/en/stable/getting_started/installation.html), [SymbiYosys documentation](https://yosyshq.readthedocs.io/projects/sby/en/stable/), the [YosysHQ OSS CAD Suite releases](https://github.com/YosysHQ/oss-cad-suite-build/releases), and [Bitwuzla build documentation](https://bitwuzla.github.io/docs/install.html).
