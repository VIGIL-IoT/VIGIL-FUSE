# Bounded Formal Validation (Experimental)

FUSE provides two explicit, experimental validation commands. `formal-validate-rtl` translates a narrow SystemVerilog sequential fragment into an SMT-LIB 2 query and can run local Z3 and cvc5 executables. `formal-spin-demo` checks one FUSE-authored synthetic Promela state machine. Neither command runs during `scan`, changes a `Finding`, or confirms a vulnerability.

## Bounded RTL command

Install FUSE's optional ANTLR runtime extra with `python -m pip install "vigil-fuse[antlr]"` before using this command. Install Z3 and/or cvc5 separately and make the executable available on `PATH`; FUSE does not download solvers. Choose a source file, target register, and guard input explicitly:

```powershell
vigil-fuse formal-validate-rtl .\tests\fixtures\formal\guard_latched.sv `
  --target debug_enable --guard auth_ok --bound 4 --solver both `
  --candidate-id FUSE001-candidate-7 `
  --output .\formal-result.json --smt2-output .\formal-query.smt2
```

The command writes a separate JSON sidecar and a deterministic SMT-LIB query. The sidecar records the source digest and relative path, target and guard, encoding version, finite transition bound, assumptions, problem digest, generated symbol map, solver versions, durations, statuses, and any counterexample values. It does not include raw source text or source expressions. The SMT-LIB uses generated symbols and is independently inspectable.

The bounded model currently accepts one module with scalar ANSI ports, one single-writer `always_ff` process and target, a reset-first branch that assigns a one-bit constant, nested `if`/`else`, and one-bit signal/literal expressions using `!`, `&&`, `||`, `==`, and `!=`. The named guard must be a declared one-bit input. Only declared one-bit input ports vary in the model. The clock is not treated as data. The reset input is constrained active at state zero, and the target starts at the value assigned in the reset branch.

The bound is 1 through 10 transitions, default 4. The property is checked at the initial state using the initial guard value, then at each successor state using the guard sampled on the transition that produced that state. This makes the registered target and its sampled input correspond to the same transition. Solver timeouts are 1 through 30 seconds, default 5; generated queries and solver output are limited to 64 KiB. The model also caps source size, variable count, expression size/depth, and assignment count.

The lowerer abstains on unsupported or ambiguous syntax, including packed buses (also when a port inherits its width), signed declarations, arithmetic, multiple processes/writers, missing reset, non-ANSI ports, unresolved internal signal references, preprocessor conditionals, module items beyond simple signal declarations, and unsupported procedural statements. An unsupported artifact is not a clean result and the command exits nonzero.

## Result meaning

- `SAT` means the solver found a violating trace in this encoded model and finite bound. Model values are recorded when extraction succeeds.
- `UNSAT` means no violating trace exists in this encoded model and finite bound. It does not prove a property for all time or for the compiled/synthesized design.
- `UNKNOWN`, `TIMEOUT`, `ERROR`, and `UNSUPPORTED` remain distinct inconclusive or incomplete states.
- `SOLVER_DISAGREEMENT` is reported if two requested solvers return different definitive outcomes. FUSE does not choose the more favorable result.
- The sidecar sets `proof_artifact` to null. Solver output is evidence about the supplied encoding, not a proof certificate or security assessment.

The selected property asks whether the target can be active while the guard is false. A `candidate_id` links the artifact to a caller-supplied candidate label only; it does not read or modify FUSE findings.

## Synthetic SPIN command

```powershell
vigil-fuse formal-spin-demo --output .\spin-demo.json
```

This command checks one fixed three-state authorization FSM with SPIN and a local C compiler. The model intentionally permits an unauthenticated transition to a debug-allowed state, so the expected demonstration outcome is `COUNTEREXAMPLE`. This is not generated from RTL and says nothing about a scanned repository. SPIN and the compiler are optional; missing tools produce `UNSUPPORTED`. The timeout is 1 through 20 seconds per stage, default 10, and output is bounded.

## Doctor and dependency behavior

`vigil-fuse doctor --format json` reports each solver's binary/version, adapter availability, and live-validation state independently, plus a derived summary. SPIN, its C compiler, and live validation are likewise separate readiness facts. Solver packages, SPIN, and C compilers are not Python runtime dependencies. Ordinary scans do not call them and continue to use the existing RTL scan path.

The current RTL and Promela scope, decisions, and reproducible smoke evidence are recorded in [ADR-0012](decisions/ADR-0012-bounded-formal-validation.md) and the [formal validation smoke record](experiments/formal-validation-smoke-2026-12-11.md).
