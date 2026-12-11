# Bounded Formal Validation Design

## Intent

Add an opt-in, bounded validation path that converts a narrowly supported RTL
security question into a reproducible SMT-LIB artifact and a separate result
sidecar. The result supplements an existing candidate and never changes its
severity, confidence, applicability, or detection status.

## Goals

- Consume FUSE-owned RTL IR produced by the existing ANTLR SystemVerilog parser.
- Model only a documented one-bit synchronous subset with explicit unsupported
  outcomes for syntax or semantics outside that subset.
- Ask whether a named control signal can be active while a named guard is false
  within a finite number of transitions.
- Run the same deterministic SMT-LIB problem through optional Z3 and cvc5 CLI
  adapters, with bounded runtime and output.
- Emit bounded model/counterexample values when a supported SAT result exists.
- Provide a separate synthetic Promela authorization-state-machine example for
  SPIN; do not infer Promela models from arbitrary RTL.
- Report solver/compiler availability as independent doctor stages plus one
  derived summary.

## Non-goals and anti-goals

- No change to existing RTL detections or severity policy.
- No claim of full SystemVerilog semantics, elaboration, preprocessing, or
  hardware proof.
- No solver/network service endpoints, target-code execution, project build
  script execution, or automatic downloads during scans.
- No unbounded proofs, inductive security claims, or “secure” status from UNSAT.
- No automatic model generation from arbitrary source or AI-authored solver
  output.

## Approaches

1. **Direct SMT-LIB with optional Z3/cvc5 executables (selected).** FUSE owns the
   bounded transition model and deterministic SMT-LIB serialization; small CLI
   adapters execute installed local solvers using the existing bounded process
   runner. This keeps the exact audit artifact solver-neutral and avoids
   mandatory Python solver packages.
2. **PySMT as the common formula API (not selected).** It offers solver-neutral
   construction, but would add another frontend and packaging layer while FUSE
   still needs to own the encoding and export. The project release page lists
   0.9.6 from 2022-06-24, so direct SMT-LIB is the smaller, more auditable first
   interface.
3. **Generate RTL/SVA and delegate to SymbiYosys (deferred).** SBY already
   supports bounded `smtbmc` flows and Z3/cvc5/Bitwuzla, but the current FUSE RTL
   IR is structural and does not preserve enough semantics to generate a
   trustworthy equivalent hardware model. Evaluate this path before expanding
   the custom RTL subset.

## Architecture

```mermaid
flowchart LR
  A[SystemVerilog source] --> B[ANTLR parser]
  B --> C[FUSE RTL IR]
  C --> D[Restricted one-bit transition lowering]
  D --> E[Bounded transition model]
  E --> F[Deterministic SMT-LIB]
  F --> G[Z3 CLI]
  F --> H[cvc5 CLI]
  G --> I[Formal result sidecar]
  H --> I
```

The lowerer consumes `RTLUnitIR` token and fact objects; it does not import or
depend on ANTLR parse-tree classes. The first supported process is one
`always_ff` block containing nested `if`/`else`, scalar one-bit `logic`/`reg`/
`bit` assignments, signal references, Boolean negation, conjunction,
disjunction, and equality/inequality against one-bit literals. Only declared
input ports vary freely per modeled cycle. The target may be a declared
one-bit state/output; any other referenced internal signal not explicitly
modeled as state is unsupported. The target's initial value must come from a
recognized reset assignment. Time zero is the reset-initialized state: the
reset input is constrained active at time zero, and the reset-assigned value
initializes the target. The initial state is compared with the state-zero
guard; each later target state is compared with the guard sampled on the
transition that produced it. Preprocessor directives, conditional tokens, multiple
writers, unsupported expressions, buses wider than one bit, or ambiguous reset
paths yield `UNSUPPORTED`/partial validation with a diagnostic.

The bounded property is an existential counterexample query. It checks the
reset-initialized state against the state-zero guard, then compares each
successor target state with the guard sampled on the transition that produced
that state:

```text
target_signal[0] == 1 AND guard_signal[0] == 0
target_signal[t+1] == 1 AND guard_signal[t] == 0 for each transition
t in 0..bound-1
```

Each state/input is encoded as a one-bit SMT bit-vector. The bound is limited to
10 transitions; the default is 4. The default solver timeout is 5 seconds per
solver with a 30-second maximum. Formula input is limited to 64 KiB and solver
stdout/stderr are separately capped at 64 KiB. The generated query and returned
model use generated symbol names, not raw source expressions.

## Result contract

The artifact records schema and encoding versions, source SHA-256, optional
candidate identifier, source-relative location, signal identifiers or their
bounded index mapping, bound, assumptions, solver name/version, formula SHA-256,
elapsed time, bounded result, and diagnostics. It does not embed original RTL.

- `SAT`: a violating trace exists under the recorded model and finite bound.
- `UNSAT`: no violating trace exists under this model and bound only.
- `UNKNOWN` or `TIMEOUT`: validation is inconclusive.
- `ERROR`: the solver failed or emitted an invalid response.
- `UNSUPPORTED`: source, IR, solver, or configuration is outside the supported
  contract.
- `SOLVER_DISAGREEMENT`: Z3 and cvc5 disagree; neither result is selected.

No result is converted into a finding dismissal or a clean security assessment.

## Tooling decisions

- As checked on 2026-12-11, the latest official releases were Z3 5.5.0
  (2026-12-05) and cvc5 1.5.0 (2026-12-09). Versions are recorded at run time;
  FUSE does not pin or download these binaries.
- Use the official `nimble-code/Spin` source for the optional SPIN prototype.
  SPIN requires a C compiler to build generated verifiers; the current host has
  MinGW GCC 6.3.0 but no Clang/MSVC. Verify the built version before recording
  any SPIN result.
- Keep Bitwuzla optional and out of the initial backend matrix until a
  representative bit-vector benchmark justifies a third solver.
- Preserve an ADR for the direct SMT-LIB, PySMT, SPIN, Bitwuzla, and
  SymbiYosys decisions.

## Promela prototype

The prototype is a synthetic three-state authorization FSM with a safety
assertion that `DEBUG_ALLOWED` requires a prior successful authentication. It
is a controlled model, not generated from RTL. A generated verifier requires
SPIN plus a working C compiler. If either is unavailable, report a skipped
external check, not a pass.

## Verification

Unit tests cover model bounds, bit-vector semantics, reset initialization,
guarded and bypass traces, unsupported constructs, malformed solver output,
solver disagreement, timeout/output caps, deterministic SMT-LIB and artifact
fingerprints. Tests are offline and use tiny fixtures. Real solver/SPIN checks
are conditional on locally installed tools and never fetch dependencies.

## References

- Z3 releases: https://github.com/Z3Prover/z3/releases
- cvc5 releases: https://github.com/cvc5/cvc5/releases
- PySMT releases: https://github.com/pysmt/pysmt/releases
- SPIN source: https://github.com/nimble-code/Spin
- SPIN installation guide: https://spinroot.com/spin/Man/README.html
- SymbiYosys: https://github.com/YosysHQ/sby
- SymbiYosys reference: https://github.com/YosysHQ/sby/blob/main/docs/source/reference.rst
- Bitwuzla releases: https://github.com/bitwuzla/bitwuzla/releases
