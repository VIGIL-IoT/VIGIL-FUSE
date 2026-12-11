# Formal Hardware Assurance Design

## Intent

Extend FUSE's experimental, opt-in formal layer into a conservative hardware
assurance pipeline. FUSE should identify a structural security candidate,
instantiate a narrow versioned property, validate that property with the
smallest suitable formal backend, and preserve reproducible assumptions,
results, and counterexamples as separate evidence.

## Goals

- Preserve the current FUSE-owned RTL IR and bounded custom SMT path.
- Add a normalized result contract that distinguishes counterexamples,
  bounded no-counterexample results, proofs, unknowns, timeouts, unsupported
  models, tool errors, and backend conflicts.
- Add a small versioned property library. Initial executable scope includes
  the debug authorization invariant in the user-provided `debug_control`
  example; other entries are executable only where their required state and
  assumptions are established.
- Add an optional Yosys/SymbiYosys BMC route using generated temporary harnesses
  and fixed tool arguments. Keep source trees unchanged and do not execute
  target build scripts.
- Normalize small counterexamples and link a formal artifact to a validated
  finding without modifying that finding.
- Compare Z3, cvc5, and optional Bitwuzla only when the encoded model,
  assumptions, bound, and property are equivalent.
- Test the property implementation with mutations, deliberately incomplete
  models, resource limits, and a pinned real-world RTL corpus.
- Keep ordinary scans, base package installation, and core CI independent of
  optional formal tools.

## Non-goals and anti-goals

- No claim that arbitrary SystemVerilog is parsed, elaborated, or proven.
- No automatic formal scan of every design and no solver downloads during a
  normal scan.
- No permanent source edits, source-tree assertion injection, project build
  script execution, or network access by formal tools.
- No severity, confidence, finding status, or clean-security result derived
  automatically from a formal outcome.
- No treating a bounded pass as an unbounded proof, or a model counterexample
  as physical exploit confirmation.
- No Bitwuzla integration or routing policy unless the measured corpus shows
  useful independent coverage or performance.

## Approaches

1. **Hybrid FUSE SMT plus Yosys/SymbiYosys, selected.** FUSE retains its small,
   deterministic transition model for the subset it can specify exactly and
   delegates broader RTL elaboration and hardware model checking to SBY. A
   shared artifact records which model and method produced each result. This
   avoids growing a partial replacement for a synthesis frontend.
2. **Expand the custom RTL lowerer only.** This keeps dependencies small but
   makes FUSE responsible for preprocessing, elaboration, widths, hierarchy,
   clocking, and SVA semantics that mature tools already implement. It is
   rejected as the primary path.
3. **Use SBY for every property.** This delegates all solving, but loses the
   existing small, inspectable FUSE-owned SMT query and makes external tooling
   mandatory for simple checks. It is rejected as the only route.

The user supplied the execution method and detailed scope, so the hybrid path
is carried forward without a review pause. Implementation choices below are
agent rulings and are recorded in the task ledger.

## Architecture

```text
RTL source and scan evidence
  -> ANTLR / FUSE RTL IR
  -> structural candidate and explicit property binding
  -> FUSE SMT for the documented subset, or generated SBY harness
  -> Z3 / cvc5 / optional Bitwuzla
  -> normalized validation artifact and bounded trace
  -> evidence graph and conservative human or AI explanation
```

The property library owns security intent, version, required evidence,
bindings, assumptions, and supported method. Matching requires both a FUSE
candidate and structural confirmation. Explicit bindings are stored in the
artifact. An unsupported construct returns incomplete or unsupported status;
it is never removed from the model silently.

The first SBY property uses one positive-edge clock, one synchronous active-low
reset, and two-state logic. For the `DEBUG_REQUIRES_AUTH` example, the property
is evaluated at a sampled state against the authorization value sampled on
the transition that produced that state. This matches the existing bounded
SMT question. No asynchronous reset event, multiple clock domain, X/Z behavior,
parameter elaboration, include expansion, or arbitrary generated hierarchy is
assumed until explicitly supported and tested.

For bounded model checking, SBY `PASS` means no counterexample was found within
the recorded depth, not that the property is proven. SBY `FAIL` with a checked
trace means a counterexample exists under the harness and assumptions. An
unbounded proof may be reported as proven only when the selected engine and
completed proof method establish that result.

The initial harness assumes active-low reset at its first sampled clock and
gates the `$past` assertion until a previous sample exists. The semantic bound
therefore maps to an SBY engine depth of `bound + 1`; the run records both
values so differential checks compare the same number of modeled transitions.

Generated source copies, harnesses, `.sby` files, logs, and traces live in a
bounded temporary workspace by default. Tool execution uses the existing
bounded host-process gate. Target source remains read-only. Output artifacts
store source and model fingerprints, property version, explicit assumptions,
backend and solver versions, method, bound, normalized result, output digests,
trace summary, and limitations. Machine-specific absolute paths and raw
source expressions are not exported.

## Limits and review questions

The initial trusted boundary is the selected file, module, supported property,
and explicit harness assumptions. Yosys/SBY does not establish the selected
effective build, physical interfaces, clock constraints, device lifecycle, or
field exploitability. The real-world corpus and mutation tests must establish
where the custom parser stops and what SBY adds before any default activation is
recommended.
