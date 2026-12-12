# ADR-0012: Bounded Formal Validation

**Status:** Accepted for an experimental, opt-in implementation
**Date:** 2026-12-11

## Context

FUSE separates candidate discovery, structural evidence, validation, and final assessment. Formal methods can strengthen selected RTL candidates, but a security result depends on the chosen source, build configuration, property, reset and clock semantics, and environmental assumptions. Parser success or a solver's native status is not enough to claim a design is secure.

The prior custom route translates a narrow one-bit RTL subset to SMT-LIB. The assurance campaign adds one versioned debug authorization property, a bounded Yosys/SymbiYosys adapter, trace normalization, and evidence-graph import. It also measures a pinned external corpus without making claims about those projects' security.

## Decision

- Keep the custom SMT route for small FUSE-owned Boolean transition models whose semantics can be stated exactly. It owns deterministic SMT-LIB serialization and sends identical query bytes to Z3 and cvc5.
- Use the optional Yosys/SymbiYosys route for the RTL subset the adapter can prepare with a generated temporary harness. It runs bounded model checking only. The target source tree remains unchanged.
- Keep SPIN for explicit protocol/FSM models. The current command checks only one FUSE-authored synthetic Promela example; it does not translate target RTL.
- Keep Bitwuzla evaluation-only. It agrees on the measured property and small microbenchmarks, but those tiny queries show no reliable performance advantage and do not justify adding a product backend.
- Preserve backend-native outcomes, method, bound, assumptions, version, and fingerprint in a normalized, versioned artifact. A bounded no-counterexample result is distinct from an unbounded proof. The current adapter emits no `PROPERTY_PROVEN` result.
- The initial catalog contains `FUSE-PROP-RTL-DEBUG-AUTH@1`, a falsifiable bounded property with explicit target, guard, clock, and reset bindings plus a structural-evidence contract. The catalog is intentionally narrow; property names alone do not establish applicability.
- Keep formal validation opt-in. `auto` uses only a route whose model is supported and required tools are available, preferring custom SMT when both routes qualify. Runtime errors do not trigger a silent fallback.
- Attach validation artifacts to evidence graphs without modifying the source `Finding`. Imported traces are compact artifacts, not a node per clock cycle.

## Tooling and differential evidence

The campaign used an isolated OSS CAD Suite release unpacked in the user environment after verifying its published digest. It did not change global `PATH`, make a base-package dependency, or add tool downloads to normal scans. The Windows cvc5 child process required the suite's `bin` and `lib` directories in its bounded environment; this is documented setup friction, not a new global requirement.

The recorded versions were Z3 4.15.5, cvc5 1.0.1-dev with local modifications, Bitwuzla 0.9.1, Yosys 0.71+220, and SBY v0.71-7-gb21f778. The cvc5 build was a development build, not a clean release binary. The direct custom SMT safe query and guard-removed mutation produced identical SMT bytes, assumptions, bound, and fingerprints across Z3, cvc5, and Bitwuzla. All three agreed: the safe fixture was UNSAT and the mutation was SAT. SBY agreed on the same expected bounded outcomes using Z3 and cvc5. This is controlled fixture evidence, not a statement that every backend produces equivalent models for arbitrary RTL.

On direct, fixed-shape modular-increment SMT microbenchmarks, all three solvers returned UNSAT at 8, 32, and 64 bits. Observed one-run times ranged from 0.080998 to 0.203 seconds. These queries do not measure FUSE RTL width coverage, and no memory benchmark was run. The state-transition example used FUSE's one-bit model and a four-transition bound. Results and digests are in the [evaluation report](../experiments/formal-hardware-assurance-2026-12-11.md) and its [machine-readable artifact](../../reports/experiments/formal-hardware-assurance-2026-12-11.json).

## Interpretation and trust limits

- `COUNTEREXAMPLE_FOUND` means a trace violates the encoded property within the recorded model and bound. It is evidence against that modeled invariant, not confirmation of a practical exploit.
- `BOUNDED_NO_COUNTEREXAMPLE` means only that none was found within the finite bound. It is not an unbounded proof.
- `UNKNOWN`, `TIMEOUT`, `UNSUPPORTED`, `TOOL_ERROR`, `MODEL_INCOMPLETE`, and `VALIDATION_CONFLICT` remain inconclusive. Missing reset/clock information and unsupported RTL never turn into a favorable result.
- The custom SMT model uses two-state Boolean values; SystemVerilog X/Z semantics are not represented. The SBY adapter also makes no four-state equivalence claim. The accepted initial property models one positive-edge clock and synchronous active-low reset. Asynchronous reset events, multi-clock behavior, hierarchy, preprocessing, resolved build selection, and physical interfaces remain outside the supported contract.
- The evidence graph validates the report, selected finding, source identity, and property binding before adding evidence. Missing source-file hashes are recorded as limitations; they are not treated as a verified match.
- The real-world corpus records exact pinned source snapshots and license texts. It measures parser compatibility and lexical assertion/assumption/cover macro presence only. No external corpus row was formally validated.

## Why not reuse one engine for every job?

Direct SMT is useful when FUSE owns a small, explicit transition model and wants byte-identical independent solver checks. Yosys/SymbiYosys should own RTL preparation and broader supported hardware BMC rather than having FUSE grow an incomplete synthesis frontend. SPIN should handle an explicit protocol/state-machine model when one exists, not an inferred translation of arbitrary RTL. The product should add only the property binding, execution bounds, provenance, normalization, evidence graph, and conservative interpretation around those tools.

The [official SymbiYosys documentation](https://yosyshq.readthedocs.io/projects/sby/en/stable/) describes bounded and unbounded safety checks, cover generation, and liveness flows. FUSE currently invokes only a bounded safety flow. The [Yosys installation guide](https://yosyshq.readthedocs.io/projects/yosys/en/stable/getting_started/installation.html) lists a prebuilt Windows 10/11 OSS CAD Suite target while recommending WSL for source builds on Windows. The evaluation used the prebuilt suite. Bitwuzla's [official build guide](https://bitwuzla.github.io/docs/install.html) describes a MinGW-w64 or MSYS2 route for Windows; the campaign used the suite-provided binary and did not validate a standalone build. Bitwuzla supports bit-vectors, floating point, arrays, and uninterpreted functions, but remains evaluation-only because these bounded measurements did not show a dependable runtime advantage.
