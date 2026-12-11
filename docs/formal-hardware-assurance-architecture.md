# FUSE Hardware Assurance Architecture Audit

**Audited at:** `19b6260d25ad5319c1510905db45719032be7d30`
**Continuation branch:** `codex/formal-hardware-assurance`

## What exists

- The SystemVerilog ANTLR adapter produces FUSE-owned `RTLFileIR` and
  `RTLUnitSyntax` values. The formal lowerer consumes those parser-neutral
  tokens and rejects constructs it cannot model.
- `formal_validation.py` owns a bounded Boolean transition model, deterministic
  SMT-LIB serialization, Z3/cvc5 CLI execution, a sidecar artifact, and
  independent solver readiness stages.
- `rtl_formal.py` currently accepts one single-writer, resettable, one-bit
  target and declared scalar inputs. It preserves guarded assignment order and
  rejects ambiguous RTL.
- `promela_validation.py` runs one fixed FUSE-authored authorization FSM. It
  does not translate RTL into Promela.
- `rtl_analysis.py` emits conservative structural candidates. A `Finding` is an
  immutable report value. `evidence_graph.py` already imports separate active
  validation artifacts without rewriting their source finding.
- `analyzer_runtime.py` resolves host tools outside the caller and target
  trees, bounds execution time and output, and refuses host execution when the
  configured analyzer sandbox is active.
- Formal validation is opt-in. Ordinary scans do not launch solvers. Existing
  documentation labels the current formal path experimental.
- The planned Yosys/SymbiYosys route uses a temporary workspace and bounded
  host execution, not an OS sandbox. Yosys, SBY, and solver processes retain
  the current user's privileges; execution fails closed when the analyzer
  sandbox is selected rather than silently running on the host.

## Readiness and trust status

The current custom SMT adapter has focused and full-suite evidence for its
documented one-bit subset. The previous campaign recorded cross-solver Z3 and
cvc5 checks and a synthetic SPIN check. No current Yosys or SymbiYosys backend,
hardware security property catalog, real RTL corpus result, or formal trace
import into the evidence graph exists. Therefore no formal component is
production-ready and no result is a hardware security certification.

At this checkout, Windows Python is 3.14.7 and MinGW GCC is 6.3.0. Windows
`yosys`, `sby`, Z3, cvc5, SPIN, and Clang are not on `PATH`. WSL 2 has Ubuntu
24.04.3 x86-64 with Python 3.12.3; the same formal tools were not found there.
The official YosysHQ OSS CAD Suite is the candidate bundled toolchain.

## Missing pieces

- A normalized result contract that keeps bounded outcomes distinct from
  proofs and retains backend-native status separately.
- Versioned, falsifiable hardware security properties with explicit signal
  bindings and applicability evidence.
- A bounded Yosys/SymbiYosys adapter that uses generated temporary harnesses,
  preserves target source, and reports unsupported semantics conservatively.
- A compact normalized counterexample and artifact provenance suitable for
  reproducibility and evidence-graph import.
- Differential, mutation, false-confidence, timeout, parser-boundary, and
  real-world corpus evidence for the new route.

## Extension point

Keep the direct SMT path for small FUSE-owned models whose semantics FUSE can
state exactly. Delegate broader RTL parsing, elaboration, and hardware BMC or
induction to Yosys/SymbiYosys. Keep SPIN for explicit protocol/FSM models. A
property must be selected from structural candidate evidence and explicit
bindings; signal names alone are not evidence of applicability. Results stay
in a separate artifact and may add graph edges, but never change a finding's
severity, confidence, applicability, or validation status automatically.

## Environment and research record

Official YosysHQ documentation describes SBY as a driver for bounded and
unbounded safety checks, cover generation, and liveness work. The free OSS CAD
Suite is the documented bundle for Yosys, SBY, and solvers. Its current Windows
workflow is officially supported, with WSL recommended for the best Windows
experience. Bitwuzla supports fixed-size bit-vectors and can be compared via
SMT-LIB or SBY, but it remains optional until measurements justify routing to
it. The design and implementation plan record the precise versions, limits,
and results observed during this campaign.
