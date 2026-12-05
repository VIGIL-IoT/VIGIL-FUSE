# Lean crypto policy model

This standalone Lean 4 project proves small, finite classification and parameter-table invariants used by the FUSE crypto inventory. It pins Lean in `lean-toolchain` and has no Mathlib or other dependencies because these theorems need only Lean's core datatypes and decidable computation.

The checked properties cover the policy distinction between classical public-key schemes and standardized PQC, the NIST security categories for the ML-KEM, ML-DSA, and SLH-DSA parameter families, rejection of unrecognized numeric parameter sets, and completeness of the enumerated parameter tables. `lake exe cryptoPolicy` emits the formal entries as JSON. The Python formal correspondence test compares that output with the runtime classifier.

These are proofs about this project's finite policy data. They do not prove the security of ML-KEM, ML-DSA, SLH-DSA, a cryptographic implementation, a protocol, or a source-code finding. The runtime can use its lexical inventory without Lean installed.

From this directory:

```powershell
lake build
lake exe cryptoPolicy
```

The `#print axioms` commands are kept next to the theorems and CI rejects output containing `sorryAx`. The project contains no `sorry` or `admit` placeholders.
