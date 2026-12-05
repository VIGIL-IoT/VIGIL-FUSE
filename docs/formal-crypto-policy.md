# Lean crypto policy model

The native Lean 4 project at `formal/crypto-policy` models a small, finite classification policy used by the opt-in Python crypto inventory. It is pinned by `lean-toolchain` to Lean 4.36.0. It depends only on Lean core and does not install Mathlib for ordinary FUSE users.

## Build and inspect

From the repository root:

```powershell
Push-Location formal/crypto-policy
lake build
lake exe cryptoPolicy
lake env lean Main.lean
Pop-Location
```

`lake exe cryptoPolicy` emits a JSON catalog. `Main.lean` prints axioms for representative classification and parameter theorems. The automated test `tests/test_crypto_formal.py` runs only when `FUSE_CRYPTO_FORMAL_TESTS=1` and `lake` is available. The dedicated GitHub Actions workflow installs the pinned Lean toolchain, builds the project, runs the axiom audit, and enables the Python/Lean differential test.

## What the model proves

The proofs establish that the finite definitions in this project classify the listed classical public-key family as quantum-exposed under this policy, do not classify unknown, standardized PQC, or hybrid entries as classical public-key findings, and map only the listed ML-KEM, ML-DSA, and SLH-DSA parameter suffixes to their declared NIST quantum security categories. `decide` checks the finite table membership claims. These statements have no domain-specific axioms; Lean's standard logical axioms such as `propext`, `Classical.choice`, and `Quot.sound` may appear in the kernel's axiom report.

The differential test checks the executable JSON table against the Python classifier for every catalog entry. It catches model/runtime drift in those fields. It does not prove the Python parser finds every relevant use, that lexical matches are reachable, that the JSON writer is universally correct, or that real-world algorithm implementations satisfy a standard.

The project is not a formalization of NIST FIPS 203/204/205, a proof of cryptographic security, a lattice estimator, or a port of Anthropic's lattice theorems. It does not use `sorry`, `admit`, `native_decide`, Mathlib, unverified generated artifacts, or imported third-party proofs. CI rejects these proof placeholders and checks the printed axiom report for `sorryAx`.
