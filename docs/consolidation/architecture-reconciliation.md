# Canonical architecture reconciliation

This integration combines scanner foundation `7e295837`, federation `d23abb7`, crypto `700e252`, and pitch `b0309e9` on main `f1c5086`. These source references identify the reviewed work; they do not establish final merge or qualification.

| Responsibility | Scanner foundation | Federation / crypto | Canonical design and reason | Coverage |
| --- | --- | --- | --- | --- |
| Executable adapters | `AdapterManifest`, `AdapterRegistry` | Producer metadata and CLI calls | One scanner registry supplies executable manifests and producer metadata; legacy adapter calls pass its policy gate. Routing remains a separate planning responsibility. | Scanner contract and federation bridge tests |
| Execution authority | `ExecutionPolicy`, target authorization | Explicit selected routes and external crypto authorization | Scanner policy controls adapter invocation. A selected route alone never establishes execution or live validation. | Scanner policy, CLI profile tests |
| Child processes | Cancellation, per-stream budgets, metadata in `analyzer_runtime` | Target-aware resolution, Git control isolation, relative PATH removal | Preserve both in the common runtime. Container lifecycle cleanup uses the same bounded process runner. | Analyzer, executable resolution, scanner contract tests |
| Container isolation | Existing analyzer sandbox | Passive analyzer `SandboxPolicy` | `ContainerPolicy` and shared isolation arguments live in `analyzer_sandbox`; `SandboxPolicy` remains a compatibility alias. Mount mappings differ by adapter protocol, not security authority. | Sandbox and compatibility tests |
| Capabilities | Manifest declarations | Capability preference and profile routing | Registry metadata describes producers; the federation capability catalogue specifies selection order and profile scope. It does not launch processes. | Producer routing and registry projection tests |
| Normalized observations | `ScannerObservation`, adapter execution result | Existing `Finding`, components and capability statuses | Findings remain canonical product findings. Scanner observations adapt existing findings; the bridge preserves the complete normalized adapter result. | Scanner reporting and bridge regression tests |
| Run records | Runtime execution metadata | `ProducerRun`, sandbox/coverage/provenance records | Runtime metadata describes process behavior; producer runs are the versioned report envelope. Neither substitutes for evidence or authenticated artifact ownership. | Report schema and graph tests |
| Readiness | Discovery/version facts | Independent doctor readiness stages | Preserve binary presence, version probe, adapter availability, adapter validation and live validation independently; derive summary only afterward. | Doctor profile tests |
| Crypto | Shared passive analyzer contract | Crypto normalization, TLS observation, CBOM | OQS uses the shared passive facade and runtime. Crypto inventory schema 1.0 and CycloneDX 1.7 describe different documents from scan schema 1.19. | Crypto and formal correspondence tests |

The product scan report remains schema 1.19 and evidence graph remains schema 1.1. Earlier scan schemas remain packaged for compatibility. Imported producer artifact relationships are assertions with report provenance; imports do not open artifacts or authenticate their contents.

The crypto subsystem reports presence and bounded observations. It does not establish build inclusion, runtime reachability, exploitability, migration urgency, comprehensive TLS security, or universal quantum vulnerability. The finite Lean policy does not prove cryptographic implementations secure.

The existing Vercel design is preserved. Only stale product schema labels are refreshed. Pitch content retains explicit supported, optional, partial and experimental distinctions.

Qualification evidence must identify the exact final source snapshot. Earlier branch test counts and synthetic analyzer runs are historical evidence, not substitutes for combined validation. Hosted checks, representative targets and unavailable toolchains remain separately recorded.
