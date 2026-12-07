# ADR-0009: Add a shared scanner contract and policy layer

## Status

Accepted for the v1 scanner foundation.

## Context

FUSE already has optional analyzers, normalized findings, bounded subprocess helpers, and report artifacts. Each adapter has its own discovery, target handling, status mapping, and network assumptions. New analyzers need a common way to declare capabilities and targets, be selected under a shared policy, run within bounded resources, and preserve provenance without replacing the existing report schema.

## Decision

Add an opt-in `vigil_fuse.scanner_contracts` module. Its manifests describe adapter identity, capability, targets, platform, network and offline behavior, filesystem behavior, formats, resource tier, and license review metadata. The registry discovers tools at runtime, checks configuration and execution policy before invoking a handler, and returns normalized statuses, observation records, and provenance.

Use the existing analyzer subprocess runtime for compatibility. Extend it with per-stream limits, cancellation propagation, and process metadata. The argument-array safe runner requires both the actual `AdapterInvocation` and its `AdapterManifest`, derives the canonical target-path digest from the invocation, and rechecks network and offline policy before launch. Keep the current `Finding`, analyzer entry points, CLI flow, and report schemas unchanged. Migrate three existing optional integrations into the registry: Syft, OSV-Scanner, and Gitleaks Git history.

Give adapters an `AdapterParseError` for recognized malformed output. The registry maps it to the distinct parse-error result using a fixed sanitized message, while unexpected handler exceptions remain backend errors.

High-risk operations require authorization scoped to both the target identity and the canonical target path digest, with an optional expiry. Every operation declared in `dangerous_modes` requires that authorization, including extension-defined names. Network deny remains the default. Container-enforced offline declarations are eligible only while an active sandbox configures no networking for that tool. Evidence is bounded and redacted; stable observation IDs include target scope tags without storing absolute target paths. These unsalted hashes are stable identifiers, not confidentiality controls, because predictable inputs can be guessed. Provenance URLs remove user information and fragments and redact sensitive query values.

## Alternatives considered

- Continue creating scanner-specific discovery and dispatch paths. This duplicates policy, status, and provenance behavior as integrations grow.
- Replace the existing analyzer API and report schema. This would break current callers and add integration risk unrelated to the foundation.
- Treat raw SARIF or another backend format as the internal model. This couples observations to individual tools and loses FUSE's existing normalized fields.
- Add all tools as package dependencies or execute every available tool automatically. This would make optional integrations mandatory or cause unexpected scans and network activity.

## Consequences

- Existing CLI and report consumers remain compatible, while new callers can opt into the registry.
- Missing tools, unsupported targets, policy blocks, timeouts, cancellations, parse errors, and backend failures remain distinguishable from success.
- Host execution enforces time and output bounds but does not impose CPU or memory quotas. The existing Docker sandbox is separate and remains opt-in.
- Target-scoped authorization cannot be transferred to another canonical path with the same caller label. The registry verifies the invocation target path before policy evaluation.
- Credential forwarding through the registry requires both target-scoped authorization and an exact tool/environment allowlist. Explicit sensitive overrides are separately gated.
- Adapter licensing is represented explicitly, but tool and database license metadata remains unverified until reviewed.
- New detection engines, active integrations, correlation, reachability, ranking, remediation, and GUI work remain separate feature branches built against this contract.

## Evidence

`src/vigil_fuse/scanner_contracts.py`, `src/vigil_fuse/scanner_redaction.py`, `src/vigil_fuse/analyzer_runtime.py`, `src/vigil_fuse/config.py`, `tests/test_scanner_contracts.py`, and `tests/test_scanner_config.py`.
