# ADR-0010: Authorized active validation

- Status: accepted
- Date: 2026-12-10
- Deciders: VIGIL-FUSE maintainers

## Context

FUSE already has native electronics and embedded analysis, passive producer adapters, an evidence graph, bounded process execution, and target-scoped authorization. Live endpoint checks must use those contracts without making normal `scan` infer targets from source files or configuration.

The product layers remain distinct:

- Native FUSE discovers electronics, firmware, hardware, and software security candidates.
- Passive external producers contribute selected local analysis evidence.
- AI-assisted review is contextual and non-authoritative.
- Active validation interacts with one explicitly authorized live target and emits a separate evidence artifact.

Detection and security validation remain separate. An observation does not prove exploitability or modify a canonical finding.

## Decision

The first active capability is `tls.endpoint-validation`, implemented by SSLyze 7.0.1 in a digest-pinned local Docker image. It checks protocol support for one exact HTTPS origin. The active adapter appears only in `default_scanner_registry(include_active=True)` and is not part of ordinary scanner discovery or producer profiles.

The separate `authorize-target` command creates a short-lived operator attestation bound to a canonical origin digest and the exact `network` plus `tls_endpoint_validation` operations. The command does not contact the target or prove the approver's authority. Execution rejects expired, mismatched, path-scoped, wildcard, or over-privileged grants.

The separate `validate` command supports an inert `--plan`. Execution requires a source report and exact finding identifier, matching authorization file, and an official SSLyze image pinned by SHA-256 digest and already present locally. Docker uses `--pull=never`, bridge networking, a non-root user, read-only root, dropped capabilities, no-new-privileges, resource limits, bounded scratch, and output limits. The fixed command contains no exploit probes, arbitrary scripts, host networking, mounts, Docker socket, privileged mode, or user-controlled tool arguments.

The output is a versioned active-validation sidecar. It stores hashes, scope and authorization identity, tool and image provenance, protocol-only observations, coverage, and unresolved correlation. Raw tool output is not persisted. The evidence graph links the source finding to the sidecar as `corresponds_to` with `UNKNOWN` assertion and records target observations. It never edits source finding severity, confidence, applicability, or validation fields.

## Consequences

- `scan` remains passive and never promotes source-discovered URLs or addresses into targets.
- Network execution is blocked without exact scope authorization and remains blocked under network-deny policy.
- Missing Docker or a missing image is unavailable; the workflow never pulls or falls back to host execution.
- Parser fixtures and CLI plan tests do not establish live producer integration. No live endpoint has been used for this implementation.
- Nmap, ZAP, Nuclei templates, exploit execution, credential testing, target mutation, and physical interaction remain out of scope.
- Metrics must separate detection, validation, active execution, false escalation, false dismissal, and abstention. No precision number is claimed without independent labels and denominators.

## Alternatives considered

- Adding active flags to `scan` was rejected because it would blur passive analysis and live target interaction.
- Running multiple active producers at once was rejected in favor of one narrow TLS capability with bounded output.
- Allowing tool image pulls, arbitrary arguments, host networking, or unrestricted templates was rejected because each expands network or execution authority beyond the explicit TLS observation.
