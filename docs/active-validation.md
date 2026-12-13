# Authorized active validation

FUSE keeps live target interaction separate from `scan`. Normal scans and producer profiles do not include active network validators. The first active producer is SSLyze 7.0.1, scoped to TLS protocol negotiation for one explicitly supplied HTTPS origin. The upstream project describes the CLI and Docker interface in its [README](https://github.com/nabla-c0d3/sslyze) and publishes the [7.0.1 release](https://github.com/nabla-c0d3/sslyze/releases/tag/7.0.1), [JSON schema](https://github.com/nabla-c0d3/sslyze/blob/7.0.1/json_output_schema.json), and [AGPL license](https://github.com/nabla-c0d3/sslyze/blob/7.0.1/LICENSE.txt).

## Authorization

`authorize-target` records an operator attestation for one exact origin. It does not contact the origin, verify ownership, or authenticate the approver. The operator is responsible for confirming written authorization from the target owner before creating the file. The default validity is one hour; the maximum accepted lifetime is 24 hours. The grant permits only `network` and `tls_endpoint_validation` operations.

```powershell
vigil-fuse authorize-target https://lab.example `
  --approved-by "approved lab team" `
  --output .fuse-results/lab-authorization.json `
  --confirm-authorization
```

The target must be an HTTPS origin without a path, query, fragment, or credentials. The artifact binds the canonical origin and its SHA-256 scope digest. Do not reuse an authorization file for another hostname or port.

## Plan and execute

Planning validates the source report, finding identifier, target origin, and pinned image reference. It does not inspect Docker, run a tool, or contact the target.

```powershell
vigil-fuse validate findings.json `
  --finding FUSE-FINDING-ID `
  --target https://lab.example `
  --image nablac0d3/sslyze:7.0.1@sha256:1cda563b57148b73d16d2e3ca30cc966be91fe5b9430215747096b6d3f555d19 `
  --plan
```

Execution requires a matching, unexpired authorization file and the official digest-pinned image already present in the local Docker store:

```powershell
vigil-fuse validate findings.json `
  --finding FUSE-FINDING-ID `
  --target https://lab.example `
  --image nablac0d3/sslyze:7.0.1@sha256:1cda563b57148b73d16d2e3ca30cc966be91fe5b9430215747096b6d3f555d19 `
  --authorization-file .fuse-results/lab-authorization.json `
  --output .fuse-results/active-validation.json
```

The adapter inspects the exact image locally, then uses Docker `--pull=never`. It runs as a non-root user with a read-only root filesystem, dropped capabilities, no-new-privileges, bounded CPU, memory, process count, scratch space, timeout, and output. Network bridge access is enabled only for this authorized operation. It does not use host networking, privileged mode, host namespaces, mounts, devices, or the Docker socket.

The fixed SSLyze arguments request TLS 1.0 through TLS 1.3 protocol support only. The normalized output records observed support booleans and protocol coverage. Raw tool output is discarded after parsing; the artifact retains its SHA-256 digest. Parser, image, Docker, timeout, and policy failures are recorded as incomplete statuses and never become a clean security conclusion.

## Evidence and limits

The versioned `fuse-active-validation/1.0` sidecar binds the source report hash, source finding ID and hash, target-scope digest, authorization identity, image digest, run status, coverage, normalized observations, and unresolved correlation. The adjacent evidence graph adds a `corresponds_to` edge with assertion `UNKNOWN`; it does not change or replace the canonical finding.

## Detection is not validation

A static candidate such as `shell=True`, a credential-like test literal, an AES-ECB reference, or a TLS verification bypass remains an observation even if SSLyze reports protocol support at a supplied endpoint. The endpoint may not belong to the build or code path represented by the finding. The synthetic regression in `tests/test_active_validation.py` keeps correlation unresolved and checks that graph import leaves the original finding byte-for-byte unchanged. It makes no vulnerability claim about OpenTitan or any other project.

`TLS 1.2 supported` is an observed protocol fact, not automatically a vulnerability. This producer does not test certificate policy, cipher suites, application behavior, authentication, exploitation, or target writes. On 2026-12-13, the authorized route completed against a private, unexposed Docker-bridge TLS fixture using the verified SSLyze 7.0.1 image digest above. That local result does not validate a public endpoint or establish correlation to a code finding. Nmap, ZAP, and Nuclei active producers are not included.

For evaluation, keep detection coverage and precision separate from validation coverage and security-validation precision. Also report active run success, failure, timeout and partial rates, plus false escalation, false dismissal and abstention rates. Do not publish accuracy or precision values without a labeled, independent evaluation set and explicit denominators.
