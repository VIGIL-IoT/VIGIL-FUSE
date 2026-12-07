# Universal Scanner Contracts

This document describes the opt-in, programmatic scanner foundation in `vigil_fuse.scanner_contracts`. It does not change the existing `fuse scan` pipeline or its finding and report schemas. Existing optional analyzer entry points continue to work as before. Callers that want the new registry must construct it and invoke it explicitly.

## What the foundation provides

- Versioned adapter manifests that declare capabilities, target types, platforms, network behavior, offline enforcement, filesystem behavior, output formats, resource tier, and license review status.
- An immutable execution policy with target-identity and canonical target-path scoped, optionally expiring authorization for high-risk operations.
- Runtime executable and version discovery, configuration overrides, disabled-adapter handling, and stable registry ordering.
- A shared argument-array process runner with timeout, process-tree cleanup, cancellation, per-stream output limits, isolated per-run user directories, sensitive-environment filtering, and sanitized process provenance.
- Normalized observations that retain backend identifiers and severity fields, redact evidence, hash target identity and canonical target path, and derive stable observation IDs and raw-result digests.
- Bounded batch execution. `AdapterRegistry.execute_many` accepts a concurrency value from 1 through 32, schedules at most that many requests at once, and returns results in request order.
- Initial registry adapters for Syft, OSV-Scanner, and Gitleaks Git history. They wrap existing FUSE adapter functions and do not make those tools required dependencies.

## Configuration

The example configuration includes a default-deny scanner policy and an adapter-specific table:

```toml
[scanner]
profile = "safe"
network_access = "deny"
resource_class = "standard"
concurrency = 1
timeout_seconds = 180
stdout_limit_bytes = 52428800
stderr_limit_bytes = 2097152

[adapters.osv-scanner]
enabled = true
timeout_seconds = 120
tool_path = "path/to/osv-scanner"
resource_class = "standard"

[adapters.osv-scanner.options]
format = "json"
```

`load_config` validates these sections and preserves defaults for configurations that omit them. Adapter options are namespaced and limited to scalar TOML values. The registry currently consumes `enabled`, `tool_path`, and resource settings; adapter-specific `options` are retained for adapter implementations to interpret.

## Programmatic use

The existing CLI does not start this registry automatically. A caller can use the configuration and registry directly:

```python
from pathlib import Path

from vigil_fuse.config import load_config
from vigil_fuse.scanner_contracts import (
    AdapterInvocation,
    default_scanner_registry,
    execution_policy_from_settings,
    target_path_sha256,
)

config = load_config("fuse.toml")
target = Path(".").resolve()
registry = default_scanner_registry()
target_identity = config.target_label or "path-sha256:" + target_path_sha256(target)
policy = execution_policy_from_settings(
    config.scanner, config.adapter("osv-scanner")
)
invocation = AdapterInvocation(
    target=target,
    output_dir=Path(".fuse-results"),
    target_type="source_tree",
    target_identity=target_identity,
    policy=policy,
    adapter_settings=config.adapter_settings,
)

discovered = registry.discover(
    capability="sca",
    target_type="source_tree",
    policy=policy,
    target_identity=target_identity,
    target_path=target,
    adapter_settings=config.adapter_settings,
)
result = registry.execute("osv-scanner", invocation)
```

Discovery defaults to the safe execution policy and asks enabled, policy-compatible executables for a bounded version string. Disabled or policy-blocked adapters are not probed. Execution runs only when `execute` or `execute_many` is called. With the default network-deny policy, the OSV adapter requests its offline mode and uses locally available data. A missing tool, blocked adapter, timeout, cancellation, parse error, or backend failure is represented as a distinct result status; none is reported as a clean scan.

## Implementing an adapter

Each adapter registers a manifest and a handler. The handler receives the same `AdapterInvocation` checked by the registry and must use the manifest-aware runner for child processes:

```python
from vigil_fuse.analyzer_runtime import AdapterResult, run_safe_process
from vigil_fuse.model import AnalyzerStatus, Finding
from vigil_fuse.scanner_contracts import (
    AdapterInvocation,
    AdapterManifest,
    AdapterParseError,
    AdapterRegistry,
    ExecutableIdentity,
    ExecutionPolicy,
    NetworkBehavior,
)

manifest = AdapterManifest(
    adapter_id="example-scanner",
    display_name="Example scanner",
    executable=ExecutableIdentity("example-scanner"),
    capabilities=("sca",),
    supported_targets=("source_tree",),
    network_behavior=NetworkBehavior.NONE,
    supports_offline=True,
    output_formats=("json",),
)


def handle_example(invocation: AdapterInvocation) -> AdapterResult:
    completed = run_safe_process(
        ["example-scanner", "scan", "--format", "json", str(invocation.target)],
        invocation=invocation,
        manifest=manifest,
        limits=manifest.default_limits,
        cwd=invocation.target,
    )
    if completed.returncode != 0:
        return AdapterResult(
            status=AnalyzerStatus(
                name=manifest.adapter_id,
                status="failed",
                detail="The scanner returned a nonzero exit code.",
            )
        )

    try:
        findings: tuple[Finding, ...] = parse_strict_json(completed.stdout)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AdapterParseError("scanner output is malformed") from exc
    return AdapterResult(
        status=AnalyzerStatus(
            name=manifest.adapter_id,
            status="completed",
            findings=len(findings),
        ),
        findings=findings,
    )


registry = AdapterRegistry()
registry.register(manifest, handler=handle_example)
result = registry.execute("example-scanner", invocation)
```

`parse_strict_json` is adapter-specific: it must validate the expected schema, bound input size, preserve backend rule and advisory identifiers, and produce existing FUSE `Finding` values without upgrading observation to reachability or validation. The invocation must carry a policy selected by the caller; `ExecutionPolicy.safe()` is a default-deny starting point when the application does not build one from configuration. The safe runner derives the canonical target-path digest from that invocation, verifies the command executable against the manifest, and evaluates network, offline, target, and subprocess policy before starting the child. It accepts an argument array, not a shell command.

When a parser recognizes malformed scanner output, it should raise `AdapterParseError`. The registry returns the distinct `parse_error` result status with a fixed sanitized message; it does not expose raw parser exception text. Unexpected handler exceptions remain `backend_error` results.

For a manifest with optional network behavior, declare and implement an actual offline enforcement mechanism. A `TOOL_FLAG` declaration requires the handler to pass and validate the tool's offline flag. A `CONTAINER` declaration is eligible only while the corresponding analyzer sandbox actively disables network access. `supports_offline=True` by itself is not enforcement.

### New adapter checklist

- [ ] Manifest and contract version
- [ ] Engine, CLI, rules, and data license metadata
- [ ] Capability and target declarations
- [ ] Platform declaration
- [ ] Network behavior and enforceable offline behavior
- [ ] Resource tier, timeout, concurrency, and output limits
- [ ] Runtime executable discovery and bounded version probe
- [ ] Argument-array command construction through `run_safe_process`
- [ ] Strict parser that preserves backend identity
- [ ] Observation normalization and evidence bounds
- [ ] Executable and data provenance
- [ ] Secret and path redaction
- [ ] Unit tests for valid and malformed output
- [ ] Failure, unavailable, unsupported, timeout, cancellation, and policy tests
- [ ] Offline behavior and limitations documented

For a network operation, the application must construct an `ExecutionAuthorization` for the exact `target_identity`, the canonical target path digest, and every requested high-risk operation. The configuration file does not create approval. For example, an authorization can be passed separately to `execution_policy_from_settings` when the calling application has obtained approval:

```python
from vigil_fuse.scanner_contracts import (
    ExecutionAuthorization,
    execution_policy_from_settings,
)

authorization = ExecutionAuthorization(
    authorization_id="approval-record-42",
    approved_by="repository-owner",
    target_identity=target_identity,
    target_path_sha256=target_path_sha256(target),
    operations=("network",),
    expires_at="2027-01-01T00:00:00Z",
)
policy = execution_policy_from_settings(
    config.scanner,
    authorization=authorization,
    granted_operations=("subprocess", "network"),
)
```

`network_access = "allow"` alone does not grant network access. Filesystem writes, active web requests, remote APIs, live Kubernetes operations, target execution, credential use, and database or rule downloads likewise require a declared operation and explicit authorization where the operation is high risk. Every operation listed by a manifest in `dangerous_modes` requires target-scoped authorization, including extension-defined operation names.

## Execution and resource boundaries

`ResourceLimits` bounds wall-clock time and captured stdout and stderr. The shared runner uses argument arrays, closes stdin, isolates temporary user/config/cache paths, kills the process tree on timeout or cancellation, and records only bounded metadata for the process streams. Raw stdout and stderr remain available to the adapter parser while the process is running; the provenance record stores byte counts, hashes, and truncation state, with an empty preview.

The `light`, `normal`, `heavy`, and `campaign` resource classes are policy compatibility tiers. The legacy names `small`, `standard`, and `large` remain accepted at the matching `light`, `normal`, and `heavy` levels. These tiers declare admission requirements; they do not themselves impose CPU or memory quotas. Host execution does not currently enforce CPU or memory quotas. When the existing Docker analyzer sandbox is explicitly active, it applies its fixed container limits and network setting. A manifest declaring container-enforced offline mode is eligible only while that tool has an active sandbox configured to disable networking; OSV's bridge-network exception does not qualify. The registry does not enable Docker on its own. Callers should not describe a host process as CPU- or memory-isolated.

`execute_many` bounds active adapter jobs to the supplied concurrency and returns in input order, regardless of completion timing. It does not change the current CLI's sequential scan behavior.

Under registry policy, inherited credentials are forwarded only when a target-scoped `credential_access` authorization is present and the existing exact tool/environment allowlist also names the variable. `run_safe_process(command, invocation=..., manifest=...)` also requires sensitive explicit overrides to be allow-listed and authorized for the invocation's identity and canonical path digest, which it derives from `invocation.target`. It rechecks manifest and network policy before launch. A handler cannot use the ambient allowlist or direct `_run` overrides to bypass registry policy. The shared runner removes inherited `GIT_CONFIG_*` overrides and common runtime injection variables. This is defense in depth, not an operating-system sandbox.

## Results, evidence, and provenance

`AdapterExecutionResult` separates success, partial output, unsupported targets, unavailable tools, skipped adapters, timeout, cancellation, parse error, backend error, and policy rejection. It can carry:

- executable path, version, bounded executable SHA-256, target identity hash, canonical target-path digest, redacted arguments, timestamps, exit code, and execution profile;
- process status and stdout/stderr byte counts, hashes, and truncation flags;
- artifact references with relative paths, media types, and digests;
- normalized observations, warnings, errors, and coverage details.

`ScannerObservation` preserves backend rule IDs and names, external and normalized severity, source fingerprint, package identity, weakness and advisory identifiers, applicability, validation state, and bounded code-flow evidence. Target identity and target path are represented by SHA-256 scope tags, not copied into each observation. These hashes are unsalted stable tags, not confidentiality controls: low-entropy labels or predictable paths may be guessed. Observation IDs exclude timestamps and adapter versions so repeated results for the same target, rule, location, and backend fingerprint remain stable. The raw-result digest changes when the redacted finding content changes.

Evidence text, tool versions, external severity labels, and data provenance strings are bounded and passed through the shared redactor. Secret evidence stores a SHA-256 and a redacted preview, never the matched value; absolute and parent-traversal locations are replaced with `[outside-target]`. Provenance URLs remove user information and fragments and redact sensitive query values. Callers should still review stored reports and artifacts because adapter-generated files can contain raw data.

`DataProvenance` records the source, optional URL and version, retrieval time, SHA-256, snapshot identifier, license metadata, and attribution for rule or vulnerability data. The initial adapters do not infer complete database-license metadata. Their license entries deliberately remain `unverified` with redistribution `unknown` until reviewed.

## Initial adapter declarations

| Adapter | Capability | Targets | Network declaration | Offline behavior |
| --- | --- | --- | --- | --- |
| Syft | SBOM generation | source tree, manifest, lockfile | none | local target scan |
| OSV-Scanner | software composition analysis | source tree, manifest, lockfile, SBOM | optional | tool offline flag |
| Gitleaks history | secret scan | Git repository | none | local history only |

All three adapters are existing optional FUSE integrations. Their manifests use unverified tool/data/rule license metadata; the values are not legal conclusions.

## Deliberate limits of v1

This layer is a contracts and runtime foundation, not a universal detection engine. It does not add a default Opengrep/SAST engine, classifier, new vulnerability database, active web/API/Kubernetes integration, finding correlation, reachability analysis, risk ranking, remediation, or a new GUI. Those additions should register new manifests and handlers without changing the stable observation and policy contracts. Correlation, reachability, and reporting layers should wait until their schemas are separately designed.

## Qualification

The repository tests exercise policy gates, configuration validation, executable discovery, observation identity and redaction, runner time/output/cancellation behavior, and registry result states. Windows local results and Linux CI results must be reported separately. External analyzer behavior is validated only when that executable is installed and an explicit fixture or scan is run; registry unit tests do not claim live-tool validation.
