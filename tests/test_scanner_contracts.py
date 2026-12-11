from __future__ import annotations

import hashlib
import socket
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from vigil_fuse.analyzer_runtime import (
    AdapterResult,
    AnalyzerOutputLimitError,
    _run,
    analyzer_network_isolated,
    analyzer_sandbox_context,
    process_execution_policy,
    resolve_analyzer_executable,
)
from vigil_fuse.analyzer_sandbox import AnalyzerSandbox
from vigil_fuse.model import AnalyzerStatus, Finding
from vigil_fuse.scanner_contracts import (
    AdapterExecutionStatus,
    AdapterInvocation,
    AdapterManifest,
    AdapterParseError,
    AdapterRegistry,
    DataProvenance,
    ExecutableIdentity,
    ExecutionAuthorization,
    ExecutionPolicy,
    LicenseMetadata,
    NetworkBehavior,
    TargetScope,
    OfflineEnforcement,
    ResourceLimits,
    capture_process_executions,
    default_scanner_registry,
    execute_legacy_adapter,
    execution_policy_from_settings,
    run_safe_process,
    scanner_observation_from_finding,
    target_path_sha256,
)
from vigil_fuse.scanner_redaction import (
    create_secret_evidence,
    redact_command_arguments,
    redact_sensitive_text,
)


def _manifest(**overrides: object) -> AdapterManifest:
    values: dict[str, object] = {
        "adapter_id": "probe",
        "display_name": "Probe scanner",
        "executable": ExecutableIdentity("probe"),
        "capabilities": ("sast",),
        "supported_targets": ("source_tree",),
        "supported_platforms": ("any",),
        "required_operations": ("subprocess",),
    }
    values.update(overrides)
    return AdapterManifest(**values)  # type: ignore[arg-type]


def _invocation(tmp_path: Path, policy: ExecutionPolicy | None = None) -> AdapterInvocation:
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    return AdapterInvocation(
        target=target,
        output_dir=tmp_path / "reports",
        target_type="source_tree",
        target_identity="repo:sample",
        policy=policy or ExecutionPolicy.safe(),
    )


def _process_contract(
    tmp_path: Path,
    policy: ExecutionPolicy | None = None,
    *,
    target: Path | None = None,
    **manifest_overrides: object,
) -> tuple[AdapterManifest, AdapterInvocation]:
    target_path = target or tmp_path / "target"
    target_path.mkdir(parents=True, exist_ok=True)
    invocation = AdapterInvocation(
        target=target_path,
        output_dir=tmp_path / "reports",
        target_type="source_tree",
        target_identity="repo:sample",
        policy=policy or ExecutionPolicy.safe(),
    )
    manifest = _manifest(
        executable=ExecutableIdentity(Path(sys.executable).stem),
        **manifest_overrides,
    )
    return manifest, invocation


def _finding(**overrides: object) -> Finding:
    values: dict[str, object] = {
        "id": "SEMgrep:1",
        "fingerprint": "stable-fingerprint",
        "rule_id": "semgrep.python.test",
        "rule_version": "1",
        "analyzer": "semgrep",
        "title": "Possible token=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "severity": "high",
        "confidence": "medium",
        "category": "software-source",
        "file": "src/app.py",
        "start_line": 12,
        "end_line": 12,
        "evidence": "password=sample-secret-value",
        "explanation": "The rule matched a candidate.",
        "potential_impact": "Review the affected code.",
        "remediation": "Remove or rotate exposed credentials.",
        "references": ("https://cwe.mitre.org/data/definitions/798.html",),
        "cwe": ("CWE-798",),
        "engine_rule_id": "python.test.original",
        "engine_rule_name": "Original backend rule name",
        "external_severity": "ERROR",
    }
    values.update(overrides)
    return Finding(**values)  # type: ignore[arg-type]


def test_manifest_rejects_invalid_identity_and_unbounded_limits() -> None:
    with pytest.raises(ValueError, match="(?i)adapter id"):
        _manifest(adapter_id="../probe")
    with pytest.raises(ValueError, match="resource limit"):
        ResourceLimits(timeout_seconds=0)
    with pytest.raises(ValueError, match="resource limit"):
        ResourceLimits(stdout_limit_bytes=100_000_000)


@pytest.mark.parametrize("resource_class", ("light", "normal", "heavy", "campaign"))
def test_manifest_and_execution_policy_support_requested_resource_classes(
    resource_class: str,
) -> None:
    manifest = _manifest(resource_class=resource_class)
    policy = ExecutionPolicy(resource_class=resource_class)

    assert policy.is_compatible(manifest, target_identity="repo:sample")[0] is True


def test_campaign_resource_class_requires_campaign_policy() -> None:
    manifest = _manifest(resource_class="campaign")

    assert (
        ExecutionPolicy(resource_class="heavy").is_compatible(
            manifest, target_identity="repo:sample"
        )[0]
        is False
    )
    assert (
        ExecutionPolicy(resource_class="campaign").is_compatible(
            manifest, target_identity="repo:sample"
        )[0]
        is True
    )


def test_registry_filters_by_capability_target_platform_and_policy() -> None:
    registry = AdapterRegistry(executable_lookup=lambda _: None, version_lookup=lambda _: None)
    registry.register(_manifest(supported_platforms=("windows",)))

    assert [item.adapter_id for item in registry.filter(capability="sast")] == ["probe"]
    assert registry.filter(target_type="container_image") == ()
    assert registry.filter(platform="linux") == ()
    assert registry.filter(policy=ExecutionPolicy.safe()) == (
        _manifest(supported_platforms=("windows",)),
    )


def test_registry_discovers_executable_path_and_version_at_runtime() -> None:
    registry = AdapterRegistry(
        executable_lookup=lambda name: f"C:/tools/{name}.exe",
        version_lookup=lambda path: "probe 2.3.1" if path.endswith(".exe") else None,
    )
    registry.register(_manifest())

    discovered = registry.discover()

    assert len(discovered) == 1
    assert discovered[0].installed is True
    assert discovered[0].executable_path == "C:/tools/probe.exe"
    assert discovered[0].version == "probe 2.3.1"


def test_registry_redacts_untrusted_tool_versions(tmp_path: Path) -> None:
    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "probe token=version-secret",
    )
    registry.register(
        _manifest(executable=ExecutableIdentity(Path(sys.executable).stem)),
        handler=lambda _: AdapterResult(AnalyzerStatus(name="probe", status="completed"), ()),
    )

    discovered = registry.discover(target_type="source_tree")
    executed = registry.execute("probe", _invocation(tmp_path))

    assert discovered[0].version == "probe token=[REDACTED]"
    assert executed.provenance is not None
    assert executed.provenance.tool_version == "probe token=[REDACTED]"


def test_registry_version_probes_never_receive_allowlisted_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool_name = Path(sys.executable).stem
    monkeypatch.setenv("GITHUB_TOKEN", "ambient-version-token")
    monkeypatch.setenv("FUSE_ANALYZER_ENV_ALLOWLIST", f"{tool_name}:GITHUB_TOKEN")
    observed_values: list[str] = []

    def version_lookup(executable: str) -> str:
        completed = _run(
            [executable, "-c", "import os; print(os.getenv('GITHUB_TOKEN', 'missing'))"],
            timeout=5,
        )
        observed_values.append(completed.stdout.strip())
        return "test version"

    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=version_lookup,
    )
    registry.register(
        _manifest(executable=ExecutableIdentity(tool_name)),
        handler=lambda _: AdapterResult(AnalyzerStatus(name="probe", status="completed"), ()),
    )

    registry.discover(target_type="source_tree")
    result = registry.execute("probe", _invocation(tmp_path))

    assert result.status is AdapterExecutionStatus.SUCCESS
    assert observed_values == ["missing", "missing"]


def test_registry_discovery_skips_version_probes_for_disabled_or_blocked_adapters() -> None:
    probed: list[str] = []
    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda path: probed.append(path) or "test version",
    )
    registry.register(
        _manifest(
            network_behavior=NetworkBehavior.REQUIRED,
            required_operations=("subprocess",),
        )
    )

    blocked = registry.discover(policy=ExecutionPolicy.safe())
    disabled = registry.discover(
        policy=ExecutionPolicy.safe(),
        adapter_settings={"probe": {"enabled": False}},
    )

    assert blocked[0].policy_compatible is False
    assert disabled[0].enabled is False
    assert probed == []


def test_registry_preserves_container_executable_resolution_for_handlers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    invocation = _invocation(tmp_path)
    sandbox = AnalyzerSandbox(
        runtime="docker",
        images={"syft": "sha256:" + "a" * 64},
        target=invocation.target,
    )
    resolved_in_handler: list[str | None] = []
    registry = AdapterRegistry(version_lookup=lambda _: "syft 1.0")

    def handler(_: AdapterInvocation) -> AdapterResult:
        resolved_in_handler.append(resolve_analyzer_executable("syft"))
        return AdapterResult(AnalyzerStatus(name="syft", status="completed"), ())

    registry.register(
        _manifest(adapter_id="syft", executable=ExecutableIdentity("syft")),
        handler=handler,
    )
    inspected = subprocess.CompletedProcess(
        args=["docker", "image", "inspect"],
        returncode=0,
        stdout="sha256:" + "a" * 64 + '|["/syft"]\n',
        stderr="",
    )
    monkeypatch.setattr(
        "vigil_fuse.analyzer_runtime.subprocess.run", lambda *args, **kwargs: inspected
    )

    with analyzer_sandbox_context(sandbox, target=invocation.target):
        result = registry.execute("syft", invocation)

    assert result.status is AdapterExecutionStatus.SUCCESS
    assert resolved_in_handler == ["/syft"]


def test_policy_requires_explicit_authorization_for_active_modes() -> None:
    scope = TargetScope.from_url("https://lab.example")
    active = _manifest(
        adapter_id="web-probe",
        dangerous_modes=("active_web",),
        required_operations=("subprocess", "active_web", "network"),
        network_behavior=NetworkBehavior.ACTIVE,
        target_scope_kinds=("url-origin",),
        supports_offline=False,
    )
    safe = ExecutionPolicy.safe()

    assert (
        safe.is_compatible(
            active,
            target_identity=scope.identity,
            target_scope_sha256=scope.digest,
            target_scope_kind=scope.kind,
        )[0]
        is False
    )
    with pytest.raises(ValueError, match="authorization"):
        ExecutionPolicy(
            profile="authorized-active",
            network_access="allow",
            granted_operations=("subprocess", "network", "active_web"),
        )

    authorization = ExecutionAuthorization(
        authorization_id="approval-42",
        approved_by="repository-owner",
        target_identity=scope.identity,
        target_path_sha256=None,
        operations=("network", "active_web"),
        target_scope_sha256=scope.digest,
        target_scope_kind=scope.kind,
    )
    policy = ExecutionPolicy(
        profile="authorized-active",
        network_access="allow",
        granted_operations=("subprocess", "network", "active_web"),
        authorization=authorization,
    )
    assert (
        policy.is_compatible(
            active,
            target_identity=scope.identity,
            target_scope_sha256=scope.digest,
            target_scope_kind=scope.kind,
        )[0]
        is True
    )
    assert (
        policy.is_compatible(
            active,
            target_identity=scope.identity,
            target_scope_sha256=TargetScope.from_url("https://other.example").digest,
            target_scope_kind=scope.kind,
        )[0]
        is False
    )


def test_target_mutation_requires_target_scoped_authorization() -> None:
    mutating = _manifest(
        filesystem_behavior="read-write",
        required_operations=("subprocess", "target_write"),
    )
    with pytest.raises(ValueError, match="authorization"):
        ExecutionPolicy(granted_operations=("subprocess", "target_write"))

    authorization = ExecutionAuthorization(
        authorization_id="write-approval",
        approved_by="repository-owner",
        target_identity="repo:sample",
        target_path_sha256=target_path_sha256(Path("repo/sample")),
        operations=("target_write",),
    )
    policy = ExecutionPolicy(
        profile="authorized-write",
        granted_operations=("subprocess", "target_write"),
        authorization=authorization,
    )
    assert (
        policy.is_compatible(
            mutating,
            target_identity="repo:sample",
            target_path_sha256=target_path_sha256(Path("repo/sample")),
        )[0]
        is True
    )
    assert (
        policy.is_compatible(
            mutating,
            target_identity="repo:other",
            target_path_sha256=target_path_sha256(Path("repo/sample")),
        )[0]
        is False
    )


def test_policy_factory_accepts_out_of_band_authorization() -> None:
    authorization = ExecutionAuthorization(
        authorization_id="network-approval",
        approved_by="repository-owner",
        target_identity="repo:sample",
        target_path_sha256=target_path_sha256(Path("repo/sample")),
        operations=("network",),
    )
    policy = execution_policy_from_settings(
        {"profile": "authorized-active", "network_access": "allow"},
        authorization=authorization,
        granted_operations=("subprocess", "network"),
    )
    path_hash = target_path_sha256(Path("repo/sample"))
    assert policy.operation_allowed("network", "repo:sample", target_path_sha256=path_hash) is True
    assert policy.operation_allowed("network", "repo:other", target_path_sha256=path_hash) is False


def test_target_scoped_authorization_cannot_transfer_between_paths(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    authorization = ExecutionAuthorization(
        authorization_id="write-approval",
        approved_by="repository-owner",
        target_identity="repo:sample",
        target_path_sha256=target_path_sha256(first),
        operations=("target_write",),
    )
    policy = ExecutionPolicy(
        profile="authorized-write",
        granted_operations=("subprocess", "target_write"),
        authorization=authorization,
    )
    manifest = _manifest(required_operations=("subprocess", "target_write"))

    assert (
        policy.is_compatible(
            manifest,
            target_identity="repo:sample",
            target_path_sha256=target_path_sha256(first),
        )[0]
        is True
    )
    assert (
        policy.is_compatible(
            manifest,
            target_identity="repo:sample",
            target_path_sha256=target_path_sha256(second),
        )[0]
        is False
    )


def test_unknown_declared_dangerous_modes_require_target_authorization() -> None:
    manifest = _manifest(
        dangerous_modes=("file_mutation",),
        required_operations=("subprocess", "file_mutation"),
    )
    policy = ExecutionPolicy(granted_operations=("subprocess", "file_mutation"))

    assert (
        policy.is_compatible(
            manifest,
            target_identity="repo:sample",
            target_path_sha256=target_path_sha256(Path("repo/sample")),
        )[0]
        is False
    )
    target_path_digest = target_path_sha256(Path("repo/sample"))
    authorization = ExecutionAuthorization(
        authorization_id="custom-operation-approval",
        approved_by="repository-owner",
        target_identity="repo:sample",
        target_path_sha256=target_path_digest,
        operations=("file_mutation",),
    )
    authorized = ExecutionPolicy(
        granted_operations=("subprocess", "file_mutation"),
        authorization=authorization,
    )
    assert (
        authorized.is_compatible(
            manifest,
            target_identity="repo:sample",
            target_path_sha256=target_path_digest,
        )[0]
        is True
    )


def test_offline_dangerous_network_mode_requires_an_enforcement_declaration() -> None:
    manifest = _manifest(
        dangerous_modes=("network",),
        supports_offline=True,
        network_behavior=NetworkBehavior.NONE,
        offline_enforcement=OfflineEnforcement.NONE,
    )

    assert ExecutionPolicy.safe().is_compatible(manifest, target_identity="repo:sample")[0] is False


def test_registry_binds_high_risk_authorization_to_invocation_target(tmp_path: Path) -> None:
    called = False

    def handler(_: AdapterInvocation) -> AdapterResult:
        nonlocal called
        called = True
        return AdapterResult(AnalyzerStatus(name="probe", status="completed"), ())

    invocation = _invocation(tmp_path)
    other_target = tmp_path / "other-target"
    authorization = ExecutionAuthorization(
        authorization_id="write-approval",
        approved_by="repository-owner",
        target_identity=invocation.target_identity,
        target_path_sha256=target_path_sha256(other_target),
        operations=("target_write",),
    )
    policy = ExecutionPolicy(
        profile="authorized-write",
        granted_operations=("subprocess", "target_write"),
        authorization=authorization,
    )
    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "python test executable",
    )
    registry.register(
        _manifest(
            filesystem_behavior="read-write", required_operations=("subprocess", "target_write")
        ),
        handler=handler,
    )

    result = registry.execute("probe", replace(invocation, policy=policy))

    assert result.status is AdapterExecutionStatus.POLICY_BLOCKED
    assert called is False


def test_offline_policy_accepts_only_adapters_with_enforced_offline_mode() -> None:
    policy = ExecutionPolicy.offline()
    supported = _manifest(
        network_behavior=NetworkBehavior.OPTIONAL,
        supports_offline=True,
        offline_enforcement=OfflineEnforcement.TOOL_FLAG,
    )
    unsupported = replace(
        supported,
        supports_offline=False,
        offline_enforcement=OfflineEnforcement.NONE,
    )

    assert policy.is_compatible(supported, target_identity="repo:sample")[0] is True
    assert policy.is_compatible(unsupported, target_identity="repo:sample")[0] is False


def test_container_offline_declaration_requires_an_active_network_isolated_sandbox() -> None:
    policy = ExecutionPolicy.offline()
    container_adapter = _manifest(
        network_behavior=NetworkBehavior.OPTIONAL,
        supports_offline=True,
        offline_enforcement=OfflineEnforcement.CONTAINER,
    )

    assert (
        policy.is_compatible(
            container_adapter,
            target_identity="repo:sample",
            network_isolation_available=False,
        )[0]
        is False
    )
    assert (
        policy.is_compatible(
            container_adapter,
            target_identity="repo:sample",
            network_isolation_available=True,
        )[0]
        is True
    )


def test_network_isolation_requires_active_configured_sandbox(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    no_network = AnalyzerSandbox(runtime="docker", images={"probe": "sha256:image"})
    with analyzer_sandbox_context(no_network, target=target):
        assert analyzer_network_isolated("probe") is True

    osv_bridge = AnalyzerSandbox(
        runtime="docker",
        images={"osv-scanner": "sha256:image"},
        allow_osv_network=True,
    )
    with analyzer_sandbox_context(osv_bridge, target=target):
        assert analyzer_network_isolated("osv-scanner") is False


def test_registry_blocks_container_offline_adapter_without_active_sandbox(tmp_path: Path) -> None:
    called = False

    def handler(_: AdapterInvocation) -> AdapterResult:
        nonlocal called
        called = True
        return AdapterResult(AnalyzerStatus(name="probe", status="completed"), ())

    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "python test executable",
    )
    registry.register(
        _manifest(
            network_behavior=NetworkBehavior.OPTIONAL,
            supports_offline=True,
            offline_enforcement=OfflineEnforcement.CONTAINER,
        ),
        handler=handler,
    )

    result = registry.execute("probe", _invocation(tmp_path, ExecutionPolicy.offline()))

    assert result.status is AdapterExecutionStatus.POLICY_BLOCKED
    assert called is False


def test_registry_execution_distinguishes_empty_success_from_backend_failure(
    tmp_path: Path,
) -> None:
    registry = AdapterRegistry(executable_lookup=lambda _: "probe", version_lookup=lambda _: "1.0")
    registry.register(
        _manifest(adapter_id="clean"),
        handler=lambda _: AdapterResult(AnalyzerStatus("clean", "completed")),
    )
    registry.register(
        _manifest(adapter_id="failed"),
        handler=lambda _: AdapterResult(
            AnalyzerStatus("failed", "failed", detail="backend returned an error")
        ),
    )

    clean = registry.execute("clean", _invocation(tmp_path))
    failed = registry.execute("failed", _invocation(tmp_path))

    assert clean.status is AdapterExecutionStatus.SUCCESS
    assert clean.observations == ()
    assert failed.status is AdapterExecutionStatus.BACKEND_ERROR
    assert failed.errors


def test_registry_returns_explicit_unavailable_unsupported_and_policy_blocked_results(
    tmp_path: Path,
) -> None:
    registry = AdapterRegistry(executable_lookup=lambda _: None, version_lookup=lambda _: None)
    registry.register(
        _manifest(adapter_id="missing"),
        handler=lambda _: AdapterResult(AnalyzerStatus("missing", "completed")),
    )
    registry.register(
        _manifest(adapter_id="active", dangerous_modes=("active_web",)),
        handler=lambda _: AdapterResult(AnalyzerStatus("active", "completed")),
    )
    registry.register(
        _manifest(adapter_id="source-only"),
        handler=lambda _: AdapterResult(AnalyzerStatus("source-only", "completed")),
    )

    unavailable = registry.execute("missing", _invocation(tmp_path))
    blocked = registry.execute("active", _invocation(tmp_path))
    unsupported = registry.execute(
        "source-only", replace(_invocation(tmp_path), target_type="container_image")
    )

    assert unavailable.status is AdapterExecutionStatus.UNAVAILABLE
    assert blocked.status is AdapterExecutionStatus.POLICY_BLOCKED
    assert unsupported.status is AdapterExecutionStatus.UNSUPPORTED


def test_registered_execution_captures_process_provenance_without_raw_output(
    tmp_path: Path,
) -> None:
    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable, version_lookup=lambda _: "3"
    )
    manifest = _manifest(executable=ExecutableIdentity(Path(sys.executable).stem))

    def handler(invocation: AdapterInvocation) -> AdapterResult:
        run_safe_process(
            [sys.executable, "-c", "print('scanner ok')"],
            invocation=invocation,
            manifest=manifest,
            limits=ResourceLimits(timeout_seconds=5),
        )
        return AdapterResult(AnalyzerStatus("probe", "completed"))

    registry.register(manifest, handler=handler)
    result = registry.execute("probe", _invocation(tmp_path))

    assert result.status is AdapterExecutionStatus.SUCCESS
    assert result.provenance is not None
    assert result.provenance.tool_version == "3"
    assert len(result.command_metadata) == 1
    assert result.command_metadata[0].exit_code == 0
    assert result.command_metadata[0].stdout.byte_count > 0
    assert "scanner ok" not in result.command_metadata[0].stdout.redacted_preview


def test_default_registry_registers_a_small_set_of_existing_adapters() -> None:
    registry = default_scanner_registry()
    manifests = {manifest.adapter_id: manifest for manifest in registry.list_adapters()}

    assert {"syft", "osv-scanner", "gitleaks-history"}.issubset(manifests)
    assert manifests["osv-scanner"].network_behavior is NetworkBehavior.OPTIONAL
    assert all(
        any(item.component == "cli" and item.status == "unverified" for item in manifest.licenses)
        for manifest in manifests.values()
    )


def test_default_registry_honors_disabled_adapter_settings(tmp_path: Path) -> None:
    registry = default_scanner_registry()
    invocation = replace(
        _invocation(tmp_path),
        adapter_settings={"syft": {"enabled": False}},
    )
    result = registry.execute("syft", invocation)

    assert result.status is AdapterExecutionStatus.SKIPPED
    assert "disabled" in result.warnings[0].lower()


def test_observation_preserves_backend_fields_redacts_evidence_and_is_stable() -> None:
    finding = _finding()

    first = scanner_observation_from_finding(
        finding, adapter_id="semgrep", target_type="source_tree"
    )
    second = scanner_observation_from_finding(
        replace(finding, rule_version="2"), adapter_id="semgrep", target_type="source_tree"
    )

    assert first.observation_id == second.observation_id
    assert first.original_severity == "ERROR"
    assert first.external_severity == "ERROR"
    assert first.backend_rule_id == "python.test.original"
    assert first.backend_rule_name == "Original backend rule name"
    assert first.source_fingerprint == finding.fingerprint
    assert first.original_confidence == "medium"
    assert first.validation_state == "not-validated"
    assert first.reachability_state == "unknown"
    assert first.exposure_state == "unknown"
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in first.message
    assert "sample-secret-value" not in str(first.evidence)
    assert len(first.raw_result_digest) == 64
    assert all(character in "0123456789abcdef" for character in first.raw_result_digest)


def test_observation_redacts_untrusted_severity_version_and_data_provenance() -> None:
    secret = "observation-secret"
    finding = _finding(
        rule_version=f"scanner token={secret}",
        external_severity=f"token={secret}",
    )
    provenance = DataProvenance(
        source=f"advisory database token={secret}",
        version=f"release token={secret}",
        attribution=f"maintainer token={secret}",
        snapshot_id=f"snapshot token={secret}",
    )

    observation = scanner_observation_from_finding(
        finding,
        adapter_id="probe",
        adapter_version=f"wrapper token={secret}",
        data_provenance=(provenance,),
    )

    assert secret not in str(observation)
    assert observation.original_severity == "token=[REDACTED]"
    assert observation.adapter_version == "wrapper token=[REDACTED]"


def test_observation_scopes_stable_identity_to_a_hashed_target() -> None:
    target = "/".join(("C:", "Users", "private-owner", "source"))
    first = scanner_observation_from_finding(
        _finding(), adapter_id="semgrep", target_identity=target
    )
    same_target = scanner_observation_from_finding(
        _finding(), adapter_id="semgrep", target_identity=target
    )
    other_target = scanner_observation_from_finding(
        _finding(), adapter_id="semgrep", target_identity="repo:another"
    )

    assert first.target_identity_hash == hashlib.sha256(target.encode()).hexdigest()
    assert first.observation_id == same_target.observation_id
    assert first.observation_id != other_target.observation_id
    assert target not in str(first)


def test_observation_id_includes_a_target_path_scope_tag(tmp_path: Path) -> None:
    first_path = tmp_path / "first"
    second_path = tmp_path / "second"
    first = scanner_observation_from_finding(
        _finding(),
        adapter_id="semgrep",
        target_identity="repo:sample",
        target_path_digest=target_path_sha256(first_path),
    )
    same = scanner_observation_from_finding(
        _finding(),
        adapter_id="semgrep",
        target_identity="repo:sample",
        target_path_digest=target_path_sha256(first_path),
    )
    other = scanner_observation_from_finding(
        _finding(),
        adapter_id="semgrep",
        target_identity="repo:sample",
        target_path_digest=target_path_sha256(second_path),
    )

    assert first.target_path_sha256 == target_path_sha256(first_path)
    assert first.observation_id == same.observation_id
    assert first.observation_id != other.observation_id


def test_registry_cancelled_invocation_never_starts_a_handler(tmp_path: Path) -> None:
    called = False

    def handler(_: AdapterInvocation) -> AdapterResult:
        nonlocal called
        called = True
        return AdapterResult(AnalyzerStatus(name="probe", status="completed"), ())

    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "python test executable",
    )
    registry.register(_manifest(), handler=handler)
    cancellation = threading.Event()
    cancellation.set()
    invocation = replace(_invocation(tmp_path), cancellation_event=cancellation)

    result = registry.execute("probe", invocation)

    assert result.status is AdapterExecutionStatus.CANCELLED
    assert called is False


def test_registry_execute_many_is_bounded_and_preserves_request_order(tmp_path: Path) -> None:
    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "python test executable",
    )
    for adapter_id in ("z-probe", "a-probe"):
        registry.register(
            _manifest(adapter_id=adapter_id),
            handler=lambda _: AdapterResult(
                AnalyzerStatus(name=adapter_id, status="completed"), ()
            ),
        )
    invocation = _invocation(tmp_path)

    results = registry.execute_many(
        (("z-probe", invocation), ("a-probe", invocation)),
        concurrency=2,
    )

    assert [result.adapter_id for result in results] == ["z-probe", "a-probe"]
    with pytest.raises(ValueError, match="concurrency"):
        registry.execute_many((("z-probe", invocation),), concurrency=33)


def test_registry_keeps_parser_failures_distinct_from_backend_errors(tmp_path: Path) -> None:
    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "python test executable",
    )
    registry.register(
        _manifest(),
        handler=lambda _: _raise_parse_error(),
    )

    result = registry.execute("probe", _invocation(tmp_path))

    assert result.status is AdapterExecutionStatus.PARSE_ERROR
    assert result.errors == ("Adapter output could not be parsed.",)


def _raise_parse_error() -> AdapterResult:
    raise AdapterParseError("malformed output with password=fixture-secret")


def test_registry_timeout_preserves_command_provenance(tmp_path: Path) -> None:
    executable_name = Path(sys.executable).stem

    def handler(_: AdapterInvocation) -> AdapterResult:
        _run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=10)
        return AdapterResult(AnalyzerStatus(status="completed"), ())

    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "python test executable",
    )
    registry.register(
        _manifest(executable=ExecutableIdentity(executable_name)),
        handler=handler,
    )
    invocation = _invocation(
        tmp_path,
        ExecutionPolicy.safe(resource_limits=ResourceLimits(timeout_seconds=1)),
    )

    result = registry.execute("probe", invocation)

    assert result.status is AdapterExecutionStatus.TIMEOUT
    assert result.provenance is not None
    assert (
        result.provenance.target_identity_hash
        == hashlib.sha256(invocation.target_identity.encode()).hexdigest()
    )
    assert len(result.command_metadata) == 1
    assert result.command_metadata[0].status == "timeout"


def test_redaction_handles_scanner_output_arguments_and_secret_evidence() -> None:
    token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    message = redact_sensitive_text(f"Authorization: Bearer {token}")
    arguments = redact_command_arguments(("scanner", "--token", token, f"--password={token}"))
    evidence = create_secret_evidence(token, detector_type="github-token", location="src/app.py:2")

    assert token not in message
    assert token not in " ".join(arguments)
    assert evidence.secret_hash == hashlib.sha256(token.encode()).hexdigest()
    assert token not in evidence.redacted_preview
    assert evidence.verification_state == "not-validated"


def test_redaction_does_not_expose_secret_fragments_at_truncation_boundaries() -> None:
    private_key = (
        "-----BEGIN PRIVATE KEY-----\n" + "PrivateKeyMaterial" * 64 + "\n-----END PRIVATE KEY-----"
    )
    partial_url = "https://alice:partial-password-" + "x" * 128 + "@example.test/path"

    safe_key = redact_sensitive_text(private_key, max_chars=128)
    safe_url = redact_sensitive_text(partial_url, max_chars=32)

    assert "PrivateKeyMaterial" not in safe_key
    assert "[REDACTED PRIVATE KEY]" in safe_key
    assert "partial-password" not in safe_url
    assert "[REDACTED]" in safe_url


def test_secret_evidence_hides_absolute_paths_but_keeps_safe_relative_paths() -> None:
    absolute = create_secret_evidence(
        "secret",
        detector_type="token",
        location=r"\\".join(("C:", "Users", "me", "repo", "src", "a.py")),
    )
    relative = create_secret_evidence("secret", detector_type="token", location="src/app.py:3")

    assert absolute.location == "[outside-target]"
    assert relative.location == "src/app.py:3"


def test_provenance_urls_remove_credentials_fragments_and_sensitive_query_values() -> None:
    url = "https://name:pass@example.test/db?token=secret&branch=main#fragment-secret"
    metadata = LicenseMetadata(component="data", source_url=url)
    provenance = DataProvenance(source="advisory database", source_url=url)

    for safe_url in (metadata.source_url, provenance.source_url):
        assert safe_url is not None
        assert "name" not in safe_url
        assert "pass" not in safe_url
        assert "secret" not in safe_url
        assert "fragment-secret" not in safe_url
        assert "branch=main" in safe_url
        assert "example.test/db" in safe_url


@pytest.mark.parametrize("profile", ("safe", "unspecified"))
def test_safe_runner_does_not_forward_ambient_allowlisted_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    profile: str,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ambient-test-token")
    monkeypatch.setenv("FUSE_ANALYZER_ENV_ALLOWLIST", f"{Path(sys.executable).stem}:GITHUB_TOKEN")
    manifest, invocation = _process_contract(tmp_path, ExecutionPolicy(profile=profile))
    completed = run_safe_process(
        [sys.executable, "-c", "import os; print(os.getenv('GITHUB_TOKEN', 'missing'))"],
        invocation=invocation,
        manifest=manifest,
    )

    assert completed.stdout.strip() == "missing"


def test_safe_policy_rejects_sensitive_explicit_process_overrides() -> None:
    with process_execution_policy(
        "unspecified", allow_sensitive_environment=False, allow_sensitive_overrides=False
    ):
        with pytest.raises(PermissionError, match="(?i)sensitive"):
            _run(
                [sys.executable, "-c", "print('should not run')"],
                environment_overrides={"GITHUB_TOKEN": "explicit-test-token"},
            )


def test_safe_runner_does_not_open_network_without_adapter_policy(tmp_path: Path) -> None:
    server = socket.socket()
    server.settimeout(2)
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    code = (
        "import socket; client=socket.create_connection(('127.0.0.1', "
        + str(port)
        + ")); client.sendall(b'connected'); client.close()"
    )
    try:
        manifest, invocation = _process_contract(
            tmp_path,
            network_behavior=NetworkBehavior.REQUIRED,
        )
        with pytest.raises(PermissionError, match="(?i)network"):
            run_safe_process(
                [sys.executable, "-c", code],
                invocation=invocation,
                manifest=manifest,
            )
    finally:
        server.close()


def test_safe_runner_cannot_reuse_credential_scope_for_another_target(
    tmp_path: Path,
) -> None:
    authorized_target = tmp_path / "authorized"
    other_target = tmp_path / "other"
    authorized_target.mkdir()
    other_target.mkdir()
    authorization = ExecutionAuthorization(
        authorization_id="credential-approval",
        approved_by="repository-owner",
        target_identity="repo:sample",
        target_path_sha256=target_path_sha256(authorized_target),
        operations=("credential_access",),
    )
    policy = ExecutionPolicy(
        profile="authorized-active",
        granted_operations=("subprocess", "credential_access"),
        authorization=authorization,
    )
    manifest, invocation = _process_contract(tmp_path, policy, target=other_target)

    with pytest.raises(PermissionError, match="(?i)credential"):
        run_safe_process(
            [sys.executable, "-c", "print('should not run')"],
            invocation=invocation,
            manifest=manifest,
            cwd=other_target,
            environment={"GITHUB_TOKEN": "scoped-secret"},
            allowed_environment=("GITHUB_TOKEN",),
        )


@pytest.mark.parametrize("profile", ("safe", "unspecified"))
def test_registry_blocks_sensitive_override_before_starting_child(
    tmp_path: Path, profile: str
) -> None:
    marker = tmp_path / "child-started.txt"

    def handler(_: AdapterInvocation) -> AdapterResult:
        _run(
            [sys.executable, "-c", f"from pathlib import Path; Path({str(marker)!r}).touch()"],
            environment_overrides={"GITHUB_TOKEN": "explicit-test-token"},
        )
        return AdapterResult(AnalyzerStatus(name="probe", status="completed"), ())

    registry = AdapterRegistry(
        executable_lookup=lambda _: sys.executable,
        version_lookup=lambda _: "python test executable",
    )
    registry.register(_manifest(), handler=handler)

    result = registry.execute("probe", _invocation(tmp_path, ExecutionPolicy(profile=profile)))

    assert result.status is AdapterExecutionStatus.BACKEND_ERROR
    assert not marker.exists()


def test_safe_process_runner_uses_argument_arrays_and_preserves_utf8(tmp_path: Path) -> None:
    cwd = tmp_path / "directory with spaces"
    cwd.mkdir()
    manifest, invocation = _process_contract(tmp_path, target=cwd)
    with capture_process_executions() as executions:
        completed = run_safe_process(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.buffer.write('café'.encode('utf-8')); "
                "sys.stderr.buffer.write(b'warning')",
            ],
            cwd=cwd,
            invocation=invocation,
            manifest=manifest,
            limits=ResourceLimits(timeout_seconds=5),
        )

    assert completed.returncode == 0
    assert completed.stdout.strip() == "café"
    assert completed.stderr.strip() == "warning"
    assert executions[0].working_directory_kind == "explicit"
    with pytest.raises(ValueError, match="argument array"):
        run_safe_process(
            "python -c pass",  # type: ignore[arg-type]
            invocation=invocation,
            manifest=manifest,
        )


def test_safe_process_runner_rejects_an_unconfigured_same_name_executable(
    tmp_path: Path,
) -> None:
    manifest, invocation = _process_contract(tmp_path)
    impostor = tmp_path / Path(sys.executable).name
    impostor.write_text("not the configured executable", encoding="utf-8")

    with pytest.raises(ValueError, match="resolved executable"):
        run_safe_process(
            [str(impostor), "--version"],
            invocation=invocation,
            manifest=manifest,
        )


def test_safe_process_runner_allows_only_explicit_environment_variables(tmp_path: Path) -> None:
    command = [sys.executable, "-c", "import os; print(os.environ['FUSE_TEST_VALUE'])"]
    manifest, invocation = _process_contract(tmp_path)
    completed = run_safe_process(
        command,
        invocation=invocation,
        manifest=manifest,
        environment={"FUSE_TEST_VALUE": "bounded"},
        allowed_environment=("FUSE_TEST_VALUE",),
        limits=ResourceLimits(timeout_seconds=5),
    )
    assert completed.stdout.strip() == "bounded"
    with pytest.raises(ValueError, match="not allow-listed"):
        run_safe_process(
            command,
            invocation=invocation,
            manifest=manifest,
            environment={"FUSE_TEST_VALUE": "leak"},
            limits=ResourceLimits(timeout_seconds=5),
        )


def test_safe_process_runner_rejects_sensitive_environment_without_authorization(
    tmp_path: Path,
) -> None:
    manifest, invocation = _process_contract(tmp_path)
    with pytest.raises(PermissionError, match="credential"):
        run_safe_process(
            [sys.executable, "-c", "pass"],
            invocation=invocation,
            manifest=manifest,
            environment={"API_TOKEN": "must-not-leak"},
            allowed_environment=("API_TOKEN",),
            limits=ResourceLimits(timeout_seconds=5),
        )


def test_safe_process_runner_captures_nonzero_exit_code(tmp_path: Path) -> None:
    manifest, invocation = _process_contract(tmp_path)
    with capture_process_executions() as executions:
        completed = run_safe_process(
            [sys.executable, "-c", "raise SystemExit(7)"],
            invocation=invocation,
            manifest=manifest,
            limits=ResourceLimits(timeout_seconds=5),
        )
    assert completed.returncode == 7
    assert executions[0].exit_code == 7


def test_safe_process_runner_enforces_timeout_and_process_tree_cleanup(
    tmp_path: Path,
) -> None:
    manifest, invocation = _process_contract(tmp_path)
    with capture_process_executions() as executions:
        with pytest.raises(subprocess.TimeoutExpired):
            run_safe_process(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                invocation=invocation,
                manifest=manifest,
                limits=ResourceLimits(timeout_seconds=1),
            )
    assert executions[0].status == "timeout"


def test_safe_process_runner_supports_cancellation(tmp_path: Path) -> None:
    manifest, invocation = _process_contract(tmp_path)
    cancelled = threading.Event()
    timer = threading.Timer(0.25, cancelled.set)
    timer.start()
    try:
        with capture_process_executions() as executions:
            with pytest.raises(subprocess.SubprocessError, match="cancelled"):
                run_safe_process(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    invocation=invocation,
                    manifest=manifest,
                    limits=ResourceLimits(timeout_seconds=5),
                    cancellation_event=cancelled,
                )
    finally:
        timer.cancel()
    assert executions[0].status == "cancelled"


@pytest.mark.parametrize(
    ("stream", "program"),
    (
        ("stdout", "import sys; sys.stdout.write('x' * 4096)"),
        ("stderr", "import sys; sys.stderr.write('x' * 4096)"),
    ),
)
def test_safe_process_runner_reports_bounded_output_truncation(
    tmp_path: Path, stream: str, program: str
) -> None:
    manifest, invocation = _process_contract(tmp_path)
    with pytest.raises(AnalyzerOutputLimitError) as captured:
        run_safe_process(
            [sys.executable, "-c", program],
            invocation=invocation,
            manifest=manifest,
            limits=ResourceLimits(timeout_seconds=5, **{f"{stream}_limit_bytes": 128}),
        )
    metadata = getattr(captured.value, f"{stream}_metadata")
    assert metadata.truncated is True
    assert metadata.byte_count <= 128
    assert metadata.sha256 is not None


def test_legacy_adapter_failure_reports_bounded_safe_diagnostics(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    synthetic_private_path = "C:" + "\\Users\\" + "private\\repo"
    raw_stderr = f"api_key=sk_fixture_secret {synthetic_private_path}"

    def handler() -> AdapterResult:
        _run(
            [sys.executable, "-c", f"import sys; sys.stderr.write({raw_stderr!r})"],
            timeout=5,
        )
        return AdapterResult(
            AnalyzerStatus("syft", "failed", version="fixture-1.2", detail="Invalid output.")
        )

    result = execute_legacy_adapter(
        "syft",
        target=target,
        output_dir=tmp_path / "reports",
        handler=handler,
    )

    detail = result.status.detail or ""
    assert result.status.status == "failed"
    assert "tool version: fixture-1.2" in detail
    assert "execution mode: host process" in detail
    assert "network policy: deny" in detail
    assert "timeout=180s" in detail
    assert "stderr summary:" in detail
    assert "raw output omitted" in detail
    assert "api_key" not in detail
    assert "sk_fixture_secret" not in detail
    synthetic_private_prefix = "C:" + "\\Users\\" + "private"
    assert synthetic_private_prefix not in detail
