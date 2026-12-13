from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess

import pytest
from jsonschema import Draft202012Validator, ValidationError

import vigil_fuse.active_validation as active_validation
from vigil_fuse.evidence_graph import EvidenceGraph, import_active_validation

from vigil_fuse.active_validation import (
    SSLYZE_IMAGE_DIGEST,
    SSLYZE_VERSION,
    active_validation_plan,
    build_active_validation_artifact,
    build_sslyze_command,
    create_authorization_document,
    parse_authorization_document,
    parse_sslyze_output,
)
from vigil_fuse.scanner_contracts import (
    AdapterInvocation,
    AdapterManifest,
    ExecutionAuthorization,
    ExecutionPolicy,
    ExecutableIdentity,
    NetworkBehavior,
    TargetScope,
    default_scanner_registry,
)


def _sslyze_image() -> str:
    return f"nablac0d3/sslyze:{SSLYZE_VERSION}@sha256:{SSLYZE_IMAGE_DIGEST}"


def _active_manifest() -> AdapterManifest:
    return AdapterManifest(
        adapter_id="tls-sslyze",
        display_name="SSLyze TLS endpoint validator",
        executable=ExecutableIdentity("docker"),
        capabilities=("tls.endpoint-validation",),
        supported_targets=("tls-endpoint",),
        required_operations=("subprocess", "network", "tls_endpoint_validation"),
        dangerous_modes=("network", "tls_endpoint_validation"),
        network_behavior=NetworkBehavior.ACTIVE,
        target_scope_kinds=("url-origin",),
        process_behavior="isolated-container",
    )


def test_tls_target_scope_canonicalizes_exact_origin_without_path() -> None:
    scope = TargetScope.from_url("https://ExAmPlE.com:443/")

    assert scope.kind == "url-origin"
    assert scope.canonical_target == "https://example.com:443"
    assert len(scope.digest) == 64
    assert TargetScope.from_url("https://example.com").digest == scope.digest
    assert TargetScope.from_url("https://example.com:8443").digest != scope.digest
    assert TargetScope.from_url("https://sub.example.com").digest != scope.digest


@pytest.mark.parametrize(
    "target",
    (
        "http://example.com",
        "https://user@example.com",
        "https://example.com/path",
        "https://example.com/?token=secret",
        "https://example.com/#fragment",
        "https://example.com?",
        "https://example.com#",
        "https://example.com:0",
        "https://example.com:65536",
    ),
)
def test_tls_target_scope_rejects_ambiguous_or_non_origin_urls(target: str) -> None:
    with pytest.raises(ValueError):
        TargetScope.from_url(target)


def test_active_policy_requires_exact_scope_and_operation_authorization() -> None:
    scope = TargetScope.from_url("https://lab.example:8443")
    authorization = ExecutionAuthorization(
        authorization_id="lab-approval-1",
        approved_by="operator",
        target_identity=scope.identity,
        target_path_sha256=None,
        operations=("network", "tls_endpoint_validation"),
        target_scope_sha256=scope.digest,
        target_scope_kind=scope.kind,
    )
    policy = ExecutionPolicy(
        profile="safe-active",
        network_access="allow",
        granted_operations=("subprocess", "network", "tls_endpoint_validation"),
        authorization=authorization,
    )

    assert policy.is_compatible(
        _active_manifest(),
        target_identity=scope.identity,
        target_scope_sha256=scope.digest,
        target_scope_kind=scope.kind,
    ) == (True, None)
    assert (
        policy.is_compatible(
            _active_manifest(),
            target_identity=scope.identity,
            target_scope_sha256=TargetScope.from_url("https://other.example:8443").digest,
            target_scope_kind=scope.kind,
        )[0]
        is False
    )
    assert (
        policy.is_compatible(
            _active_manifest(),
            target_identity=scope.identity,
            target_scope_sha256=scope.digest,
            target_scope_kind=scope.kind,
            target_path_sha256="0" * 64,
        )[0]
        is False
    )


def test_network_authorization_cannot_be_constructed_as_filesystem_authorization() -> None:
    with pytest.raises(ValueError, match="scope"):
        ExecutionAuthorization(
            authorization_id="invalid-scope",
            approved_by="operator",
            target_identity="scope:lab.example",
            target_path_sha256=None,
            operations=("network",),
        )


def test_filesystem_authorization_constructor_remains_compatible(tmp_path: Path) -> None:
    from vigil_fuse.scanner_contracts import target_path_sha256

    digest = target_path_sha256(tmp_path / "repo")
    authorization = ExecutionAuthorization(
        authorization_id="filesystem-approval",
        approved_by="operator",
        target_identity="repo:sample",
        target_path_sha256=digest,
        operations=("target_write",),
    )

    assert authorization.permits("target_write", "repo:sample", digest) is True


def _sslyze_document(
    *,
    hostname: str = "lab.example",
    port: int = 443,
    tls_10: bool = False,
    scan_status: str = "COMPLETED",
) -> dict[str, object]:
    attempts = {
        "tls_1_0_cipher_suites": tls_10,
        "tls_1_1_cipher_suites": False,
        "tls_1_2_cipher_suites": True,
        "tls_1_3_cipher_suites": True,
    }
    scan_result = {
        key: {
            "status": "COMPLETED",
            "error_reason": None,
            "error_trace": None,
            "result": {"is_tls_version_supported": supported},
        }
        for key, supported in attempts.items()
    }
    return {
        "sslyze_version": SSLYZE_VERSION,
        "invalid_server_strings": [],
        "server_scan_results": [
            {
                "server_location": {"hostname": hostname, "port": port},
                "connectivity_status": "COMPLETED",
                "scan_status": scan_status,
                "scan_result": scan_result if scan_status == "COMPLETED" else None,
            }
        ],
    }


def test_authorization_artifact_binds_only_the_explicit_tls_origin() -> None:
    now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
    document = create_authorization_document(
        "https://lab.example:443/",
        "lab owner",
        authorization_id="approval-1",
        expires_at="2026-12-10T23:59:59Z",
        now=now,
    )
    scope = TargetScope.from_url("https://lab.example")

    authorization = parse_authorization_document(document, expected_scope=scope, now=now)
    schema_path = (
        Path(__file__).parents[1] / "src/vigil_fuse/schemas/target-authorization-1.0.schema.json"
    )
    Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8"))).validate(document)

    assert authorization.authorization_id == "approval-1"
    assert authorization.target_scope_sha256 == scope.digest
    assert authorization.target_path_sha256 is None
    assert authorization.operations == ("network", "tls_endpoint_validation")


def test_authorization_artifact_rejects_mismatched_scope_and_extra_privileges() -> None:
    document = create_authorization_document(
        "https://lab.example", "lab owner", authorization_id="approval-2"
    )

    with pytest.raises(ValueError, match="scope"):
        parse_authorization_document(
            document, expected_scope=TargetScope.from_url("https://other.example")
        )

    with pytest.raises(ValueError, match="operation"):
        parse_authorization_document(
            {**document, "operations": ["network", "target_write"]},
            expected_scope=TargetScope.from_url("https://lab.example"),
        )


def test_sslyze_parser_normalizes_only_expected_protocol_facts() -> None:
    scope = TargetScope.from_url("https://lab.example")
    raw = json.dumps(_sslyze_document()).encode("utf-8")

    result = parse_sslyze_output(raw, scope)

    assert result["status"] == "completed"
    assert result["tool_version"] == SSLYZE_VERSION
    assert result["output_sha256"]
    assert result["observations"] == [
        {
            "kind": "tls.protocol.support",
            "protocol": "TLS 1.0",
            "supported": False,
            "status": "observed",
        },
        {
            "kind": "tls.protocol.support",
            "protocol": "TLS 1.1",
            "supported": False,
            "status": "observed",
        },
        {
            "kind": "tls.protocol.support",
            "protocol": "TLS 1.2",
            "supported": True,
            "status": "observed",
        },
        {
            "kind": "tls.protocol.support",
            "protocol": "TLS 1.3",
            "supported": True,
            "status": "observed",
        },
    ]
    assert "scan_result" not in json.dumps(result)


def test_sslyze_parser_rejects_output_for_another_target_and_malformed_json() -> None:
    scope = TargetScope.from_url("https://lab.example")
    wrong_target = json.dumps(_sslyze_document(hostname="other.example")).encode("utf-8")

    with pytest.raises(ValueError, match="target"):
        parse_sslyze_output(wrong_target, scope)
    with pytest.raises(ValueError, match="JSON"):
        parse_sslyze_output(f'{{"sslyze_version":"{SSLYZE_VERSION}","sslyze_version":"x"}}', scope)


def test_sslyze_partial_run_does_not_become_clean_or_complete() -> None:
    scope = TargetScope.from_url("https://lab.example")
    raw = json.dumps(_sslyze_document(scan_status="ERROR_NO_CONNECTIVITY")).encode("utf-8")

    result = parse_sslyze_output(raw, scope)

    assert result["status"] == "partial"
    assert result["observations"] == []


def test_sslyze_docker_command_is_fixed_digest_pinned_and_non_exploitative() -> None:
    scope = TargetScope.from_url("https://lab.example:8443")
    image = _sslyze_image()

    command = build_sslyze_command(scope, image)

    assert command[0:2] == ["docker", "run"]
    assert "--pull=never" in command
    assert command[command.index("--network") + 1] == "bridge"
    assert command[-1] == "lab.example:8443"
    assert "--json_out=-" in command
    assert "--quiet" not in command
    assert "--tlsv1" in command and "--tlsv1_1" in command
    assert "--tlsv1_2" in command and "--tlsv1_3" in command
    assert "--heartbleed" not in command
    assert "--robot" not in command
    assert "--privileged" not in command
    assert "host" not in command
    assert all(";" not in argument and "&&" not in argument for argument in command)


@pytest.mark.parametrize(
    "image",
    (
        "nablac0d3/sslyze:latest@sha256:" + "a" * 64,
        f"nablac0d3/sslyze:{SSLYZE_VERSION}",
        f"other/sslyze:{SSLYZE_VERSION}@sha256:" + "a" * 64,
        f"nablac0d3/sslyze:{SSLYZE_VERSION}@sha256:" + "a" * 64,
    ),
)
def test_sslyze_rejects_unpinned_or_unexpected_images(image: str) -> None:
    with pytest.raises(ValueError, match=f"official {SSLYZE_VERSION}"):
        build_sslyze_command(TargetScope.from_url("https://lab.example"), image)


def test_authorization_expiry_is_enforced_with_a_fixed_clock() -> None:
    now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
    document = create_authorization_document(
        "https://lab.example",
        "lab owner",
        authorization_id="approval-expired",
        expires_at="2026-12-10T13:00:00Z",
        now=now,
    )

    with pytest.raises(ValueError, match="expired"):
        parse_authorization_document(
            document,
            expected_scope=TargetScope.from_url("https://lab.example"),
            now=now + timedelta(hours=2),
        )


def test_active_tls_is_separate_from_the_default_scanner_registry() -> None:
    normal_registry = default_scanner_registry()
    active_registry = default_scanner_registry(include_active=True)

    assert all(item.adapter_id != "sslyze" for item in normal_registry.list_adapters())
    manifest = active_registry.get("sslyze")
    assert manifest.network_behavior is NetworkBehavior.ACTIVE
    assert manifest.target_scope_kinds == ("url-origin",)
    assert manifest.required_operations == (
        "network",
        "subprocess",
        "tls_endpoint_validation",
    )


def test_active_tls_registry_blocks_execution_without_scope_authorization(tmp_path: Path) -> None:
    scope = TargetScope.from_url("https://lab.example")
    invocation = AdapterInvocation(
        target=tmp_path,
        output_dir=tmp_path,
        target_type="tls_endpoint",
        target_identity=scope.identity,
        target_scope=scope,
        policy=ExecutionPolicy.safe(),
    )

    execution = default_scanner_registry(include_active=True).execute(
        "sslyze", invocation, discover_executable=False
    )

    assert execution.status.value == "policy_blocked"
    assert execution.normalized_result is None


def test_active_tls_registry_remains_blocked_by_network_deny(tmp_path: Path) -> None:
    scope = TargetScope.from_url("https://lab.example")
    authorization = ExecutionAuthorization(
        authorization_id="deny-network",
        approved_by="operator",
        target_identity=scope.identity,
        target_path_sha256=None,
        operations=("network", "tls_endpoint_validation"),
        target_scope_sha256=scope.digest,
        target_scope_kind=scope.kind,
    )
    policy = ExecutionPolicy(
        profile="safe-active",
        network_access="deny",
        granted_operations=("subprocess", "network", "tls_endpoint_validation"),
        authorization=authorization,
    )
    invocation = AdapterInvocation(
        target=tmp_path,
        output_dir=tmp_path,
        target_type="tls_endpoint",
        target_identity=scope.identity,
        target_scope=scope,
        policy=policy,
    )

    execution = default_scanner_registry(include_active=True).execute(
        "sslyze", invocation, discover_executable=False
    )

    assert execution.status.value == "policy_blocked"
    assert execution.normalized_result is None


def test_plan_is_inert_and_requires_no_docker_or_authorization() -> None:
    scope = TargetScope.from_url("https://lab.example")
    image = _sslyze_image()

    plan = active_validation_plan(scope, "FUSE-123", image)

    assert plan["mode"] == "plan-only"
    assert plan["tool_execution"] is False
    assert plan["authorization_required"] is True
    assert plan["network_mode"] == "bridge"


def test_validate_plan_cli_does_not_invoke_active_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil_fuse import cli

    report = tmp_path / "findings.json"
    report.write_text(
        json.dumps({"findings": [{"id": "FUSE-123", "fingerprint": "e" * 64}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cli,
        "execute_active_validation",
        lambda **_: pytest.fail("plan mode must not execute a producer"),
    )
    image = _sslyze_image()

    assert (
        cli.main(
            [
                "validate",
                str(report),
                "--finding",
                "FUSE-123",
                "--target",
                "https://lab.example",
                "--image",
                image,
                "--plan",
            ],
            _show_banner=False,
        )
        == 0
    )


@pytest.mark.parametrize("aliased_path", ["source", "authorization", "artifact"])
def test_cli_rejects_active_validation_output_path_aliases(
    tmp_path: Path, aliased_path: str
) -> None:
    from vigil_fuse import cli

    source = tmp_path / "findings.json"
    authorization = tmp_path / "authorization.json"
    artifact = tmp_path / "active-validation.json"
    graph = tmp_path / "active-validation.graph.json"
    if aliased_path == "source":
        graph = source
    elif aliased_path == "authorization":
        artifact = authorization
    else:
        graph = artifact

    with pytest.raises(ValueError, match="paths must be distinct"):
        cli._assert_active_validation_paths_distinct(source, authorization, artifact, graph)


def _active_artifact_fixture(status: str) -> dict[str, object]:
    finding = {"id": "FUSE-123", "fingerprint": "f" * 64, "severity": "medium"}
    source_report = json.dumps({"findings": [finding]}, sort_keys=True).encode()
    scope = TargetScope.from_url("https://lab.example")
    authorization_document = create_authorization_document(
        "https://lab.example", "lab owner", authorization_id="approval-graph"
    )
    authorization = parse_authorization_document(authorization_document, expected_scope=scope)
    now = datetime.now(timezone.utc).isoformat()
    protocols = ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]
    if status == "partial":
        protocols = ["TLS 1.2"]
    normalized_result: dict[str, object] | None = None
    if status in {"completed", "partial"}:
        normalized_result = {
            "status": status,
            "tool_version": SSLYZE_VERSION,
            "output_sha256": "d" * 64,
            "coverage": protocols,
            "observations": [
                {
                    "kind": "tls.protocol.support",
                    "protocol": protocol,
                    "supported": True,
                    "status": "observed",
                }
                for protocol in protocols
            ],
        }
    return build_active_validation_artifact(
        source_report=source_report,
        source_finding_id="FUSE-123",
        scope=scope,
        authorization=authorization,
        image=_sslyze_image(),
        started_at=now,
        completed_at=now,
        status=status,
        normalized_result=normalized_result,
    )


def test_active_artifact_passes_schema_and_graph_import_keeps_source_finding_unchanged() -> None:
    finding = {"id": "FUSE-123", "fingerprint": "f" * 64, "severity": "medium"}
    artifact = _active_artifact_fixture("partial")
    schema_path = (
        Path(__file__).parents[1] / "src/vigil_fuse/schemas/active-validation-1.0.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(artifact)

    graph = EvidenceGraph("project:fixture")
    graph.run("fuse-report", "completed", artifact="fixture-report")
    finding_node = graph.node("Finding", finding["fingerprint"], finding=finding)
    before = deepcopy(graph.nodes[finding_node])
    import_active_validation(graph, artifact)

    assert graph.nodes[finding_node] == before
    assert any(
        edge["source"] == finding_node
        and edge["relation"] == "corresponds_to"
        and edge["assertion"] == "UNKNOWN"
        for edge in graph.edges.values()
    )
    assert any(
        edge["relation"] == "verified_by" and edge["assertion"] == "OBSERVED"
        for edge in graph.edges.values()
    )
    assert EvidenceGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()


def test_active_artifact_rejects_an_altered_container_digest() -> None:
    artifact = _active_artifact_fixture("partial")
    altered_digest = "a" * 64
    artifact["producer"]["container_image"] = (
        f"nablac0d3/sslyze:{SSLYZE_VERSION}@sha256:{altered_digest}"
    )
    artifact["producer"]["container_digest"] = altered_digest
    schema_path = (
        Path(__file__).parents[1] / "src/vigil_fuse/schemas/active-validation-1.0.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(artifact)
    with pytest.raises(ValueError, match="verified official"):
        active_validation.validate_active_validation_artifact(artifact)


def test_completed_active_artifact_requires_full_protocol_coverage() -> None:
    artifact = _active_artifact_fixture("partial")
    artifact["run"]["status"] = "completed"

    with pytest.raises(ValueError, match="complete TLS protocol coverage"):
        active_validation.validate_active_validation_artifact(artifact)

    schema_path = (
        Path(__file__).parents[1] / "src/vigil_fuse/schemas/active-validation-1.0.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(artifact)


@pytest.mark.parametrize(
    ("path", "malformed"),
    [
        (("run", "status"), []),
        (("target_scope", "kind"), []),
        (("coverage",), [[]]),
    ],
)
def test_active_artifact_rejects_malformed_types_as_value_errors(
    path: tuple[str, ...], malformed: object
) -> None:
    artifact = _active_artifact_fixture("partial")
    target: object = artifact
    for key in path[:-1]:
        assert isinstance(target, dict)
        target = target[key]
    if len(path) == 1:
        assert isinstance(target, dict)
        target[path[0]] = malformed
    else:
        assert isinstance(target, dict)
        target[path[-1]] = malformed

    with pytest.raises(ValueError):
        active_validation.validate_active_validation_artifact(artifact)


@pytest.mark.parametrize("status", ["unavailable", "failed", "timeout", "blocked"])
def test_non_observing_active_status_does_not_claim_target_verification(status: str) -> None:
    artifact = _active_artifact_fixture(status)
    graph = EvidenceGraph("project:fixture")
    graph.node(
        "Finding",
        "f" * 64,
        finding={"id": "FUSE-123", "fingerprint": "f" * 64, "severity": "medium"},
    )

    import_active_validation(graph, artifact)

    target_edges = [edge for edge in graph.edges.values() if edge["relation"] == "verified_by"]
    assert len(target_edges) == 1
    assert target_edges[0]["assertion"] == "UNKNOWN"


def test_active_artifact_import_rejects_changed_source_finding_record() -> None:
    artifact = _active_artifact_fixture("partial")
    graph = EvidenceGraph("project:fixture")
    graph.node(
        "Finding",
        "f" * 64,
        finding={"id": "FUSE-123", "fingerprint": "f" * 64, "severity": "high"},
    )

    with pytest.raises(ValueError, match="finding hash"):
        import_active_validation(graph, artifact)


def test_timeout_is_recorded_without_raw_tool_output(monkeypatch: pytest.MonkeyPatch) -> None:
    scope = TargetScope.from_url("https://lab.example")
    document = create_authorization_document("https://lab.example", "lab owner")
    authorization = parse_authorization_document(document, expected_scope=scope)
    source_report = json.dumps({"findings": [{"id": "FUSE-123", "fingerprint": "f" * 64}]}).encode()
    image = _sslyze_image()
    monkeypatch.setattr(active_validation, "resolve_analyzer_executable", lambda _: "docker")

    def timeout(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired("docker", 180)

    monkeypatch.setattr(active_validation, "run_safe_process", timeout)
    artifact = active_validation.execute_active_validation(
        source_report=source_report,
        source_finding_id="FUSE-123",
        scope=scope,
        authorization=authorization,
        image=image,
    )

    assert artifact["run"]["status"] == "timeout"
    assert artifact["observations"] == []
    assert artifact["raw_output_sha256"] is None


def test_missing_local_image_stops_before_container_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = TargetScope.from_url("https://lab.example")
    document = create_authorization_document("https://lab.example", "lab owner")
    authorization = parse_authorization_document(document, expected_scope=scope)
    manifest = default_scanner_registry(include_active=True).get("sslyze")
    invocation = AdapterInvocation(
        target=tmp_path,
        output_dir=tmp_path,
        target_type="tls_endpoint",
        target_identity=scope.identity,
        target_scope=scope,
        policy=ExecutionPolicy.for_profile(
            "active-validation",
            authorization=authorization,
            granted_operations=("subprocess", "network", "tls_endpoint_validation"),
            network_access="allow",
        ),
        adapter_settings={"image": _sslyze_image()},
    )
    calls: list[list[str]] = []

    def inspect_only(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="not installed")

    monkeypatch.setattr(active_validation, "run_safe_process", inspect_only)
    result = active_validation.sslyze_adapter_handler(invocation, manifest)

    assert result.status.status == "unavailable"
    assert len(calls) == 1
    assert calls[0][1:3] == ["image", "inspect"]
