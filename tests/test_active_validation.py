from __future__ import annotations

from pathlib import Path

import pytest

from vigil_fuse.scanner_contracts import (
    AdapterManifest,
    ExecutionAuthorization,
    ExecutionPolicy,
    ExecutableIdentity,
    NetworkBehavior,
    TargetScope,
)


def _active_manifest() -> AdapterManifest:
    return AdapterManifest(
        adapter_id="tls-sslyze",
        display_name="SSLyze TLS endpoint validator",
        executable=ExecutableIdentity("docker"),
        capabilities=("tls.endpoint-validation",),
        supported_targets=("tls-endpoint",),
        required_operations=("subprocess", "network", "active_web"),
        dangerous_modes=("network", "active_web"),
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
        operations=("network", "active_web"),
        target_scope_sha256=scope.digest,
        target_scope_kind=scope.kind,
    )
    policy = ExecutionPolicy(
        profile="safe-active",
        network_access="allow",
        granted_operations=("subprocess", "network", "active_web"),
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
