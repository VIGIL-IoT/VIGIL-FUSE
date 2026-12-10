"""Versioned, backend-neutral contracts for optional security adapters."""

from __future__ import annotations

import hashlib
import importlib
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Callable, Mapping, Sequence, Literal, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .analyzer_runtime import (
    AnalyzerCancelledError,
    AnalyzerOutputLimitError,
    AdapterResult,
    ProcessExecutionMetadata,
    ProcessStreamMetadata,
    analyzer_sandbox_active,
    capture_process_executions,
    inspect_tool_version,
    process_execution_policy,
    process_cancellation_event,
    process_resource_limits,
    resolve_analyzer_executable,
    analyzer_tool_path_override,
    analyzer_network_isolated,
    _executable_is_in_untrusted_tree,
    _run,
)
from .model import Finding, AnalyzerStatus
from .scanner_redaction import (
    SecretEvidence,
    create_secret_evidence,
    redact_command_arguments,
    redact_sensitive_text,
)
from .path_safety import assert_no_path_aliases

_IDENTIFIER = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_HIGH_RISK_OPERATIONS = frozenset(
    {
        "active_web",
        "credential_access",
        "credential_verification",
        "kubernetes_live",
        "network",
        "remote_api",
        "rule_download",
        "target_execution",
        "target_write",
        "tls_endpoint_validation",
        "vulnerability_database_download",
    }
)
_MAX_ADAPTER_CONCURRENCY = 32
ACTIVE_SSLYZE_VERSION = "7.0.1"
_RESOURCE_CLASS_RANKS = {
    "light": 0,
    "small": 0,
    "normal": 1,
    "standard": 1,
    "heavy": 2,
    "large": 2,
    "campaign": 3,
}
_RESOURCE_CLASSES = frozenset(_RESOURCE_CLASS_RANKS)
_LOG = logging.getLogger("vigil_fuse.scanner")


def target_path_sha256(path: Path) -> str:
    """Return a stable scope tag for a canonical target path, not a privacy control."""
    canonical = os.path.normcase(str(Path(path).expanduser().resolve(strict=False)))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sanitize_metadata_url(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parts = urlsplit(value)
        netloc = parts.netloc.rsplit("@", 1)[-1]
        sensitive_names = {
            "auth",
            "authorization",
            "credential",
            "password",
            "secret",
            "sig",
            "signature",
            "token",
            "key",
        }
        query = []
        for name, item in parse_qsl(parts.query, keep_blank_values=True):
            normalized_name = re.sub(r"[^a-z0-9]", "", name.casefold())
            sensitive = normalized_name in sensitive_names or any(
                normalized_name.endswith(suffix)
                for suffix in (
                    "auth",
                    "credential",
                    "password",
                    "secret",
                    "signature",
                    "token",
                    "key",
                )
            )
            query.append((name, "[REDACTED]" if sensitive else item))
        return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), ""))
    except (ValueError, UnicodeError):
        return redact_sensitive_text(value, max_chars=2048)


class AdapterParseError(ValueError):
    """Raised by an adapter when scanner output cannot be parsed safely."""


class NetworkBehavior(StrEnum):
    NONE = "none"
    OPTIONAL = "optional"
    SNAPSHOT_UPDATE_ONLY = "snapshot_update_only"
    REQUIRED = "required"
    ACTIVE = "active"


class OfflineEnforcement(StrEnum):
    NONE = "none"
    TOOL_FLAG = "tool-flag"
    CONTAINER = "container"


@dataclass(frozen=True)
class TargetScope:
    """Canonical authorization scope for one explicit resource target."""

    kind: Literal["filesystem", "url-origin", "service-endpoint"]
    canonical_target: str
    digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in {
            "filesystem",
            "url-origin",
            "service-endpoint",
        }:
            raise ValueError("Target scope kind is invalid")
        if (
            not isinstance(self.canonical_target, str)
            or not 1 <= len(self.canonical_target) <= 2048
        ):
            raise ValueError("Canonical target scope is invalid")
        if not isinstance(self.digest, str) or not re.fullmatch(r"[0-9a-f]{64}", self.digest):
            raise ValueError("Target scope digest is invalid")
        expected = hashlib.sha256(
            f"{self.kind}\0{self.canonical_target}".encode("utf-8")
        ).hexdigest()
        if self.digest != expected:
            raise ValueError("Target scope digest does not match its canonical target")

    @property
    def identity(self) -> str:
        return f"scope:{self.digest}"

    @classmethod
    def from_url(cls, value: str) -> TargetScope:
        """Build a TLS URL-origin scope, rejecting paths and URL credentials."""
        if (
            not isinstance(value, str)
            or not value
            or len(value) > 2048
            or value != value.strip()
            or any(ord(character) < 32 for character in value)
        ):
            raise ValueError("TLS target must be a bounded HTTPS URL")
        try:
            parsed = urlsplit(value)
            host = parsed.hostname
            parsed_port = parsed.port
            port = 443 if parsed_port is None else parsed_port
        except ValueError:
            raise ValueError("TLS target URL is invalid") from None
        if (
            parsed.scheme.casefold() != "https"
            or not parsed.netloc
            or parsed.netloc.endswith(":")
            or host is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or "?" in value
            or "#" in value
            or parsed.query
            or parsed.fragment
            or not 1 <= port <= 65535
        ):
            raise ValueError("TLS target must be an HTTPS origin without credentials or path")
        if "%" in host:
            raise ValueError("TLS target host must not use percent encoding")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            try:
                normalized_host = host.rstrip(".").encode("idna").decode("ascii").casefold()
            except UnicodeError:
                raise ValueError("TLS target host is invalid") from None
            labels = normalized_host.split(".")
            if (
                not normalized_host
                or len(normalized_host) > 253
                or any(
                    not label
                    or len(label) > 63
                    or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                    for label in labels
                )
            ):
                raise ValueError("TLS target host is invalid") from None
            canonical_host = normalized_host
        else:
            canonical_host = (
                f"[{address.compressed}]" if address.version == 6 else address.compressed
            )
        canonical_target = f"https://{canonical_host}:{port}"
        digest = hashlib.sha256(f"url-origin\0{canonical_target}".encode("utf-8")).hexdigest()
        return cls("url-origin", canonical_target, digest)


class AdapterExecutionStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    BACKEND_ERROR = "backend_error"
    PARSE_ERROR = "parse_error"
    POLICY_BLOCKED = "policy_blocked"


@dataclass(frozen=True)
class ResourceLimits:
    timeout_seconds: int = 180
    stdout_limit_bytes: int = 50 * 1024 * 1024
    stderr_limit_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        for value, maximum in (
            (self.timeout_seconds, 3600),
            (self.stdout_limit_bytes, 64 * 1024 * 1024),
            (self.stderr_limit_bytes, 16 * 1024 * 1024),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("Invalid scanner resource limit")


@dataclass(frozen=True)
class ExecutableIdentity:
    command_name: str
    container_image: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.command_name, str)
            or not self.command_name
            or len(self.command_name) > 256
            or "\x00" in self.command_name
            or self.command_name.startswith("-")
        ):
            raise ValueError("Executable identity is invalid")
        if self.container_image is not None and (
            not self.container_image
            or len(self.container_image) > 512
            or any(ord(character) < 32 for character in self.container_image)
        ):
            raise ValueError("Container identity is invalid")


@dataclass(frozen=True)
class LicenseMetadata:
    component: str
    license_id: str | None = None
    status: str = "unverified"
    redistribution: str = "unknown"
    attribution: str | None = None
    source_url: str | None = None

    def __post_init__(self) -> None:
        if self.component not in {"engine", "library", "cli", "rule", "data"}:
            raise ValueError("License component must identify engine, library, CLI, rule or data")
        if self.status not in {"verified", "unverified", "not-reviewed"}:
            raise ValueError("License review status is invalid")
        if self.redistribution not in {"allowed", "restricted", "unknown", "not-applicable"}:
            raise ValueError("License redistribution status is invalid")
        for value in (self.license_id, self.attribution, self.source_url):
            if value is not None and (not isinstance(value, str) or len(value) > 2048):
                raise ValueError("License metadata field is too long")
        for name in ("license_id", "attribution"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, redact_sensitive_text(value, max_chars=2048))
        object.__setattr__(self, "source_url", _sanitize_metadata_url(self.source_url))


ExecutionMode = Literal["native", "host", "docker", "import"]


@dataclass(frozen=True)
class ProducerDefinition:
    producer_id: str
    display_name: str
    active_capabilities: tuple[str, ...]
    import_capabilities: tuple[str, ...]
    planned_capabilities: tuple[str, ...]
    execution_modes: tuple[ExecutionMode, ...]
    license: str
    repository: str
    capability_modes: tuple[tuple[str, tuple[ExecutionMode, ...]], ...] = ()


_PRODUCER_CATALOG: dict[str, ProducerDefinition] = {
    "joern": ProducerDefinition(
        "joern",
        "Joern",
        (),
        ("source.semantic-flow",),
        ("source.semantic-flow",),
        ("import",),
        "Apache-2.0",
        "https://github.com/joernio/joern",
    ),
    "semgrep": ProducerDefinition(
        "semgrep",
        "Semgrep CE",
        ("source.pattern",),
        (),
        (),
        ("host", "docker"),
        "LGPL-2.1-only",
        "https://github.com/semgrep/semgrep",
    ),
    "trivy": ProducerDefinition(
        "trivy",
        "Trivy",
        (
            "dependency.inventory",
            "dependency.advisory",
            "iac.configuration",
            "secret.current-tree",
            "container.image",
        ),
        (),
        (),
        ("host", "docker"),
        "Apache-2.0",
        "https://github.com/aquasecurity/trivy",
        (
            ("iac.configuration", ("docker",)),
            ("secret.current-tree", ("docker",)),
            ("container.image", ("host",)),
            ("dependency.inventory", ("docker",)),
            ("dependency.advisory", ("docker",)),
        ),
    ),
    "ghidra": ProducerDefinition(
        "ghidra",
        "Ghidra",
        ("binary.callgraph",),
        (),
        (),
        ("host",),
        "Apache-2.0",
        "https://github.com/NationalSecurityAgency/ghidra",
    ),
    "emba": ProducerDefinition(
        "emba",
        "EMBA",
        (),
        (),
        ("firmware.rootfs", "firmware.deep"),
        ("docker",),
        "GPL-3.0-only",
        "https://github.com/e-m-b-a/emba",
    ),
    "gitleaks": ProducerDefinition(
        "gitleaks",
        "Gitleaks",
        ("secret.git-history",),
        (),
        (),
        ("host", "docker"),
        "MIT",
        "https://github.com/gitleaks/gitleaks",
    ),
    "binwalk": ProducerDefinition(
        "binwalk",
        "Binwalk",
        ("firmware.signature",),
        (),
        (),
        ("host", "docker"),
        "MIT",
        "https://github.com/ReFirmLabs/binwalk",
    ),
    "syft": ProducerDefinition(
        "syft",
        "Syft",
        ("dependency.inventory",),
        (),
        (),
        ("host", "docker"),
        "Apache-2.0",
        "https://github.com/anchore/syft",
    ),
    "osv-scanner": ProducerDefinition(
        "osv-scanner",
        "OSV-Scanner",
        ("dependency.advisory",),
        (),
        (),
        ("host", "docker"),
        "Apache-2.0",
        "https://github.com/google/osv-scanner",
    ),
    "codeql": ProducerDefinition(
        "codeql",
        "CodeQL",
        ("source.semantic-flow",),
        (),
        (),
        ("host",),
        "See upstream license and product terms",
        "https://github.com/github/codeql",
    ),
    "lief": ProducerDefinition(
        "lief",
        "LIEF",
        ("binary.metadata",),
        ("binary.metadata",),
        (),
        ("native", "import"),
        "Apache-2.0",
        "https://github.com/lief-project/LIEF",
    ),
    "sslyze": ProducerDefinition(
        "sslyze",
        "SSLyze",
        ("tls.endpoint-validation",),
        (),
        (),
        ("docker",),
        "AGPL-3.0-only",
        "https://github.com/nabla-c0d3/sslyze",
    ),
}


@dataclass(frozen=True)
class AdapterManifest:
    adapter_id: str
    display_name: str
    executable: ExecutableIdentity
    capabilities: tuple[str, ...]
    supported_targets: tuple[str, ...]
    supported_platforms: tuple[str, ...] = ("any",)
    required_operations: tuple[str, ...] = ("subprocess",)
    dangerous_modes: tuple[str, ...] = ()
    network_behavior: NetworkBehavior = NetworkBehavior.NONE
    target_scope_kinds: tuple[str, ...] = ()
    offline_enforcement: OfflineEnforcement = OfflineEnforcement.NONE
    filesystem_behavior: str = "read-only-input"
    process_behavior: str = "bounded-subprocess"
    output_formats: tuple[str, ...] = ()
    supports_offline: bool = False
    supports_incremental: bool = False
    default_limits: ResourceLimits = ResourceLimits()
    resource_class: str = "standard"
    licenses: tuple[LicenseMetadata, ...] = ()
    contract_version: str = "1.0"
    producer: ProducerDefinition | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.adapter_id, str) or not _IDENTIFIER.fullmatch(self.adapter_id):
            raise ValueError("Adapter id must be a lowercase identifier")
        if not isinstance(self.display_name, str) or not 1 <= len(self.display_name) <= 120:
            raise ValueError("Adapter display name is invalid")
        if not isinstance(self.executable, ExecutableIdentity):
            raise ValueError("Adapter executable identity is required")
        for field_name in (
            "capabilities",
            "supported_targets",
            "required_operations",
            "dangerous_modes",
        ):
            values = tuple(getattr(self, field_name))
            if any(not isinstance(item, str) or not _IDENTIFIER.fullmatch(item) for item in values):
                raise ValueError(
                    f"Adapter {field_name.replace('_', ' ')} contains an invalid identifier"
                )
            if len(values) != len(set(values)):
                raise ValueError(f"Adapter {field_name.replace('_', ' ')} contains duplicates")
            object.__setattr__(self, field_name, tuple(sorted(values)))
        if not self.capabilities or not self.supported_targets:
            raise ValueError("Adapter must declare capabilities and target types")
        platforms = tuple(sorted(set(self.supported_platforms)))
        if not platforms or any(
            item not in {"any", "windows", "linux", "macos"} for item in platforms
        ):
            raise ValueError("Adapter platform declaration is invalid")
        object.__setattr__(self, "supported_platforms", platforms)
        if not isinstance(self.network_behavior, NetworkBehavior):
            raise ValueError("Adapter network behavior is invalid")
        scope_kinds = tuple(sorted(set(self.target_scope_kinds)))
        if any(
            kind not in {"filesystem", "url-origin", "service-endpoint"} for kind in scope_kinds
        ):
            raise ValueError("Adapter target scope kind is invalid")
        if self.network_behavior is NetworkBehavior.ACTIVE and not scope_kinds:
            raise ValueError("Active network adapters must declare an explicit target scope kind")
        object.__setattr__(self, "target_scope_kinds", scope_kinds)
        if not isinstance(self.offline_enforcement, OfflineEnforcement):
            raise ValueError("Adapter offline enforcement declaration is invalid")
        if self.supports_offline and self.network_behavior is not NetworkBehavior.NONE:
            if self.offline_enforcement is OfflineEnforcement.NONE:
                raise ValueError("Offline adapters must declare how network use is prevented")
        if type(self.supports_offline) is not bool or type(self.supports_incremental) is not bool:
            raise ValueError("Adapter support declarations must be boolean")
        if self.filesystem_behavior not in {"read-only-input", "outputs-only", "read-write"}:
            raise ValueError("Adapter filesystem behavior is invalid")
        if (
            self.filesystem_behavior == "read-write"
            and "target_write" not in self.required_operations
        ):
            raise ValueError("Target-mutating adapters must require target_write")
        if self.process_behavior not in {"bounded-subprocess", "isolated-container", "in-process"}:
            raise ValueError("Adapter process behavior is invalid")
        if not isinstance(self.resource_class, str) or self.resource_class not in _RESOURCE_CLASSES:
            raise ValueError("Adapter resource class is invalid")
        if not isinstance(self.default_limits, ResourceLimits):
            raise ValueError("Adapter default resource limits are required")
        for field_name in ("output_formats",):
            values = tuple(getattr(self, field_name))
            if any(not isinstance(item, str) or not 1 <= len(item) <= 120 for item in values):
                raise ValueError("Adapter output format is invalid")
            object.__setattr__(self, field_name, tuple(sorted(set(values))))
        if any(not isinstance(item, LicenseMetadata) for item in self.licenses):
            raise ValueError("Adapter license metadata is invalid")
        if not isinstance(self.contract_version, str) or not re.fullmatch(
            r"\d+\.\d+", self.contract_version
        ):
            raise ValueError("Adapter contract version is invalid")


@dataclass(frozen=True)
class DataProvenance:
    source: str
    source_url: str | None = None
    version: str | None = None
    retrieved_at: str | None = None
    digest: str | None = None
    license: LicenseMetadata | None = None
    attribution: str | None = None
    snapshot_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("Data provenance source is required")
        for name, value in (
            ("source", self.source),
            ("source URL", self.source_url),
            ("version", self.version),
            ("retrieval time", self.retrieved_at),
            ("digest", self.digest),
            ("attribution", self.attribution),
            ("snapshot id", self.snapshot_id),
        ):
            if value is not None and (not isinstance(value, str) or len(value) > 2048):
                raise ValueError(f"Data provenance {name} is invalid")
        if self.digest is not None and not re.fullmatch(r"[0-9a-f]{64}", self.digest):
            raise ValueError("Data provenance digest must be lowercase SHA-256")
        if self.license is not None and not isinstance(self.license, LicenseMetadata):
            raise ValueError("Data provenance license metadata is invalid")
        for name in ("source", "version", "retrieved_at", "attribution", "snapshot_id"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, redact_sensitive_text(value, max_chars=2048))
        object.__setattr__(self, "source_url", _sanitize_metadata_url(self.source_url))


@dataclass(frozen=True)
class ExecutionAuthorization:
    authorization_id: str
    approved_by: str
    target_identity: str
    target_path_sha256: str | None
    operations: tuple[str, ...]
    expires_at: str | None = None
    target_scope_sha256: str | None = None
    target_scope_kind: str | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("authorization id", self.authorization_id),
            ("approver", self.approved_by),
            ("target identity", self.target_identity),
        ):
            if not isinstance(value, str) or not 1 <= len(value) <= 256:
                raise ValueError(f"Authorization {name} is invalid")
        if self.target_path_sha256 is not None and (
            not isinstance(self.target_path_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", self.target_path_sha256)
        ):
            raise ValueError("Authorization target path digest is invalid")
        if self.target_scope_sha256 is not None and (
            not isinstance(self.target_scope_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", self.target_scope_sha256)
        ):
            raise ValueError("Authorization target scope digest is invalid")
        if (self.target_path_sha256 is None) == (self.target_scope_sha256 is None):
            raise ValueError("Authorization must bind exactly one filesystem path or target scope")
        if self.target_scope_sha256 is None:
            if self.target_scope_kind is not None:
                raise ValueError(
                    "Filesystem authorization cannot declare a network target scope kind"
                )
        elif self.target_scope_kind not in {"filesystem", "url-origin", "service-endpoint"}:
            raise ValueError("Authorization target scope kind is required")
        operations = tuple(sorted(set(self.operations)))
        if not operations or any(not _IDENTIFIER.fullmatch(item) for item in operations):
            raise ValueError("Authorization operations are invalid")
        object.__setattr__(self, "operations", operations)
        if self.expires_at is not None:
            try:
                expiration = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
            except ValueError:
                raise ValueError("Authorization expiry must use ISO-8601") from None
            if expiration.tzinfo is None:
                raise ValueError("Authorization expiry must include a timezone")

    def permits(
        self,
        operation: str,
        target_identity: str,
        target_path_sha256: str | None,
        *,
        target_scope_sha256: str | None = None,
        target_scope_kind: str | None = None,
        now: datetime | None = None,
    ) -> bool:
        scope_matches = (
            (
                target_scope_sha256 == self.target_scope_sha256
                and target_scope_kind == self.target_scope_kind
                and target_path_sha256 is None
            )
            if self.target_scope_sha256 is not None
            else (
                target_scope_sha256 is None
                and target_scope_kind is None
                and target_path_sha256 == self.target_path_sha256
            )
        )
        if (
            operation not in self.operations
            or target_identity != self.target_identity
            or not scope_matches
        ):
            return False
        if self.expires_at is None:
            return True
        expires = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        return (now or datetime.now(timezone.utc)) < expires


@dataclass(frozen=True)
class ExecutionPolicy:
    profile: str = "safe"
    network_access: str = "deny"
    granted_operations: tuple[str, ...] = ("subprocess",)
    require_network_isolation: bool = False
    resource_class: str = "standard"
    resource_limits: ResourceLimits = ResourceLimits()
    authorization: ExecutionAuthorization | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.profile, str) or not _IDENTIFIER.fullmatch(self.profile):
            raise ValueError("Execution profile is invalid")
        if self.network_access not in {"deny", "allow"}:
            raise ValueError("Network access must be deny or allow")
        operations = tuple(sorted(set(self.granted_operations)))
        if any(not isinstance(item, str) or not _IDENTIFIER.fullmatch(item) for item in operations):
            raise ValueError("Execution policy operations are invalid")
        dangerous = set(operations) & _HIGH_RISK_OPERATIONS
        if dangerous and self.authorization is None:
            raise ValueError("Explicit authorization is required for active operations")
        if self.authorization is not None and not dangerous.issubset(
            set(self.authorization.operations)
        ):
            raise ValueError("Authorization does not cover all active operations")
        if type(self.require_network_isolation) is not bool:
            raise ValueError("Network isolation requirement must be boolean")
        if not isinstance(self.resource_class, str) or self.resource_class not in _RESOURCE_CLASSES:
            raise ValueError("Execution resource class is invalid")
        if not isinstance(self.resource_limits, ResourceLimits):
            raise ValueError("Execution resource limits are invalid")
        object.__setattr__(self, "granted_operations", operations)

    @classmethod
    def safe(cls, *, resource_limits: ResourceLimits | None = None) -> ExecutionPolicy:
        return cls(resource_limits=resource_limits or ResourceLimits())

    @classmethod
    def offline(cls, *, resource_limits: ResourceLimits | None = None) -> ExecutionPolicy:
        return cls(
            profile="offline",
            require_network_isolation=True,
            resource_limits=resource_limits or ResourceLimits(),
        )

    @classmethod
    def for_profile(
        cls,
        profile: str,
        *,
        authorization: ExecutionAuthorization | None = None,
        granted_operations: Sequence[str] | None = None,
        network_access: str = "deny",
        resource_class: str = "standard",
        resource_limits: ResourceLimits | None = None,
    ) -> ExecutionPolicy:
        if granted_operations is None:
            granted: tuple[str, ...] = (
                ("subprocess", "git_history") if profile == "full-local" else ("subprocess",)
            )
        else:
            granted = tuple(granted_operations)
        return cls(
            profile=profile,
            network_access=network_access,
            granted_operations=granted,
            require_network_isolation=profile == "offline",
            resource_class=resource_class,
            resource_limits=resource_limits or ResourceLimits(),
            authorization=authorization,
        )

    def operation_allowed(
        self,
        operation: str,
        target_identity: str,
        *,
        target_path_sha256: str | None = None,
        target_scope_sha256: str | None = None,
        target_scope_kind: str | None = None,
        authorization_required: bool = False,
    ) -> bool:
        if operation not in self.granted_operations:
            return False
        if operation in _HIGH_RISK_OPERATIONS or authorization_required:
            return self.authorization is not None and self.authorization.permits(
                operation,
                target_identity,
                target_path_sha256,
                target_scope_sha256=target_scope_sha256,
                target_scope_kind=target_scope_kind,
            )
        return True

    def is_compatible(
        self,
        manifest: AdapterManifest,
        *,
        target_identity: str,
        target_path_sha256: str | None = None,
        target_scope_sha256: str | None = None,
        target_scope_kind: str | None = None,
        network_isolation_available: bool = False,
    ) -> tuple[bool, str | None]:
        if (
            _RESOURCE_CLASS_RANKS[manifest.resource_class]
            > _RESOURCE_CLASS_RANKS[self.resource_class]
        ):
            return False, "Adapter resource class exceeds the configured policy tier."
        for operation in manifest.required_operations:
            if not self.operation_allowed(
                operation,
                target_identity,
                target_path_sha256=target_path_sha256,
                target_scope_sha256=target_scope_sha256,
                target_scope_kind=target_scope_kind,
            ):
                return False, f"Execution policy does not grant {operation}."
        if manifest.network_behavior is NetworkBehavior.ACTIVE and (
            target_scope_kind not in manifest.target_scope_kinds or target_scope_sha256 is None
        ):
            return False, "Active adapter requires an explicitly supplied target scope."
        for mode in manifest.dangerous_modes:
            if mode in {"network", "vulnerability_database_download", "rule_download"}:
                if self.network_access == "deny" and manifest.supports_offline:
                    if manifest.offline_enforcement is OfflineEnforcement.NONE:
                        return False, "Adapter has no enforced offline mode."
                    if (
                        manifest.offline_enforcement is OfflineEnforcement.CONTAINER
                        and not network_isolation_available
                    ):
                        return (
                            False,
                            "Adapter requires an active network-isolated container sandbox.",
                        )
                    continue
            if not self.operation_allowed(
                mode,
                target_identity,
                target_path_sha256=target_path_sha256,
                target_scope_sha256=target_scope_sha256,
                target_scope_kind=target_scope_kind,
                authorization_required=True,
            ):
                return False, f"Execution policy blocks {mode}."
        if self.network_access == "allow" and not self.operation_allowed(
            "network",
            target_identity,
            target_path_sha256=target_path_sha256,
            target_scope_sha256=target_scope_sha256,
            target_scope_kind=target_scope_kind,
        ):
            if manifest.network_behavior is not NetworkBehavior.NONE:
                return False, "Network access requires explicit target-scoped authorization."
        if self.network_access == "deny" and manifest.network_behavior in {
            NetworkBehavior.REQUIRED,
            NetworkBehavior.ACTIVE,
        }:
            return False, "Adapter requires network access under a network-deny policy."
        if self.network_access == "deny" and manifest.network_behavior in {
            NetworkBehavior.OPTIONAL,
            NetworkBehavior.SNAPSHOT_UPDATE_ONLY,
        }:
            if (
                not manifest.supports_offline
                or manifest.offline_enforcement is OfflineEnforcement.NONE
            ):
                return False, "Adapter has no enforced offline mode."
            if (
                manifest.offline_enforcement is OfflineEnforcement.CONTAINER
                and not network_isolation_available
            ):
                return False, "Adapter requires an active network-isolated container sandbox."
        if self.require_network_isolation and manifest.network_behavior is not NetworkBehavior.NONE:
            if manifest.offline_enforcement not in {
                OfflineEnforcement.TOOL_FLAG,
                OfflineEnforcement.CONTAINER,
            }:
                return False, "Adapter cannot enforce the requested offline policy."
            if (
                manifest.offline_enforcement is OfflineEnforcement.CONTAINER
                and not network_isolation_available
            ):
                return False, "Adapter requires an active network-isolated container sandbox."
        return True, None


@dataclass(frozen=True)
class AdapterInvocation:
    target: Path
    output_dir: Path
    target_type: str
    target_identity: str
    policy: ExecutionPolicy = ExecutionPolicy()
    target_scope: TargetScope | None = None
    adapter_settings: Mapping[str, object] = field(default_factory=dict)
    data_provenance: tuple[DataProvenance, ...] = ()
    cancellation_event: threading.Event | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.target, Path) or not isinstance(self.output_dir, Path):
            raise ValueError("Adapter invocation paths must be Path values")
        if not isinstance(self.target_type, str) or not _IDENTIFIER.fullmatch(self.target_type):
            raise ValueError("Adapter target type is invalid")
        if not isinstance(self.target_identity, str) or not 1 <= len(self.target_identity) <= 512:
            raise ValueError("Adapter target identity is invalid")
        if self.target_scope is not None:
            if not isinstance(self.target_scope, TargetScope):
                raise ValueError("Adapter target scope is invalid")
            if self.target_identity != self.target_scope.identity:
                raise ValueError("Adapter identity does not match its target scope")
        if self.cancellation_event is not None and not isinstance(
            self.cancellation_event, threading.Event
        ):
            raise ValueError("Adapter cancellation event is invalid")


@dataclass(frozen=True)
class AdapterDiscovery:
    manifest: AdapterManifest
    installed: bool
    executable_path: str | None = None
    version: str | None = None
    enabled: bool = True
    policy_compatible: bool = True
    detail: str | None = None


@dataclass(frozen=True)
class ExecutableProvenance:
    adapter_id: str
    target_identity_hash: str
    target_path_sha256: str
    tool_version: str | None
    executable_path: str | None
    executable_sha256: str | None
    arguments_redacted: tuple[str, ...]
    started_at: str
    finished_at: str
    exit_code: int | None
    execution_policy: str
    data_provenance: tuple[DataProvenance, ...] = ()


@dataclass(frozen=True)
class ArtifactReference:
    path: str
    media_type: str
    sha256: str


@dataclass(frozen=True)
class AdapterExecutionResult:
    adapter_id: str
    status: AdapterExecutionStatus
    started_at: str
    finished_at: str
    duration_seconds: float
    provenance: ExecutableProvenance | None = None
    command_metadata: tuple[ProcessExecutionMetadata, ...] = ()
    stdout_metadata: tuple[ProcessStreamMetadata, ...] = ()
    stderr_metadata: tuple[ProcessStreamMetadata, ...] = ()
    raw_result_reference: tuple[ArtifactReference, ...] = ()
    observations: tuple[ScannerObservation, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    coverage: tuple[str, ...] = ()
    normalized_result: AdapterResult | None = None


@dataclass(frozen=True)
class ObservationEvidence:
    kind: str
    value: str
    path: str | None = None
    line: int | None = None


@dataclass(frozen=True)
class ScannerObservation:
    observation_id: str
    adapter_id: str
    adapter_version: str | None
    rule_id: str
    original_severity: str
    normalized_severity: str
    original_confidence: str
    category: str
    backend_rule_id: str | None
    backend_rule_name: str | None
    external_severity: str | None
    severity_basis: str
    source_fingerprint: str
    component_name: str | None
    component_version: str | None
    component_ecosystem: str | None
    component_purl: str | None
    weakness_ids: tuple[str, ...]
    advisory_ids: tuple[str, ...]
    target_type: str
    target_identity_hash: str | None
    target_path_sha256: str | None
    location: str
    start_line: int | None
    end_line: int | None
    message: str
    evidence: tuple[ObservationEvidence, ...]
    raw_result_digest: str
    references: tuple[str, ...]
    applicability: str
    validation_state: str
    reachability_state: str = "unknown"
    exposure_state: str = "unknown"
    data_provenance: tuple[DataProvenance, ...] = ()


@dataclass(frozen=True)
class SecretFindingEvidence:
    secret_hash: str
    redacted_preview: str
    detector_type: str
    location: str | None
    verification_state: str


def scanner_observation_from_finding(
    finding: Finding,
    *,
    adapter_id: str | None = None,
    target_type: str = "source_tree",
    target_identity: str | None = None,
    target_path_digest: str | None = None,
    adapter_version: str | None = None,
    data_provenance: Sequence[DataProvenance] = (),
) -> ScannerObservation:
    """Add a stable observation view without changing FUSE's Finding schema."""
    source_adapter = adapter_id or finding.analyzer
    if not _IDENTIFIER.fullmatch(source_adapter) or not _IDENTIFIER.fullmatch(target_type):
        raise ValueError("Observation adapter or target type is invalid")
    if target_identity is not None and (
        not isinstance(target_identity, str) or not 1 <= len(target_identity) <= 512
    ):
        raise ValueError("Observation target identity is invalid")
    target_identity_hash = (
        hashlib.sha256(target_identity.encode("utf-8")).hexdigest()
        if target_identity is not None
        else None
    )
    if target_path_digest is not None and not re.fullmatch(r"[0-9a-f]{64}", target_path_digest):
        raise ValueError("Observation target path digest is invalid")
    source_version = adapter_version or finding.rule_version
    safe_adapter_version = (
        redact_sensitive_text(source_version, max_chars=120)
        if isinstance(source_version, str)
        else None
    )
    safe_external_severity = (
        redact_sensitive_text(finding.external_severity, max_chars=128)
        if finding.external_severity
        else str(finding.severity)
    )
    location = _safe_relative_path(finding.file)
    safe_title = redact_sensitive_text(finding.title, max_chars=2048)
    safe_evidence = redact_sensitive_text(finding.evidence, max_chars=4096)
    safe_explanation = redact_sensitive_text(finding.explanation, max_chars=4096)
    safe_references = tuple(
        sorted({redact_sensitive_text(item, max_chars=2048) for item in finding.references})
    )
    advisory_ids = set(
        match.group(0)
        for value in (finding.rule_id, *finding.references)
        for match in re.finditer(
            r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9-]{8,}|OSV-[A-Za-z0-9-]{8,})\b", value
        )
    )
    weaknesses = tuple(sorted({item for item in finding.cwe if re.fullmatch(r"CWE-\d{1,6}", item)}))
    evidence_items = [
        ObservationEvidence(
            kind="location",
            value=location,
            path=location,
            line=finding.start_line,
        ),
        ObservationEvidence(
            kind="scanner-evidence", value=safe_evidence, path=location, line=finding.start_line
        ),
    ]
    for flow in finding.code_flow[:16]:
        for item in flow[:16]:
            if len(evidence_items) >= 64:
                break
            flow_path = _safe_relative_path(item.file)
            flow_kinds = ",".join(redact_sensitive_text(kind, max_chars=128) for kind in item.kinds)
            evidence_items.append(
                ObservationEvidence(
                    kind="code-flow",
                    value=flow_kinds or "location",
                    path=flow_path,
                    line=item.line,
                )
            )
        if len(evidence_items) >= 64:
            break
    package = finding.component.purl if finding.component is not None else ""
    safe_package = redact_sensitive_text(package, max_chars=2048) if package else ""
    stable_material = {
        "adapter_id": source_adapter,
        "category": finding.category,
        "location": location,
        "start_line": finding.start_line,
        "end_line": finding.end_line,
        "rule_id": finding.rule_id,
        "target_type": target_type,
        "target_identity_hash": target_identity_hash,
        "target_path_sha256": target_path_digest,
        "advisory_ids": sorted(advisory_ids),
        "package": package,
        "backend_rule_id": finding.engine_rule_id or finding.rule_id,
        "backend_fingerprint": finding.fingerprint,
    }
    observation_id = hashlib.sha256(
        json.dumps(stable_material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    raw_material = {
        **stable_material,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "title": safe_title,
        "evidence": safe_evidence,
        "explanation": safe_explanation,
        "references": safe_references,
    }
    raw_digest = hashlib.sha256(
        json.dumps(raw_material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return ScannerObservation(
        observation_id=observation_id,
        adapter_id=source_adapter,
        adapter_version=safe_adapter_version,
        rule_id=redact_sensitive_text(finding.rule_id, max_chars=512),
        original_severity=safe_external_severity,
        normalized_severity=str(finding.severity),
        original_confidence=str(finding.confidence),
        category=redact_sensitive_text(finding.category, max_chars=256),
        backend_rule_id=(
            redact_sensitive_text(finding.engine_rule_id, max_chars=512)
            if finding.engine_rule_id
            else None
        ),
        backend_rule_name=(
            redact_sensitive_text(finding.engine_rule_name, max_chars=512)
            if finding.engine_rule_name
            else None
        ),
        external_severity=safe_external_severity if finding.external_severity else None,
        severity_basis=finding.severity_basis,
        source_fingerprint=redact_sensitive_text(finding.fingerprint, max_chars=512),
        component_name=(
            redact_sensitive_text(finding.component.name, max_chars=512)
            if finding.component is not None
            else None
        ),
        component_version=(
            redact_sensitive_text(finding.component.version, max_chars=512)
            if finding.component is not None
            else None
        ),
        component_ecosystem=(
            redact_sensitive_text(finding.component.ecosystem, max_chars=128)
            if finding.component is not None
            else None
        ),
        component_purl=safe_package or None,
        weakness_ids=weaknesses,
        advisory_ids=tuple(sorted(advisory_ids)),
        target_type=target_type,
        target_identity_hash=target_identity_hash,
        target_path_sha256=target_path_digest,
        location=location,
        start_line=finding.start_line,
        end_line=finding.end_line,
        message=redact_sensitive_text(f"{safe_title}: {safe_explanation}", max_chars=4096),
        evidence=tuple(evidence_items),
        raw_result_digest=raw_digest,
        references=safe_references,
        applicability=finding.applicability,
        validation_state=finding.validation_status,
        data_provenance=tuple(data_provenance),
    )


def _safe_relative_path(value: str) -> str:
    safe = redact_sensitive_text(value, max_chars=4096).replace("\\", "/")
    posix = PurePosixPath(safe)
    windows = PureWindowsPath(value)
    if (
        posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or any(part in {".", ".."} for part in posix.parts)
    ):
        return "[outside-target]"
    return safe[:2048]


def current_platform() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _platform_supported(manifest: AdapterManifest, platform: str) -> bool:
    return "any" in manifest.supported_platforms or platform in manifest.supported_platforms


def _setting(settings: object, name: str, default: object = None) -> object:
    if isinstance(settings, Mapping):
        return settings.get(name, default)
    return getattr(settings, name, default)


def _invocation_scope_values(
    invocation: AdapterInvocation,
) -> tuple[str | None, str | None, str | None]:
    if invocation.target_scope is not None:
        return None, invocation.target_scope.digest, invocation.target_scope.kind
    return target_path_sha256(invocation.target), None, None


class AdapterRegistry:
    """Thread-safe data-driven registry for adapter manifests and optional handlers."""

    def __init__(
        self,
        *,
        executable_lookup: Callable[[str], str | None] | None = None,
        version_lookup: Callable[[str], str | None] | None = None,
    ) -> None:
        self._registrations: dict[
            str, tuple[AdapterManifest, Callable[[AdapterInvocation], AdapterResult] | None]
        ] = {}
        self._executable_lookup = executable_lookup or resolve_analyzer_executable
        self._uses_default_lookup = executable_lookup is None
        self._version_lookup = version_lookup or inspect_tool_version
        self._lock = threading.RLock()

    def register(
        self,
        manifest: AdapterManifest,
        *,
        handler: Callable[[AdapterInvocation], AdapterResult] | None = None,
    ) -> None:
        if not isinstance(manifest, AdapterManifest):
            raise TypeError("Registry entries must provide an AdapterManifest")
        with self._lock:
            if manifest.adapter_id in self._registrations:
                raise ValueError(f"Adapter {manifest.adapter_id} is already registered")
            self._registrations[manifest.adapter_id] = (manifest, handler)

    def list_adapters(self) -> tuple[AdapterManifest, ...]:
        with self._lock:
            return tuple(
                self._registrations[adapter_id][0] for adapter_id in sorted(self._registrations)
            )

    def get(self, adapter_id: str) -> AdapterManifest:
        with self._lock:
            try:
                return self._registrations[adapter_id][0]
            except KeyError:
                raise KeyError(f"Unknown scanner adapter: {adapter_id}") from None

    def filter(
        self,
        *,
        capability: str | None = None,
        target_type: str | None = None,
        platform: str | None = None,
        policy: ExecutionPolicy | None = None,
        target_identity: str = "",
        target_path: Path | None = None,
        adapter_settings: Mapping[str, object] | None = None,
    ) -> tuple[AdapterManifest, ...]:
        selected: list[AdapterManifest] = []
        for manifest in self.list_adapters():
            settings = (adapter_settings or {}).get(manifest.adapter_id)
            if _setting(settings, "enabled", True) is False:
                continue
            if capability is not None and capability not in manifest.capabilities:
                continue
            if target_type is not None and target_type not in manifest.supported_targets:
                continue
            if platform is not None and not _platform_supported(manifest, platform):
                continue
            if (
                policy is not None
                and not policy.is_compatible(
                    manifest,
                    target_identity=target_identity,
                    target_path_sha256=(target_path_sha256(target_path) if target_path else None),
                    network_isolation_available=analyzer_network_isolated(
                        manifest.executable.command_name
                    ),
                )[0]
            ):
                continue
            selected.append(manifest)
        return tuple(selected)

    def discover(
        self,
        *,
        platform: str | None = None,
        capability: str | None = None,
        target_type: str | None = None,
        policy: ExecutionPolicy | None = None,
        target_identity: str = "",
        target_path: Path | None = None,
        adapter_settings: Mapping[str, object] | None = None,
    ) -> tuple[AdapterDiscovery, ...]:
        host_platform = platform or current_platform()
        discoveries: list[AdapterDiscovery] = []
        discovery_policy = policy or ExecutionPolicy.safe()
        for manifest in self.list_adapters():
            if capability is not None and capability not in manifest.capabilities:
                continue
            if target_type is not None and target_type not in manifest.supported_targets:
                continue
            if not _platform_supported(manifest, host_platform):
                continue
            policy_ok, policy_detail = discovery_policy.is_compatible(
                manifest,
                target_identity=target_identity,
                target_path_sha256=(target_path_sha256(target_path) if target_path else None),
                network_isolation_available=analyzer_network_isolated(
                    manifest.executable.command_name
                ),
            )
            settings = (adapter_settings or {}).get(manifest.adapter_id)
            enabled = _setting(settings, "enabled", True) is not False
            configured_path = _setting(settings, "tool_path")
            path: str | None
            if configured_path is not None:
                path = str(configured_path)
                candidate = Path(path).expanduser()
                installed = (
                    candidate.is_file()
                    and not candidate.is_symlink()
                    and not _executable_is_in_untrusted_tree(path, target_path)
                )
                if not installed:
                    path = None
            else:
                path = (
                    resolve_analyzer_executable(
                        manifest.executable.command_name, target=target_path
                    )
                    if self._uses_default_lookup
                    else self._executable_lookup(manifest.executable.command_name)
                )
                installed = path is not None
            try:
                with process_execution_policy(
                    discovery_policy.profile,
                    allow_sensitive_environment=False,
                    allow_sensitive_overrides=False,
                ):
                    version = (
                        self._version_lookup(path)
                        if path is not None and enabled and policy_ok
                        else None
                    )
            except (OSError, subprocess.SubprocessError, ValueError):
                version = None
            version = (
                redact_sensitive_text(version, max_chars=120) if isinstance(version, str) else None
            )
            detail = (
                "Disabled by adapter configuration."
                if not enabled
                else policy_detail
                if not policy_ok
                else None
                if installed
                else "Executable was not found."
            )
            discoveries.append(
                AdapterDiscovery(
                    manifest=manifest,
                    installed=installed,
                    executable_path=path,
                    version=version,
                    enabled=enabled,
                    policy_compatible=policy_ok,
                    detail=detail,
                )
            )
        return tuple(discoveries)

    def execute(
        self, adapter_id: str, invocation: AdapterInvocation, *, discover_executable: bool = True
    ) -> AdapterExecutionResult:
        with self._lock:
            registration = self._registrations.get(adapter_id)
        if registration is None:
            return _immediate_result(
                adapter_id, AdapterExecutionStatus.UNSUPPORTED, "Unknown adapter."
            )
        manifest, handler = registration
        settings = invocation.adapter_settings.get(adapter_id)
        if _setting(settings, "enabled", True) is False:
            return _immediate_result(
                adapter_id, AdapterExecutionStatus.SKIPPED, "Adapter is disabled by configuration."
            )
        if invocation.target_type not in manifest.supported_targets:
            return _immediate_result(
                adapter_id,
                AdapterExecutionStatus.UNSUPPORTED,
                f"Adapter does not support target type {invocation.target_type}.",
            )
        if not _platform_supported(manifest, current_platform()):
            return _immediate_result(
                adapter_id,
                AdapterExecutionStatus.UNSUPPORTED,
                "Adapter is unavailable on this platform.",
            )
        path_digest, scope_digest, scope_kind = _invocation_scope_values(invocation)
        allowed, reason = invocation.policy.is_compatible(
            manifest,
            target_identity=invocation.target_identity,
            target_path_sha256=path_digest,
            target_scope_sha256=scope_digest,
            target_scope_kind=scope_kind,
            network_isolation_available=analyzer_network_isolated(manifest.executable.command_name),
        )
        if not allowed:
            return _immediate_result(
                adapter_id,
                AdapterExecutionStatus.POLICY_BLOCKED,
                reason or "Execution policy blocked this adapter.",
            )
        if invocation.cancellation_event is not None and invocation.cancellation_event.is_set():
            return _immediate_result(
                adapter_id,
                AdapterExecutionStatus.CANCELLED,
                "Adapter execution was cancelled before it started.",
            )
        if handler is None:
            return _immediate_result(
                adapter_id, AdapterExecutionStatus.UNSUPPORTED, "Adapter has no execution handler."
            )
        configured_path = _setting(settings, "tool_path")
        executable_path: str | None
        if configured_path is not None:
            executable_path = str(Path(str(configured_path)).expanduser())
            executable = Path(executable_path)
            if (
                not executable.is_file()
                or executable.is_symlink()
                or _executable_is_in_untrusted_tree(executable_path, invocation.target)
            ):
                return _immediate_result(
                    adapter_id,
                    AdapterExecutionStatus.UNAVAILABLE,
                    "Configured executable was not found.",
                )
        else:
            executable_path = (
                resolve_analyzer_executable(
                    manifest.executable.command_name, target=invocation.target
                )
                if self._uses_default_lookup
                else self._executable_lookup(manifest.executable.command_name)
            )
            if executable_path is not None and not analyzer_sandbox_active():
                candidate = Path(executable_path).expanduser()
                try:
                    if candidate.is_file():
                        executable_path = str(candidate.resolve(strict=True))
                except (OSError, RuntimeError):
                    executable_path = None
        if not discover_executable:
            # Existing adapters perform target-aware discovery themselves. This
            # compatibility path still enforces every execution policy gate.
            executable_path = manifest.executable.command_name
        if executable_path is None:
            return _immediate_result(
                adapter_id, AdapterExecutionStatus.UNAVAILABLE, "Executable was not found."
            )
        version: str | None
        try:
            with process_execution_policy(
                invocation.policy.profile,
                allow_sensitive_environment=False,
                allow_sensitive_overrides=False,
            ):
                version = self._version_lookup(executable_path) if discover_executable else None
        except (OSError, subprocess.SubprocessError, ValueError):
            version = None
        version = (
            redact_sensitive_text(version, max_chars=120) if isinstance(version, str) else None
        )
        started_at = datetime.now(timezone.utc).isoformat()
        start_clock = time.monotonic()
        legacy_result: AdapterResult | None = None
        _LOG.info(
            "scanner adapter started",
            extra={
                "scanner_event": "adapter_started",
                "adapter_id": adapter_id,
                "target_type": invocation.target_type,
                "execution_policy": invocation.policy.profile,
            },
        )
        with capture_process_executions() as processes:
            with process_execution_policy(
                invocation.policy.profile,
                allow_sensitive_environment=invocation.policy.operation_allowed(
                    "credential_access",
                    invocation.target_identity,
                    target_path_sha256=path_digest,
                    target_scope_sha256=scope_digest,
                    target_scope_kind=scope_kind,
                ),
                allow_sensitive_overrides=False,
            ):
                with process_cancellation_event(invocation.cancellation_event):
                    with process_resource_limits(invocation.policy.resource_limits):
                        tool_path_overrides = (
                            {}
                            if analyzer_sandbox_active()
                            or (not discover_executable and configured_path is None)
                            else {manifest.executable.command_name: executable_path}
                        )
                        with analyzer_tool_path_override(tool_path_overrides):
                            try:
                                legacy_result = handler(invocation)
                            except subprocess.TimeoutExpired:
                                return _execution_failure(
                                    adapter_id,
                                    AdapterExecutionStatus.TIMEOUT,
                                    "Adapter execution timed out.",
                                    invocation=invocation,
                                    executable_path=executable_path,
                                    version=version,
                                    started_at=started_at,
                                    start_clock=start_clock,
                                    processes=processes,
                                )
                            except AnalyzerCancelledError:
                                return _execution_failure(
                                    adapter_id,
                                    AdapterExecutionStatus.CANCELLED,
                                    "Adapter execution was cancelled.",
                                    invocation=invocation,
                                    executable_path=executable_path,
                                    version=version,
                                    started_at=started_at,
                                    start_clock=start_clock,
                                    processes=processes,
                                )
                            except AnalyzerOutputLimitError:
                                return _execution_failure(
                                    adapter_id,
                                    AdapterExecutionStatus.BACKEND_ERROR,
                                    "Adapter output limit exceeded.",
                                    invocation=invocation,
                                    executable_path=executable_path,
                                    version=version,
                                    started_at=started_at,
                                    start_clock=start_clock,
                                    processes=processes,
                                )
                            except AdapterParseError:
                                return _execution_failure(
                                    adapter_id,
                                    AdapterExecutionStatus.PARSE_ERROR,
                                    "Adapter output could not be parsed.",
                                    invocation=invocation,
                                    executable_path=executable_path,
                                    version=version,
                                    started_at=started_at,
                                    start_clock=start_clock,
                                    processes=processes,
                                )
                            except Exception as error:
                                _LOG.error(
                                    "scanner adapter failed",
                                    extra={
                                        "scanner_event": "adapter_failed",
                                        "adapter_id": adapter_id,
                                        "error_type": type(error).__name__,
                                    },
                                )
                                return _execution_failure(
                                    adapter_id,
                                    AdapterExecutionStatus.BACKEND_ERROR,
                                    f"Adapter failed ({type(error).__name__}).",
                                    invocation=invocation,
                                    executable_path=executable_path,
                                    version=version,
                                    started_at=started_at,
                                    start_clock=start_clock,
                                    processes=processes,
                                )
        assert legacy_result is not None
        finished_at = datetime.now(timezone.utc).isoformat()
        duration = max(0.0, time.monotonic() - start_clock)
        status = _execution_status(legacy_result.status.status)
        raw_tool_version = legacy_result.status.version or version
        tool_version = (
            redact_sensitive_text(raw_tool_version, max_chars=120)
            if isinstance(raw_tool_version, str)
            else None
        )
        observations = tuple(
            scanner_observation_from_finding(
                finding,
                adapter_id=adapter_id,
                target_type=invocation.target_type,
                target_identity=invocation.target_identity,
                target_path_digest=target_path_sha256(invocation.target),
                adapter_version=tool_version,
                data_provenance=invocation.data_provenance,
            )
            for finding in legacy_result.findings
        )
        command_metadata = tuple(processes)
        provenance = _executable_provenance(
            adapter_id=adapter_id,
            invocation=invocation,
            executable_path=executable_path,
            version=tool_version,
            started_at=started_at,
            finished_at=finished_at,
            processes=command_metadata,
        )
        detail = redact_sensitive_text(legacy_result.status.detail or "", max_chars=1024)
        artifacts = tuple(
            ArtifactReference(
                path=_safe_relative_path(artifact.path),
                media_type=redact_sensitive_text(artifact.media_type, max_chars=256),
                sha256=artifact.sha256,
            )
            for artifact in legacy_result.artifacts
        )
        errors = (
            (detail,)
            if status in {AdapterExecutionStatus.BACKEND_ERROR, AdapterExecutionStatus.PARSE_ERROR}
            and detail
            else ()
        )
        warnings = (
            (detail,)
            if status in {AdapterExecutionStatus.PARTIAL, AdapterExecutionStatus.SKIPPED} and detail
            else ()
        )
        coverage = (detail,) if detail else ()
        _LOG.info(
            "scanner adapter completed",
            extra={
                "scanner_event": "adapter_completed",
                "adapter_id": adapter_id,
                "status": status.value,
            },
        )
        return AdapterExecutionResult(
            adapter_id=adapter_id,
            status=status,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=duration,
            provenance=provenance,
            command_metadata=command_metadata,
            stdout_metadata=tuple(item.stdout for item in command_metadata),
            stderr_metadata=tuple(item.stderr for item in command_metadata),
            raw_result_reference=artifacts,
            observations=observations,
            warnings=warnings,
            errors=errors,
            coverage=coverage,
            normalized_result=legacy_result,
        )

    def execute_many(
        self,
        requests: Sequence[tuple[str, AdapterInvocation]],
        *,
        concurrency: int = 1,
    ) -> tuple[AdapterExecutionResult, ...]:
        """Execute a bounded batch and return results in request order."""
        if type(concurrency) is not int or not 1 <= concurrency <= _MAX_ADAPTER_CONCURRENCY:
            raise ValueError(
                f"Adapter concurrency must be between 1 and {_MAX_ADAPTER_CONCURRENCY}"
            )
        if not requests:
            return ()
        results: list[AdapterExecutionResult] = []
        with ThreadPoolExecutor(
            max_workers=concurrency, thread_name_prefix="vigil-fuse-adapter"
        ) as executor:
            for offset in range(0, len(requests), concurrency):
                batch = requests[offset : offset + concurrency]
                futures = [
                    executor.submit(self.execute, adapter_id, invocation)
                    for adapter_id, invocation in batch
                ]
                results.extend(future.result() for future in futures)
        return tuple(results)


def _execution_status(status: str) -> AdapterExecutionStatus:
    return {
        "completed": AdapterExecutionStatus.SUCCESS,
        "partial": AdapterExecutionStatus.PARTIAL,
        "parse_error": AdapterExecutionStatus.PARSE_ERROR,
        "unsupported": AdapterExecutionStatus.UNSUPPORTED,
        "incompatible": AdapterExecutionStatus.UNSUPPORTED,
        "unavailable": AdapterExecutionStatus.UNAVAILABLE,
        "skipped": AdapterExecutionStatus.SKIPPED,
        "timeout": AdapterExecutionStatus.TIMEOUT,
        "failed": AdapterExecutionStatus.BACKEND_ERROR,
    }.get(status, AdapterExecutionStatus.BACKEND_ERROR)


def _digest_executable(value: str, *, maximum_bytes: int = 64 * 1024 * 1024) -> str | None:
    try:
        path = Path(value)
        if not path.is_file() or path.is_symlink() or path.stat().st_size > maximum_bytes:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _identity_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _executable_provenance(
    *,
    adapter_id: str,
    invocation: AdapterInvocation,
    executable_path: str,
    version: str | None,
    started_at: str,
    finished_at: str,
    processes: Sequence[ProcessExecutionMetadata],
) -> ExecutableProvenance:
    return ExecutableProvenance(
        adapter_id=adapter_id,
        target_identity_hash=_identity_hash(invocation.target_identity),
        target_path_sha256=target_path_sha256(invocation.target),
        tool_version=version,
        executable_path=executable_path,
        executable_sha256=_digest_executable(executable_path),
        arguments_redacted=tuple(
            argument for process in processes for argument in process.arguments_redacted
        ),
        started_at=started_at,
        finished_at=finished_at,
        exit_code=processes[-1].exit_code if processes else None,
        execution_policy=invocation.policy.profile,
        data_provenance=invocation.data_provenance,
    )


def _execution_failure(
    adapter_id: str,
    status: AdapterExecutionStatus,
    detail: str,
    *,
    invocation: AdapterInvocation,
    executable_path: str,
    version: str | None,
    started_at: str,
    start_clock: float,
    processes: Sequence[ProcessExecutionMetadata],
) -> AdapterExecutionResult:
    finished_at = datetime.now(timezone.utc).isoformat()
    command_metadata = tuple(processes)
    safe_detail = redact_sensitive_text(detail, max_chars=1024)
    return AdapterExecutionResult(
        adapter_id=adapter_id,
        status=status,
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=max(0.0, time.monotonic() - start_clock),
        provenance=_executable_provenance(
            adapter_id=adapter_id,
            invocation=invocation,
            executable_path=executable_path,
            version=version,
            started_at=started_at,
            finished_at=finished_at,
            processes=command_metadata,
        ),
        command_metadata=command_metadata,
        stdout_metadata=tuple(item.stdout for item in command_metadata),
        stderr_metadata=tuple(item.stderr for item in command_metadata),
        errors=(safe_detail,),
    )


def _immediate_result(
    adapter_id: str, status: AdapterExecutionStatus, message: str
) -> AdapterExecutionResult:
    now = datetime.now(timezone.utc).isoformat()
    error = (redact_sensitive_text(message, max_chars=1024),)
    warnings = (
        error if status in {AdapterExecutionStatus.SKIPPED, AdapterExecutionStatus.PARTIAL} else ()
    )
    errors = () if warnings else error
    return AdapterExecutionResult(
        adapter_id=adapter_id,
        status=status,
        started_at=now,
        finished_at=now,
        duration_seconds=0.0,
        warnings=warnings,
        errors=errors,
    )


def _license(component: str) -> LicenseMetadata:
    return LicenseMetadata(component=component, status="unverified", redistribution="unknown")


def default_scanner_registry(*, include_active: bool = False) -> AdapterRegistry:
    """Return the small v1 foundation registry for existing optional adapters."""
    if type(include_active) is not bool:
        raise ValueError("Active adapter selection must be boolean")
    registry = AdapterRegistry()
    registry.register(
        AdapterManifest(
            adapter_id="syft",
            display_name="Syft SBOM generator",
            executable=ExecutableIdentity("syft"),
            capabilities=("sbom_generate",),
            supported_targets=("source_tree", "manifest", "lockfile"),
            network_behavior=NetworkBehavior.NONE,
            offline_enforcement=OfflineEnforcement.TOOL_FLAG,
            output_formats=("cyclonedx-json",),
            default_limits=ResourceLimits(stdout_limit_bytes=50 * 1024 * 1024),
            licenses=(_license("cli"), _license("data")),
        ),
        handler=_handle_syft,
    )
    registry.register(
        AdapterManifest(
            adapter_id="osv-scanner",
            display_name="OSV-Scanner vulnerability matcher",
            executable=ExecutableIdentity("osv-scanner"),
            capabilities=("sca",),
            supported_targets=("source_tree", "manifest", "lockfile", "sbom"),
            network_behavior=NetworkBehavior.OPTIONAL,
            offline_enforcement=OfflineEnforcement.TOOL_FLAG,
            supports_offline=True,
            output_formats=("osv-json",),
            licenses=(_license("cli"), _license("data")),
        ),
        handler=_handle_osv,
    )
    registry.register(
        AdapterManifest(
            adapter_id="gitleaks-history",
            display_name="Gitleaks Git history scanner",
            executable=ExecutableIdentity("gitleaks"),
            capabilities=("secret_scan",),
            supported_targets=("git_repository",),
            required_operations=("subprocess", "git_history"),
            network_behavior=NetworkBehavior.NONE,
            offline_enforcement=OfflineEnforcement.NONE,
            output_formats=("json",),
            licenses=(_license("cli"), _license("rule")),
        ),
        handler=_handle_gitleaks,
    )
    for definition in _PRODUCER_CATALOG.values():
        if definition.producer_id == "sslyze":
            continue
        adapter_id = (
            "gitleaks-history" if definition.producer_id == "gitleaks" else definition.producer_id
        )
        try:
            manifest = registry.get(adapter_id)
        except KeyError:
            manifest = AdapterManifest(
                adapter_id=adapter_id,
                display_name=definition.display_name,
                executable=ExecutableIdentity(definition.producer_id),
                capabilities=definition.active_capabilities
                or definition.import_capabilities
                or definition.planned_capabilities,
                supported_targets=("firmware_image", "binary")
                if definition.producer_id in {"ghidra", "binwalk", "emba", "lief"}
                else ("source_tree", "manifest", "lockfile", "sbom"),
                licenses=(_license("cli"),),
            )
            registry.register(replace(manifest, producer=definition))
        else:
            with registry._lock:
                existing, handler = registry._registrations[adapter_id]
                registry._registrations[adapter_id] = (
                    replace(existing, producer=definition),
                    handler,
                )
    if include_active:
        definition = _PRODUCER_CATALOG["sslyze"]
        manifest = AdapterManifest(
            adapter_id="sslyze",
            display_name="SSLyze TLS endpoint validator",
            executable=ExecutableIdentity(
                "docker", container_image=f"nablac0d3/sslyze:{ACTIVE_SSLYZE_VERSION}"
            ),
            capabilities=("tls.endpoint-validation",),
            supported_targets=("tls_endpoint",),
            required_operations=("subprocess", "network", "tls_endpoint_validation"),
            dangerous_modes=("network", "tls_endpoint_validation"),
            network_behavior=NetworkBehavior.ACTIVE,
            target_scope_kinds=("url-origin",),
            offline_enforcement=OfflineEnforcement.NONE,
            process_behavior="isolated-container",
            output_formats=("fuse-active-validation/1.0",),
            default_limits=ResourceLimits(
                timeout_seconds=180,
                stdout_limit_bytes=8 * 1024 * 1024,
                stderr_limit_bytes=64 * 1024,
            ),
            resource_class="standard",
            licenses=(
                LicenseMetadata(
                    component="cli",
                    license_id="AGPL-3.0-only",
                    status="verified",
                    redistribution="restricted",
                    source_url="https://github.com/nabla-c0d3/sslyze",
                ),
            ),
            producer=definition,
        )

        def handle_sslyze(invocation: AdapterInvocation) -> AdapterResult:
            handler = cast(
                Callable[[AdapterInvocation, AdapterManifest], AdapterResult],
                getattr(
                    importlib.import_module("vigil_fuse.active_validation"),
                    "sslyze_adapter_handler",
                ),
            )
            return handler(invocation, manifest)

        registry.register(
            manifest,
            handler=handle_sslyze,
        )
    return registry


def _handle_syft(invocation: AdapterInvocation) -> AdapterResult:
    from .dependency_analyzers import generate_sbom

    return generate_sbom(
        invocation.target,
        invocation.output_dir,
        timeout_seconds=invocation.policy.resource_limits.timeout_seconds,
    )


def _handle_osv(invocation: AdapterInvocation) -> AdapterResult:
    from .dependency_analyzers import scan_vulnerabilities

    offline = invocation.policy.network_access == "deny"
    return scan_vulnerabilities(
        invocation.target,
        invocation.output_dir,
        offline=offline,
        no_network=offline,
    )


def _handle_gitleaks(invocation: AdapterInvocation) -> AdapterResult:
    from .history_analyzer import scan_git_history

    return scan_git_history(
        invocation.target,
        invocation.output_dir,
        timeout_seconds=invocation.policy.resource_limits.timeout_seconds,
    )


def execution_policy_from_settings(
    settings: object,
    adapter_settings: object | None = None,
    *,
    authorization: ExecutionAuthorization | None = None,
    granted_operations: Sequence[str] | None = None,
) -> ExecutionPolicy:
    """Convert the existing TOML scanner settings into an immutable execution policy."""
    timeout = _setting(adapter_settings, "timeout_seconds")
    stdout = _setting(adapter_settings, "stdout_limit_bytes")
    stderr = _setting(adapter_settings, "stderr_limit_bytes")
    if timeout is None:
        timeout = _setting(settings, "timeout_seconds", 180)
    if stdout is None:
        stdout = _setting(settings, "stdout_limit_bytes", 10 * 1024 * 1024)
    if stderr is None:
        stderr = _setting(settings, "stderr_limit_bytes", 2 * 1024 * 1024)
    if not isinstance(timeout, int) or isinstance(timeout, bool):
        raise ValueError("Scanner timeout setting must be an integer")
    if not isinstance(stdout, int) or isinstance(stdout, bool):
        raise ValueError("Scanner stdout limit setting must be an integer")
    if not isinstance(stderr, int) or isinstance(stderr, bool):
        raise ValueError("Scanner stderr limit setting must be an integer")
    limits = ResourceLimits(
        timeout_seconds=timeout,
        stdout_limit_bytes=stdout,
        stderr_limit_bytes=stderr,
    )
    profile = str(_setting(settings, "profile", "safe"))
    network_access = str(_setting(settings, "network_access", "deny"))
    resource_class = str(
        _setting(adapter_settings, "resource_class")
        or _setting(settings, "resource_class", "standard")
    )
    return ExecutionPolicy.for_profile(
        profile,
        authorization=authorization,
        granted_operations=granted_operations,
        network_access=network_access,
        resource_class=resource_class,
        resource_limits=limits,
    )


def run_safe_process(
    command: Sequence[str],
    *,
    invocation: AdapterInvocation,
    manifest: AdapterManifest,
    limits: ResourceLimits = ResourceLimits(),
    cwd: Path | None = None,
    environment: Mapping[str, str] | None = None,
    allowed_environment: Sequence[str] = (),
    cancellation_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a declared adapter through target, network, and process policy gates."""
    if not isinstance(invocation, AdapterInvocation) or not isinstance(manifest, AdapterManifest):
        raise ValueError("Safe process runner requires an adapter invocation and manifest")
    if isinstance(command, (str, bytes)) or not command:
        raise ValueError("Safe process runner requires a non-empty argument array")
    if len(command) > 256 or any(
        not isinstance(argument, str)
        or not argument
        or len(argument) > 32_768
        or "\x00" in argument
        for argument in command
    ):
        raise ValueError("Safe process runner received an invalid command argument array")
    command_name = Path(command[0]).stem.casefold()
    manifest_command_name = Path(manifest.executable.command_name).stem.casefold()
    if command_name != manifest_command_name:
        raise ValueError("Safe process executable does not match its adapter manifest")
    if invocation.target_type not in manifest.supported_targets:
        raise PermissionError("Adapter manifest does not support the invocation target type")
    if not _platform_supported(manifest, current_platform()):
        raise PermissionError("Adapter manifest does not support this platform")
    policy = invocation.policy
    target_digest, scope_digest, scope_kind = _invocation_scope_values(invocation)
    allowed, reason = policy.is_compatible(
        manifest,
        target_identity=invocation.target_identity,
        target_path_sha256=target_digest,
        target_scope_sha256=scope_digest,
        target_scope_kind=scope_kind,
        network_isolation_available=analyzer_network_isolated(manifest.executable.command_name),
    )
    if not allowed:
        raise PermissionError(reason or "Execution policy blocks the adapter")
    if not policy.operation_allowed(
        "subprocess",
        invocation.target_identity,
        target_path_sha256=target_digest,
        target_scope_sha256=scope_digest,
        target_scope_kind=scope_kind,
    ):
        raise PermissionError("Execution policy blocks subprocess launch")
    resolved_executable = resolve_analyzer_executable(
        manifest.executable.command_name, target=invocation.target
    )
    if resolved_executable is None:
        raise FileNotFoundError("Declared adapter executable was not found")
    if analyzer_sandbox_active():
        if ("/" in command[0] or "\\" in command[0]) and command[0] != resolved_executable:
            raise ValueError("Safe process executable does not match the resolved executable")
    else:
        try:
            resolved_executable = str(Path(resolved_executable).expanduser().resolve(strict=True))
            if "/" in command[0] or "\\" in command[0]:
                requested_executable = Path(command[0]).expanduser().resolve(strict=True)
                if requested_executable != Path(resolved_executable):
                    raise ValueError(
                        "Safe process executable does not match the resolved executable"
                    )
        except (OSError, RuntimeError):
            raise ValueError("Safe process executable could not be resolved") from None
    overrides = dict(environment or {})
    allowlist = set(allowed_environment)
    if len(overrides) > 64 or any(name not in allowlist for name in overrides):
        raise ValueError("Explicit process environment is not allow-listed")
    if any(
        not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name)
        or not isinstance(value, str)
        or len(value) > 8192
        or "\x00" in value
        for name, value in overrides.items()
    ):
        raise ValueError("Explicit process environment is invalid")
    reserved = {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TMP", "TEMP", "TMPDIR"}
    if any(name.upper() in reserved for name in overrides):
        raise ValueError("Process environment cannot override isolated system paths")
    sensitive_name = re.compile(
        r"(?:ACCESS[_-]?KEY|API[_-]?KEY|AUTHORIZATION|CREDENTIAL|PASSWORD|PRIVATE[_-]?KEY|SECRET|TOKEN)",
        re.IGNORECASE,
    )
    has_sensitive_overrides = any(sensitive_name.search(name) for name in overrides)
    credential_authorized = policy.operation_allowed(
        "credential_access",
        invocation.target_identity,
        target_path_sha256=target_digest,
        target_scope_sha256=scope_digest,
        target_scope_kind=scope_kind,
    )
    if has_sensitive_overrides and not credential_authorized:
        raise PermissionError("Sensitive process environment requires credential authorization")
    if cwd is not None and (not cwd.is_dir() or cwd.is_symlink()):
        raise ValueError("Working directory must be a regular directory")
    if cwd is not None:
        assert_no_path_aliases(cwd)
    if cancellation_event is not None and not isinstance(cancellation_event, threading.Event):
        raise ValueError("Cancellation event is invalid")
    if not isinstance(limits, ResourceLimits):
        raise ValueError("Safe process resource limits are invalid")
    effective_cancellation = (
        cancellation_event if cancellation_event is not None else invocation.cancellation_event
    )
    effective_limits = ResourceLimits(
        timeout_seconds=min(limits.timeout_seconds, policy.resource_limits.timeout_seconds),
        stdout_limit_bytes=min(
            limits.stdout_limit_bytes, policy.resource_limits.stdout_limit_bytes
        ),
        stderr_limit_bytes=min(
            limits.stderr_limit_bytes, policy.resource_limits.stderr_limit_bytes
        ),
    )
    with process_execution_policy(
        policy.profile,
        allow_sensitive_environment=credential_authorized,
        allow_sensitive_overrides=credential_authorized and has_sensitive_overrides,
    ):
        return _run(
            [resolved_executable, *command[1:]],
            timeout=effective_limits.timeout_seconds,
            cwd=cwd,
            output_limit_bytes=effective_limits.stdout_limit_bytes
            + effective_limits.stderr_limit_bytes,
            stdout_limit_bytes=effective_limits.stdout_limit_bytes,
            stderr_limit_bytes=effective_limits.stderr_limit_bytes,
            environment_overrides=overrides,
            cancellation_event=effective_cancellation,
        )


def execute_legacy_adapter(
    adapter_id: str,
    *,
    target: Path,
    output_dir: Path,
    handler: Callable[[], AdapterResult],
    scanner_settings: object = None,
    adapter_settings: Mapping[str, object] | None = None,
    authorization: ExecutionAuthorization | None = None,
) -> AdapterResult:
    """Gate an existing normalizer through the canonical registry and runtime.

    Legacy handlers own tool discovery and retain their exact normalized result;
    the registry owns enablement, target, policy, cancellation and resource gates.
    """
    canonical_id = {
        "trivy-config": "trivy",
        "trivy-secrets": "trivy",
        "trivy-sca": "trivy",
        "trivy-image": "trivy",
    }.get(adapter_id, adapter_id)
    manifest = default_scanner_registry().get(canonical_id)
    target_type = (
        "git_repository"
        if canonical_id == "gitleaks-history"
        else "firmware_image"
        if canonical_id in {"ghidra", "binwalk", "emba"}
        else "source_tree"
        if target.is_dir()
        else "sbom"
        if "sbom" in manifest.supported_targets
        else "manifest"
    )
    settings = adapter_settings or {}
    policy = execution_policy_from_settings(
        scanner_settings,
        settings.get(canonical_id),
        authorization=authorization,
        granted_operations=("subprocess", "git_history")
        if canonical_id == "gitleaks-history"
        else ("subprocess", "network")
        if authorization is not None and "network" in authorization.operations
        else ("subprocess",),
    )
    registry = AdapterRegistry()
    registry.register(manifest, handler=lambda invocation: handler())
    invocation = AdapterInvocation(
        target=target,
        output_dir=output_dir,
        target_type=target_type,
        target_identity=target_path_sha256(target),
        policy=policy,
        adapter_settings=settings,
    )
    execution = registry.execute(canonical_id, invocation, discover_executable=False)
    if execution.normalized_result is not None:
        normalized = execution.normalized_result
        if normalized.status.status in {"failed", "timeout", "blocked"} or (
            normalized.status.status == "partial" and execution.command_metadata
        ):
            normalized = replace(
                normalized,
                status=replace(
                    normalized.status,
                    detail=_legacy_execution_diagnostic_detail(
                        normalized.status.detail,
                        execution,
                        invocation,
                        tool_version=normalized.status.version,
                    ),
                ),
            )
        return normalized
    statuses: dict[
        AdapterExecutionStatus,
        Literal[
            "completed",
            "partial",
            "unavailable",
            "unsupported",
            "timeout",
            "skipped",
            "failed",
            "blocked",
        ],
    ] = {
        AdapterExecutionStatus.SUCCESS: "completed",
        AdapterExecutionStatus.PARTIAL: "partial",
        AdapterExecutionStatus.UNAVAILABLE: "unavailable",
        AdapterExecutionStatus.UNSUPPORTED: "unsupported",
        AdapterExecutionStatus.TIMEOUT: "timeout",
        AdapterExecutionStatus.SKIPPED: "skipped",
        AdapterExecutionStatus.POLICY_BLOCKED: "blocked",
        AdapterExecutionStatus.CANCELLED: "skipped",
        AdapterExecutionStatus.BACKEND_ERROR: "failed",
        AdapterExecutionStatus.PARSE_ERROR: "failed",
    }
    status = statuses[execution.status]
    detail = "; ".join((*execution.errors, *execution.warnings, *execution.coverage))
    if status in {"partial", "failed", "timeout", "blocked"}:
        detail = _legacy_execution_diagnostic_detail(
            detail,
            execution,
            invocation,
            tool_version=execution.provenance.tool_version if execution.provenance else None,
        )
    return AdapterResult(AnalyzerStatus(adapter_id, status, detail=detail or None))


def _legacy_execution_diagnostic_detail(
    detail: str | None,
    execution: AdapterExecutionResult,
    invocation: AdapterInvocation,
    *,
    tool_version: str | None,
) -> str:
    """Append bounded execution facts without retaining raw external output."""
    limits = invocation.policy.resource_limits
    stderr_bytes = sum(item.byte_count for item in execution.stderr_metadata)
    stderr_truncated = any(item.truncated for item in execution.stderr_metadata)
    process_statuses = {item.status for item in execution.command_metadata}
    if execution.status is AdapterExecutionStatus.TIMEOUT or "timeout" in process_statuses:
        resource_limit = f"timeout ({limits.timeout_seconds}s)"
        remediation = "Increase this adapter's timeout within its safe bound or choose a narrower explicit scope."
    elif "output_limit" in process_statuses:
        resource_limit = "bounded subprocess output cap"
        remediation = "Reduce the selected input scope or adjust the configured output cap within its safe bound."
    elif execution.status is AdapterExecutionStatus.CANCELLED or "cancelled" in process_statuses:
        resource_limit = "cancelled by the operator"
        remediation = "Rerun only if cancellation was unintended."
    else:
        resource_limit = "none reported"
        remediation = "Check the tool version and verify that the input format is supported."
    stderr_summary = (
        f"{stderr_bytes} captured bytes"
        + (", truncated at the configured cap" if stderr_truncated else "")
        + "; raw output omitted"
        if stderr_bytes
        else "no stderr captured"
    )
    mode = "Docker sandbox" if analyzer_sandbox_active() else "host process"
    parts = [detail.strip()] if isinstance(detail, str) and detail.strip() else []
    parts.append(
        "Execution diagnostics: "
        f"tool version: {tool_version or 'unavailable'}; execution mode: {mode}; "
        f"network policy: {invocation.policy.network_access}; "
        f"limits: timeout={limits.timeout_seconds}s, stdout={limits.stdout_limit_bytes} bytes, "
        f"stderr={limits.stderr_limit_bytes} bytes; resource limit hit: {resource_limit}; "
        f"stderr summary: {stderr_summary}; remediation: {remediation}"
    )
    return redact_sensitive_text(" ".join(parts), max_chars=1024)


def deterministic_execution_order(
    results: Sequence[AdapterExecutionResult],
) -> tuple[AdapterExecutionResult, ...]:
    """Order future parallel adapter output without depending on completion timing."""
    return tuple(
        sorted(
            results,
            key=lambda result: (
                result.adapter_id,
                tuple(item.observation_id for item in result.observations),
                result.status.value,
            ),
        )
    )


__all__ = (
    "AdapterDiscovery",
    "AdapterExecutionResult",
    "AdapterExecutionStatus",
    "AdapterInvocation",
    "AdapterManifest",
    "AdapterParseError",
    "AdapterRegistry",
    "ArtifactReference",
    "DataProvenance",
    "ExecutableIdentity",
    "ExecutableProvenance",
    "ExecutionAuthorization",
    "ExecutionPolicy",
    "LicenseMetadata",
    "NetworkBehavior",
    "OfflineEnforcement",
    "ObservationEvidence",
    "ResourceLimits",
    "ScannerObservation",
    "SecretEvidence",
    "TargetScope",
    "capture_process_executions",
    "create_secret_evidence",
    "default_scanner_registry",
    "deterministic_execution_order",
    "execution_policy_from_settings",
    "redact_command_arguments",
    "redact_sensitive_text",
    "run_safe_process",
    "scanner_observation_from_finding",
    "target_path_sha256",
)
