"""FUSE-owned contracts and routing for optional evidence producers."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import PurePosixPath, PureWindowsPath
import re
import unicodedata
from typing import Literal, Mapping, cast

from . import __version__
from .model import AnalysisArtifact, AnalyzerStatus, Finding
from .scanner_contracts import ProducerDefinition, default_scanner_registry

ProducerStatus = Literal[
    "completed",
    "partial",
    "unavailable",
    "unsupported",
    "failed",
    "timeout",
    "blocked",
    "skipped",
]
RouteStatus = Literal["selected", "unavailable", "unsupported", "blocked_by_policy"]
RouteExecutionStatus = Literal[
    "planned",
    "executed",
    "skipped",
    "blocked",
    "failed",
    "timeout",
    "unavailable",
    "unsupported",
]
ExecutionMode = Literal["native", "host", "docker", "import"]
NetworkMode = Literal["none", "bridge", "host-accessible", "not-applicable"]
Cost = Literal["low", "medium", "high"]

SCHEMA_VERSION = "0.1"
MAX_EVIDENCE_REFERENCES = 1000
MAX_ARTIFACT_REFERENCES = 64
MAX_LIMITATIONS = 24
MAX_LIMITATION_LENGTH = 512
_IDENTIFIER = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_RUN_ID = re.compile(r"[a-f0-9]{32}\Z")
_SHA256 = re.compile(r"[a-f0-9]{64}\Z")


PRODUCERS: dict[str, ProducerDefinition] = {
    manifest.producer.producer_id: manifest.producer
    for manifest in default_scanner_registry(include_active=True).list_adapters()
    if manifest.producer is not None
}


@dataclass(frozen=True)
class CapabilityDefinition:
    capability_id: str
    description: str
    preferred: tuple[str, ...]
    input_kinds: tuple[str, ...]
    cost: Cost


CAPABILITIES: dict[str, CapabilityDefinition] = {
    "source.pattern": CapabilityDefinition(
        "source.pattern",
        "Local rule based source analysis.",
        ("semgrep",),
        ("directory", "source-file"),
        "low",
    ),
    "source.semantic-flow": CapabilityDefinition(
        "source.semantic-flow",
        "Interprocedural source flow imported into FUSE evidence.",
        ("joern", "codeql"),
        ("directory",),
        "high",
    ),
    "dependency.inventory": CapabilityDefinition(
        "dependency.inventory",
        "Local component inventory.",
        ("trivy", "syft"),
        ("directory", "sbom"),
        "medium",
    ),
    "dependency.advisory": CapabilityDefinition(
        "dependency.advisory",
        "Advisory matching against local or supplied database evidence.",
        ("trivy", "osv-scanner"),
        ("directory", "sbom"),
        "medium",
    ),
    "secret.current-tree": CapabilityDefinition(
        "secret.current-tree",
        "Redacted secret-pattern evidence in the current tree.",
        ("trivy",),
        ("directory",),
        "medium",
    ),
    "secret.git-history": CapabilityDefinition(
        "secret.git-history",
        "Redacted secret-pattern evidence in Git history.",
        ("gitleaks",),
        ("directory",),
        "medium",
    ),
    "iac.configuration": CapabilityDefinition(
        "iac.configuration",
        "Offline configuration checks over selected repository files.",
        ("trivy",),
        ("directory",),
        "medium",
    ),
    "container.image": CapabilityDefinition(
        "container.image",
        "Offline scan of an explicitly selected local container image.",
        ("trivy",),
        ("directory",),
        "medium",
    ),
    "binary.metadata": CapabilityDefinition(
        "binary.metadata",
        "Bounded structural binary metadata.",
        ("lief",),
        ("unsupported-file", "firmware-image"),
        "low",
    ),
    "binary.callgraph": CapabilityDefinition(
        "binary.callgraph",
        "Static function, call, and cross-reference evidence.",
        ("ghidra",),
        ("unsupported-file", "firmware-image"),
        "high",
    ),
    "firmware.signature": CapabilityDefinition(
        "firmware.signature",
        "Bounded firmware signature identification.",
        ("binwalk",),
        ("firmware-image",),
        "low",
    ),
    "firmware.rootfs": CapabilityDefinition(
        "firmware.rootfs",
        "Firmware root-filesystem inventory.",
        ("emba",),
        ("firmware-image",),
        "high",
    ),
    "firmware.deep": CapabilityDefinition(
        "firmware.deep",
        "High-cost firmware analysis with module coverage.",
        ("emba",),
        ("firmware-image",),
        "high",
    ),
    "tls.endpoint-validation": CapabilityDefinition(
        "tls.endpoint-validation",
        "Authorized, non-exploitative TLS protocol observations for one explicit HTTPS origin.",
        ("sslyze",),
        ("tls-endpoint",),
        "medium",
    ),
}

STANDARD_CAPABILITIES = (
    "source.pattern",
    "dependency.inventory",
    "dependency.advisory",
    "iac.configuration",
    "secret.current-tree",
)
PROFILE_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "standard": STANDARD_CAPABILITIES,
    "deep-source": (*STANDARD_CAPABILITIES, "source.semantic-flow"),
    "binary": ("binary.metadata", "binary.callgraph"),
    "firmware": ("firmware.signature", "binary.metadata", "binary.callgraph"),
    "deep-firmware": ("firmware.rootfs", "firmware.deep", "binary.callgraph"),
    "history": (*STANDARD_CAPABILITIES, "secret.git-history"),
}
PRODUCER_PROFILES = (*PROFILE_CAPABILITIES, "full")


@dataclass(frozen=True)
class ProducerRoute:
    capability_id: str
    producer_id: str | None
    status: RouteStatus
    cost: Cost
    fallback: bool = False
    reason: str = ""
    execution_mode: ExecutionMode | None = None
    execution_status: RouteExecutionStatus = "planned"

    def __post_init__(self) -> None:
        if not isinstance(self.cost, str) or self.cost not in {"low", "medium", "high"}:
            raise ValueError("Invalid producer route cost")
        if type(self.fallback) is not bool:
            raise ValueError("Invalid producer route fallback")
        if not isinstance(self.capability_id, str) or self.capability_id not in CAPABILITIES:
            raise ValueError("Unknown producer capability")
        if self.producer_id is not None and (
            not isinstance(self.producer_id, str) or self.producer_id not in PRODUCERS
        ):
            raise ValueError("Unknown evidence producer")
        if not isinstance(self.status, str) or self.status not in {
            "selected",
            "unavailable",
            "unsupported",
            "blocked_by_policy",
        }:
            raise ValueError("Invalid producer route status")
        if self.execution_status not in {
            "planned",
            "executed",
            "skipped",
            "blocked",
            "failed",
            "timeout",
            "unavailable",
            "unsupported",
        }:
            raise ValueError("Invalid producer route execution status")
        if self.execution_mode is not None and (
            not isinstance(self.execution_mode, str)
            or self.execution_mode
            not in {
                "native",
                "host",
                "docker",
                "import",
            }
        ):
            raise ValueError("Invalid producer route execution mode")
        if self.producer_id is None:
            if self.status != "unsupported" or self.execution_mode is not None:
                raise ValueError("Producer-less route must be unsupported with no execution mode")
        else:
            producer = PRODUCERS[self.producer_id]
            registered_capabilities = (
                *producer.active_capabilities,
                *producer.import_capabilities,
                *producer.planned_capabilities,
            )
            if self.capability_id not in registered_capabilities:
                raise ValueError("Producer route capability is not registered for producer")
            if self.producer_id not in CAPABILITIES[self.capability_id].preferred:
                raise ValueError("Producer is not a registered route candidate for capability")
        expected_fallback = (
            self.status == "selected"
            and self.producer_id is not None
            and self.producer_id != CAPABILITIES[self.capability_id].preferred[0]
        )
        if self.fallback != expected_fallback:
            raise ValueError("Producer route fallback flag does not match capability preference")
        if self.producer_id is not None:
            producer = PRODUCERS[self.producer_id]
            if self.status in {"selected", "unavailable"}:
                if self.execution_mode is None:
                    raise ValueError("Producer route execution mode is required")
                capability_modes = dict(producer.capability_modes).get(
                    self.capability_id, producer.execution_modes
                )
                if (
                    self.execution_mode not in producer.execution_modes
                    or self.execution_mode not in capability_modes
                ):
                    raise ValueError(
                        "Producer route execution mode is not supported for capability"
                    )
                capability_support = (
                    producer.import_capabilities
                    if self.execution_mode == "import"
                    else producer.active_capabilities
                )
                if self.capability_id not in capability_support:
                    raise ValueError("Producer route capability is not supported by execution mode")
        _safe_text(self.reason, MAX_LIMITATION_LENGTH, allow_empty=True)

    def to_dict(self) -> dict[str, object]:
        return {
            "capability": self.capability_id,
            "producer": self.producer_id,
            "status": self.status,
            "cost": self.cost,
            "fallback": self.fallback,
            "reason": _safe_text(self.reason, MAX_LIMITATION_LENGTH, allow_empty=True),
            "execution_mode": self.execution_mode,
            "execution_status": self.execution_status,
        }

    @classmethod
    def from_dict(cls, value: object) -> ProducerRoute:
        fields = {
            "capability",
            "producer",
            "status",
            "cost",
            "fallback",
            "reason",
            "execution_mode",
            "execution_status",
        }
        if isinstance(value, dict) and set(value) == fields - {"execution_status"}:
            row = {**value, "execution_status": "planned"}
        else:
            row = _strict_fields(value, fields)
        status = row["status"]
        cost = row["cost"]
        fallback = row["fallback"]
        producer_id = row["producer"]
        if not isinstance(status, str) or status not in {
            "selected",
            "unavailable",
            "unsupported",
            "blocked_by_policy",
        }:
            raise ValueError("Invalid producer route status")
        if not isinstance(cost, str) or cost not in {"low", "medium", "high"}:
            raise ValueError("Invalid producer route cost")
        if type(fallback) is not bool:
            raise ValueError("Invalid producer route fallback")
        if producer_id is not None and not isinstance(producer_id, str):
            raise ValueError("Invalid evidence producer")
        execution_mode = (
            None if row["execution_mode"] is None else _execution_mode(row["execution_mode"])
        )
        return cls(
            capability_id=_bounded_text(row["capability"], 63),
            producer_id=producer_id,
            status=cast(RouteStatus, status),
            cost=cast(Cost, cost),
            fallback=fallback,
            reason=_bounded_text(row["reason"], MAX_LIMITATION_LENGTH, allow_empty=True),
            execution_mode=execution_mode,
            execution_status=_route_execution_status(row["execution_status"]),
        )


@dataclass(frozen=True)
class ProducerEvidenceRef:
    finding_id: str
    fingerprint: str
    rule_id: str
    path: str
    start_line: int | None

    def __post_init__(self) -> None:
        _safe_text(self.finding_id, 256)
        _safe_text(self.fingerprint, 256)
        _safe_text(self.rule_id, 256)
        _safe_relative_path(self.path)
        if self.start_line is not None and (
            type(self.start_line) is not int or self.start_line < 1
        ):
            raise ValueError("Invalid producer evidence line")

    def to_dict(self) -> dict[str, object]:
        return {
            "finding_id": _safe_text(self.finding_id, 256),
            "fingerprint": _safe_text(self.fingerprint, 256),
            "rule_id": _safe_text(self.rule_id, 256),
            "path": _safe_relative_path(self.path),
            "start_line": self.start_line,
        }


@dataclass(frozen=True)
class ProducerArtifactRef:
    identity: str
    media_type: str
    sha256: str

    def __post_init__(self) -> None:
        _safe_relative_path(self.identity)
        _safe_text(self.media_type, 128)
        _digest(self.sha256)

    def to_dict(self) -> dict[str, str]:
        return {
            "identity": _safe_relative_path(self.identity),
            "media_type": _safe_text(self.media_type, 128),
            "sha256": _digest(self.sha256),
        }


@dataclass(frozen=True)
class ProducerCoverage:
    capability_id: str
    status: ProducerStatus
    scope: str
    findings_observed: int
    findings_referenced: int
    findings_omitted: int

    def __post_init__(self) -> None:
        if self.capability_id not in CAPABILITIES:
            raise ValueError("Unknown producer capability")
        if self.status not in {
            "completed",
            "partial",
            "unavailable",
            "unsupported",
            "failed",
            "timeout",
            "blocked",
            "skipped",
        }:
            raise ValueError("Invalid producer coverage status")
        _safe_text(self.scope, MAX_LIMITATION_LENGTH)
        _count(self.findings_observed)
        _count(self.findings_referenced)
        _count(self.findings_omitted)
        if self.findings_referenced + self.findings_omitted != self.findings_observed:
            raise ValueError("Producer coverage counts are inconsistent")
        if self.findings_omitted and self.status == "completed":
            raise ValueError("Completed producer coverage cannot include omitted findings")

    def to_dict(self) -> dict[str, object]:
        return {
            "capability": self.capability_id,
            "status": self.status,
            "scope": _safe_text(self.scope, MAX_LIMITATION_LENGTH),
            "findings_observed": _count(self.findings_observed),
            "findings_referenced": _count(self.findings_referenced),
            "findings_omitted": _count(self.findings_omitted),
        }


@dataclass(frozen=True)
class ProducerSandbox:
    mode: ExecutionMode
    network: NetworkMode
    input_read_only: bool | None
    scratch_only: bool | None
    resource_limits: bool | None
    detail: str

    def __post_init__(self) -> None:
        if self.mode not in {"native", "host", "docker", "import"}:
            raise ValueError("Invalid producer sandbox mode")
        if self.network not in {"none", "bridge", "host-accessible", "not-applicable"}:
            raise ValueError("Invalid producer sandbox network mode")
        for selected in (self.input_read_only, self.scratch_only, self.resource_limits):
            if selected is not None and type(selected) is not bool:
                raise ValueError("Invalid producer sandbox control")
        _safe_text(self.detail, MAX_LIMITATION_LENGTH)
        controls = (self.input_read_only, self.scratch_only, self.resource_limits)
        if self.mode == "import" and (
            self.network != "not-applicable" or any(x is not None for x in controls)
        ):
            raise ValueError("Imported evidence cannot claim producer sandbox controls")
        if self.mode == "docker":
            if self.network in {"none", "bridge"} and controls != (True, True, True):
                raise ValueError("Docker sandbox controls are inconsistent")
            if self.network == "not-applicable" and any(x is not None for x in controls):
                raise ValueError("Unexecuted Docker work cannot claim sandbox controls")
            if self.network not in {"none", "bridge", "not-applicable"}:
                raise ValueError("Invalid Docker analyzer network mode")
        if self.mode == "host":
            if self.network == "host-accessible" and controls != (False, False, False):
                raise ValueError("Host execution cannot claim isolation controls")
            if self.network == "not-applicable" and any(x is not None for x in controls):
                raise ValueError("Unexecuted host work cannot claim sandbox controls")
            if self.network not in {"host-accessible", "not-applicable"}:
                raise ValueError("Invalid host analyzer network mode")
        if self.mode == "native" and self.network != "not-applicable":
            raise ValueError("Native FUSE execution has no external network mode")

    @classmethod
    def for_mode(
        cls,
        mode: ExecutionMode,
        *,
        executed: bool | None,
        network: NetworkMode | None = None,
    ) -> ProducerSandbox:
        if executed is not None and type(executed) is not bool:
            raise ValueError("Producer execution state must be boolean or unknown")
        if mode == "import":
            return cls(
                mode,
                "not-applicable",
                None,
                None,
                None,
                "Imported producer output; FUSE did not execute the producer.",
            )
        if executed is not True:
            detail = (
                "Producer was not executed; sandbox restrictions were not applied."
                if executed is False
                else "Producer execution is unconfirmed; sandbox enforcement is unconfirmed."
            )
            return cls(
                mode,
                "not-applicable",
                None,
                None,
                None,
                detail,
            )
        if mode == "docker":
            selected_network = network or "none"
            if selected_network not in {"none", "bridge"}:
                raise ValueError("Invalid Docker analyzer network mode")
            return cls(
                mode,
                selected_network,
                True,
                True,
                True,
                "FUSE Docker analyzer restrictions were selected.",
            )
        if mode == "native":
            return cls(mode, "not-applicable", True, True, True, "FUSE bounded native analysis.")
        if network not in {None, "host-accessible"}:
            raise ValueError("Host process network metadata must remain host-accessible")
        return cls(
            mode, "host-accessible", False, False, False, "Host execution is not an OS sandbox."
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "mode": self.mode,
            "network": self.network,
            "input_read_only": self.input_read_only,
            "scratch_only": self.scratch_only,
            "resource_limits": self.resource_limits,
            "detail": _safe_text(self.detail, MAX_LIMITATION_LENGTH),
        }


@dataclass(frozen=True)
class ProducerRun:
    run_id: str
    producer_id: str
    producer_type: Literal["external", "import", "native"]
    producer_version: str | None
    capability_id: str
    execution_mode: ExecutionMode
    input_identity: str
    input_sha256: str
    tool_identity: str
    tool_digest: str | None
    configuration_sha256: str | None
    status: ProducerStatus
    coverage: tuple[ProducerCoverage, ...]
    evidence: tuple[ProducerEvidenceRef, ...]
    artifacts: tuple[ProducerArtifactRef, ...]
    limitations: tuple[str, ...]
    sandbox: ProducerSandbox

    def __post_init__(self) -> None:
        if not _RUN_ID.fullmatch(self.run_id):
            raise ValueError("Invalid producer run ID")
        if self.producer_id not in PRODUCERS:
            raise ValueError("Unknown evidence producer")
        if self.capability_id not in CAPABILITIES:
            raise ValueError("Unknown producer capability")
        if self.status not in {
            "completed",
            "partial",
            "unavailable",
            "unsupported",
            "failed",
            "timeout",
            "blocked",
            "skipped",
        }:
            raise ValueError("Invalid producer status")
        if self.execution_mode not in {"native", "host", "docker", "import"}:
            raise ValueError("Invalid producer execution mode")
        if self.producer_type not in {"external", "import", "native"}:
            raise ValueError("Invalid producer type")
        expected_type = {
            "native": "native",
            "host": "external",
            "docker": "external",
            "import": "import",
        }[self.execution_mode]
        if self.producer_type != expected_type:
            raise ValueError("Producer type does not match the execution mode")
        producer = PRODUCERS[self.producer_id]
        if self.execution_mode == "import":
            capability_supported = self.capability_id in producer.import_capabilities
        else:
            capability_supported = self.capability_id in producer.active_capabilities
        capability_modes = dict(producer.capability_modes).get(
            self.capability_id, producer.execution_modes
        )
        if (
            not capability_supported
            or self.execution_mode not in producer.execution_modes
            or self.execution_mode not in capability_modes
        ):
            raise ValueError("Producer execution mode is not supported for capability")
        if self.sandbox.mode != self.execution_mode:
            raise ValueError("Producer sandbox mode does not match the execution mode")
        _safe_text(self.input_identity, 256)
        _safe_text(self.tool_identity, 128)
        _digest(self.input_sha256)
        _optional_digest(self.tool_digest)
        _optional_digest(self.configuration_sha256)
        if not self.coverage:
            raise ValueError("Producer run must include a coverage record")
        if len(self.coverage) > 32 or len(self.evidence) > MAX_EVIDENCE_REFERENCES:
            raise ValueError("Producer result exceeds collection limits")
        if len(self.artifacts) > MAX_ARTIFACT_REFERENCES or len(self.limitations) > MAX_LIMITATIONS:
            raise ValueError("Producer result exceeds collection limits")
        if len({item.capability_id for item in self.coverage}) != len(self.coverage):
            raise ValueError("Duplicate producer coverage capability")
        if len({item.finding_id for item in self.evidence}) != len(self.evidence):
            raise ValueError("Duplicate producer evidence reference")
        if sum(item.findings_referenced for item in self.coverage) != len(self.evidence):
            raise ValueError(
                "Producer coverage referenced finding count does not match evidence references"
            )
        if any(item.capability_id != self.capability_id for item in self.coverage):
            raise ValueError("Producer coverage does not match the run capability")
        if any(item.status != self.status for item in self.coverage):
            raise ValueError("Producer coverage status does not match run status")
        if self.status in {"unavailable", "unsupported", "skipped", "blocked", "failed"}:
            if self.sandbox.network != "not-applicable":
                raise ValueError("Unconfirmed producer execution cannot claim sandbox controls")
        elif self.execution_mode in {"host", "docker"} and self.sandbox.network == "not-applicable":
            raise ValueError("Completed external execution must record its sandbox context")
        for item in self.limitations:
            _safe_text(item, MAX_LIMITATION_LENGTH)

    @classmethod
    def from_dict(cls, value: object) -> ProducerRun:
        row = _strict_fields(
            value,
            {
                "schema_version",
                "run_id",
                "producer_id",
                "producer_type",
                "producer_version",
                "capability",
                "execution_mode",
                "input_identity",
                "input_sha256",
                "tool_identity",
                "tool_digest",
                "configuration_sha256",
                "status",
                "coverage",
                "evidence",
                "artifacts",
                "limitations",
                "sandbox",
                "provenance",
            },
        )
        if row["schema_version"] != SCHEMA_VERSION:
            raise ValueError("Unsupported producer run schema")
        raw_producer_type = row["producer_type"]
        if not isinstance(raw_producer_type, str) or raw_producer_type not in {
            "external",
            "import",
            "native",
        }:
            raise ValueError("Invalid producer type")
        producer_type = cast(Literal["external", "import", "native"], raw_producer_type)
        execution_mode = _execution_mode(row["execution_mode"])
        capability_id = _bounded_text(row["capability"], 63)

        coverage_values = row["coverage"]
        if not isinstance(coverage_values, list) or len(coverage_values) > 32:
            raise ValueError("Producer coverage exceeds collection limits")
        coverage: list[ProducerCoverage] = []
        for item in coverage_values:
            coverage_row = _strict_fields(
                item,
                {
                    "capability",
                    "status",
                    "scope",
                    "findings_observed",
                    "findings_referenced",
                    "findings_omitted",
                },
            )
            coverage.append(
                ProducerCoverage(
                    capability_id=_bounded_text(coverage_row["capability"], 63),
                    status=_producer_status_value(coverage_row["status"]),
                    scope=_bounded_text(coverage_row["scope"], MAX_LIMITATION_LENGTH),
                    findings_observed=_count_value(coverage_row["findings_observed"]),
                    findings_referenced=_count_value(coverage_row["findings_referenced"]),
                    findings_omitted=_count_value(coverage_row["findings_omitted"]),
                )
            )

        evidence_values = row["evidence"]
        if not isinstance(evidence_values, list) or len(evidence_values) > MAX_EVIDENCE_REFERENCES:
            raise ValueError("Producer evidence exceeds collection limits")
        evidence: list[ProducerEvidenceRef] = []
        for item in evidence_values:
            evidence_row = _strict_fields(
                item, {"finding_id", "fingerprint", "rule_id", "path", "start_line"}
            )
            start_line = evidence_row["start_line"]
            if start_line is not None and type(start_line) is not int:
                raise ValueError("Invalid producer evidence line")
            evidence.append(
                ProducerEvidenceRef(
                    finding_id=_bounded_text(evidence_row["finding_id"], 256),
                    fingerprint=_bounded_text(evidence_row["fingerprint"], 256),
                    rule_id=_bounded_text(evidence_row["rule_id"], 256),
                    path=_bounded_text(evidence_row["path"], 4096),
                    start_line=start_line,
                )
            )

        artifact_values = row["artifacts"]
        if not isinstance(artifact_values, list) or len(artifact_values) > MAX_ARTIFACT_REFERENCES:
            raise ValueError("Producer artifacts exceed collection limits")
        artifacts: list[ProducerArtifactRef] = []
        for item in artifact_values:
            artifact_row = _strict_fields(item, {"identity", "media_type", "sha256"})
            artifacts.append(
                ProducerArtifactRef(
                    identity=_bounded_text(artifact_row["identity"], 4096),
                    media_type=_bounded_text(artifact_row["media_type"], 128),
                    sha256=_digest_value(artifact_row["sha256"]),
                )
            )

        limitation_values = row["limitations"]
        if not isinstance(limitation_values, list) or len(limitation_values) > MAX_LIMITATIONS:
            raise ValueError("Producer limitations exceed collection limits")
        limitations = tuple(
            _bounded_text(item, MAX_LIMITATION_LENGTH) for item in limitation_values
        )

        sandbox_row = _strict_fields(
            row["sandbox"],
            {
                "mode",
                "network",
                "input_read_only",
                "scratch_only",
                "resource_limits",
                "detail",
            },
        )
        controls: list[bool | None] = []
        for name in ("input_read_only", "scratch_only", "resource_limits"):
            control = sandbox_row[name]
            if control is not None and type(control) is not bool:
                raise ValueError("Invalid producer sandbox control")
            controls.append(control)
        sandbox = ProducerSandbox(
            mode=_execution_mode(sandbox_row["mode"]),
            network=_network_mode(sandbox_row["network"]),
            input_read_only=controls[0],
            scratch_only=controls[1],
            resource_limits=controls[2],
            detail=_bounded_text(sandbox_row["detail"], MAX_LIMITATION_LENGTH),
        )

        tool_digest = _optional_digest_value(row["tool_digest"])
        configuration_digest = _optional_digest_value(row["configuration_sha256"])
        provenance = _strict_fields(
            row["provenance"],
            {"fuse_version", "configuration_sha256", "artifact_sha256s"},
        )
        _bounded_text(provenance["fuse_version"], 128)
        provenance_configuration = _optional_digest_value(provenance["configuration_sha256"])
        artifact_digests = provenance["artifact_sha256s"]
        if (
            not isinstance(artifact_digests, list)
            or len(artifact_digests) > MAX_ARTIFACT_REFERENCES
        ):
            raise ValueError("Invalid producer provenance artifacts")
        if provenance_configuration != configuration_digest or [
            _digest_value(item) for item in artifact_digests
        ] != [item.sha256 for item in artifacts]:
            raise ValueError("Producer provenance does not match the run artifacts")

        return cls(
            run_id=_bounded_text(row["run_id"], 32),
            producer_id=_bounded_text(row["producer_id"], 63),
            producer_type=producer_type,
            producer_version=_optional_bounded_text(row["producer_version"], 128),
            capability_id=capability_id,
            execution_mode=execution_mode,
            input_identity=_bounded_text(row["input_identity"], 256),
            input_sha256=_digest_value(row["input_sha256"]),
            tool_identity=_bounded_text(row["tool_identity"], 128),
            tool_digest=tool_digest,
            configuration_sha256=configuration_digest,
            status=_producer_status_value(row["status"]),
            coverage=tuple(coverage),
            evidence=tuple(evidence),
            artifacts=tuple(artifacts),
            limitations=limitations,
            sandbox=sandbox,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": _safe_text(self.run_id, 64),
            "producer_id": self.producer_id,
            "producer_type": self.producer_type,
            "producer_version": _optional_text(self.producer_version, 128),
            "capability": self.capability_id,
            "execution_mode": self.execution_mode,
            "input_identity": _safe_text(self.input_identity, 256),
            "input_sha256": _digest(self.input_sha256),
            "tool_identity": _safe_text(self.tool_identity, 128),
            "tool_digest": _optional_digest(self.tool_digest),
            "configuration_sha256": _optional_digest(self.configuration_sha256),
            "status": self.status,
            "coverage": [item.to_dict() for item in self.coverage[:32]],
            "evidence": [item.to_dict() for item in self.evidence[:MAX_EVIDENCE_REFERENCES]],
            "artifacts": [item.to_dict() for item in self.artifacts[:MAX_ARTIFACT_REFERENCES]],
            "limitations": [
                _safe_text(item, MAX_LIMITATION_LENGTH)
                for item in self.limitations[:MAX_LIMITATIONS]
            ],
            "sandbox": self.sandbox.to_dict(),
            "provenance": {
                "fuse_version": __version__,
                "configuration_sha256": _optional_digest(self.configuration_sha256),
                "artifact_sha256s": [
                    item.sha256 for item in self.artifacts[:MAX_ARTIFACT_REFERENCES]
                ],
            },
        }


_ANALYZER_BINDINGS: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...]]] = {
    "semgrep": ("semgrep", "source.pattern", ("semgrep",), ("semgrep",)),
    "syft": (
        "syft",
        "dependency.inventory",
        ("syft",),
        ("syft", "components.cdx.json"),
    ),
    "osv-scanner": ("osv-scanner", "dependency.advisory", ("osv-scanner",), ("osv",)),
    "trivy-sca-inventory": ("trivy", "dependency.inventory", (), ("trivy-sca",)),
    "trivy-sca-advisory": ("trivy", "dependency.advisory", ("trivy-sca",), ("trivy-sca",)),
    "trivy-config": ("trivy", "iac.configuration", ("trivy",), ("trivy",)),
    "trivy-secrets": ("trivy", "secret.current-tree", ("trivy-secrets",), ("trivy-secrets",)),
    "trivy-image": ("trivy", "container.image", ("trivy",), ("trivy-image",)),
    "ghidra": ("ghidra", "binary.callgraph", ("ghidra",), ("ghidra-analysis",)),
    "gitleaks-history": ("gitleaks", "secret.git-history", ("gitleaks-history",), ("gitleaks",)),
    "binwalk": ("binwalk", "firmware.signature", ("binwalk",), ("binwalk",)),
    "codeql": ("codeql", "source.semantic-flow", ("codeql",), ("codeql", "sarif")),
}

_ANALYZER_FINDING_RULE_PREFIXES: dict[str, tuple[str, ...]] = {
    "trivy-config": ("TRIVY:",),
    "trivy-sca-advisory": ("TRIVY-SCA-",),
    "trivy-image": ("TRIVY-",),
}


def producer_runs_from_analyzers(
    *,
    analyzers: tuple[AnalyzerStatus, ...],
    findings: tuple[Finding, ...],
    artifacts: tuple[AnalysisArtifact, ...],
    input_identity: str,
    input_sha256: str,
    execution_modes: Mapping[str, ExecutionMode],
    network_modes: Mapping[str, NetworkMode] | None = None,
    tool_digests: Mapping[str, str] | None = None,
) -> tuple[ProducerRun, ...]:
    """Normalize existing FUSE-validated adapter results without importing raw tool output."""
    input_digest = _digest(input_sha256)
    _safe_text(input_identity, 256)
    digests = tool_digests or {}
    networks = network_modes or {}
    runs: list[ProducerRun] = []
    for analyzer in analyzers:
        binding = _ANALYZER_BINDINGS.get(analyzer.name)
        if binding is None:
            continue
        producer_id, capability_id, finding_analyzers, artifact_hints = binding
        mode = execution_modes.get(analyzer.name, "host")
        if mode not in {"native", "host", "docker", "import"}:
            raise ValueError("Unsupported producer execution mode")
        producer = PRODUCERS[producer_id]
        capability_modes = dict(producer.capability_modes).get(
            capability_id, producer.execution_modes
        )
        if mode not in producer.execution_modes or mode not in capability_modes:
            # Keep the existing analyzer result in legacy coverage, but do not
            # emit a producer run outside the registry's allowed execution modes.
            continue
        rule_prefixes = _ANALYZER_FINDING_RULE_PREFIXES.get(analyzer.name)

        observed = sorted(
            (
                item
                for item in findings
                if item.analyzer in finding_analyzers
                and (rule_prefixes is None or item.rule_id.startswith(rule_prefixes))
            ),
            key=lambda item: (item.fingerprint, item.id),
        )
        refs: list[ProducerEvidenceRef] = []
        for finding in observed[:MAX_EVIDENCE_REFERENCES]:
            try:
                if finding.start_line is not None and (
                    type(finding.start_line) is not int or finding.start_line < 1
                ):
                    raise ValueError("Invalid evidence line")
                refs.append(
                    ProducerEvidenceRef(
                        finding.id,
                        finding.fingerprint,
                        finding.rule_id,
                        finding.file,
                        finding.start_line,
                    )
                )
                refs[-1].to_dict()
            except ValueError:
                continue

        selected_artifacts: list[ProducerArtifactRef] = []
        invalid_artifacts = 0
        for artifact in artifacts:
            if not any(
                hint in PurePosixPath(artifact.path).name.casefold() for hint in artifact_hints
            ):
                continue
            try:
                candidate = ProducerArtifactRef(artifact.path, artifact.media_type, artifact.sha256)
                candidate.to_dict()
                selected_artifacts.append(candidate)
            except ValueError:
                invalid_artifacts += 1
        selected_artifacts.sort(key=lambda item: (item.identity, item.sha256))

        observed_count = max(0, analyzer.findings, len(observed))
        bounded_observed_count = min(observed_count, 1_000_000)
        omitted = max(0, bounded_observed_count - len(refs))
        reported_status = _producer_status(analyzer.status)
        status = "partial" if omitted and reported_status == "completed" else reported_status
        coverage = ProducerCoverage(
            capability_id,
            status,
            CAPABILITIES[capability_id].description,
            bounded_observed_count,
            len(refs),
            omitted,
        )
        limitations: list[str] = []
        if analyzer.detail:
            limitations.append("Analyzer diagnostics were not copied into the producer envelope.")
        if omitted:
            limitations.append(f"{omitted} finding reference(s) were omitted or invalid.")
        if invalid_artifacts:
            limitations.append(
                f"{invalid_artifacts} artifact reference(s) were invalid and omitted."
            )
        tool_digest = _optional_digest(digests.get(producer_id))
        if digests.get(producer_id) is not None and tool_digest is None:
            limitations.append("Tool digest was invalid and omitted.")
        if tool_digest is None:
            limitations.append("Executable or image digest was not available for this run.")
        if mode == "host":
            limitations.append(
                "Host execution is not an OS sandbox; host filesystem and network access remain available."
            )
        configuration_digest = _optional_digest(analyzer.configuration_sha256)
        if analyzer.configuration_sha256 is not None and configuration_digest is None:
            limitations.append("Configuration digest was invalid and omitted.")

        producer_version = _optional_text(analyzer.version, 128)
        run_material = {
            "producer": producer_id,
            "capability": capability_id,
            "input": input_digest,
            "execution_mode": mode,
            "version": producer_version,
            "tool_digest": tool_digest,
            "configuration": configuration_digest,
            "status": status,
        }
        run_id = hashlib.sha256(
            json.dumps(run_material, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:32]
        runs.append(
            ProducerRun(
                run_id=run_id,
                producer_id=producer_id,
                producer_type="import" if mode == "import" else "external",
                producer_version=producer_version,
                capability_id=capability_id,
                execution_mode=mode,
                input_identity=input_identity,
                input_sha256=input_digest,
                tool_identity=PRODUCERS[producer_id].display_name,
                tool_digest=tool_digest,
                configuration_sha256=configuration_digest,
                status=status,
                coverage=(coverage,),
                evidence=tuple(refs),
                artifacts=tuple(selected_artifacts[:MAX_ARTIFACT_REFERENCES]),
                limitations=tuple(dict.fromkeys(_bounded_or_default(item) for item in limitations))[
                    :MAX_LIMITATIONS
                ],
                sandbox=ProducerSandbox.for_mode(
                    mode,
                    executed=(
                        False
                        if analyzer.status
                        in {"unavailable", "incompatible", "unsupported", "skipped", "blocked"}
                        else None
                        if analyzer.status == "failed"
                        else True
                    ),
                    network=networks.get(analyzer.name),
                ),
            )
        )
    return tuple(sorted(runs, key=lambda item: (item.producer_id, item.capability_id, item.run_id)))


def finalize_producer_routes(
    routes: tuple[ProducerRoute, ...],
    runs: tuple[ProducerRun, ...],
    *,
    plan_only: bool,
) -> tuple[ProducerRoute, ...]:
    """Attach truthful execution outcomes and enforce selected-route/run consistency."""
    if type(plan_only) is not bool:
        raise ValueError("Invalid producer federation plan state")
    if plan_only:
        if runs:
            raise ValueError("Plan-only producer federation cannot contain execution runs")
        return tuple(replace(route, execution_status="planned") for route in routes)

    by_route: dict[tuple[str, str], ProducerRun] = {}
    for producer_run in runs:
        key = (producer_run.producer_id, producer_run.capability_id)
        if key in by_route:
            raise ValueError("Duplicate producer run for a selected route")
        by_route[key] = producer_run

    finalized: list[ProducerRoute] = []
    for route in routes:
        run = (
            by_route.get((route.producer_id, route.capability_id))
            if route.producer_id is not None
            else None
        )
        if route.status == "selected":
            if route.producer_id is None:
                raise ValueError("Selected producer route has no producer")
            if run is None:
                raise ValueError("Selected producer route has no matching run")
            execution_status = _run_execution_status(run.status)
        elif (
            route.status == "unavailable"
            and run is not None
            and run.status
            in {
                "completed",
                "partial",
                "failed",
                "timeout",
            }
        ):
            preflight_reason = route.reason
            route = replace(
                route,
                status="selected",
                fallback=route.producer_id != CAPABILITIES[route.capability_id].preferred[0],
                reason=(
                    "Execution was recorded despite unavailable preflight; "
                    f"original reason: {preflight_reason}"
                    if preflight_reason
                    else "Execution was recorded despite unavailable preflight."
                ),
            )
            execution_status = _run_execution_status(run.status)
        else:
            if route.status == "unavailable":
                execution_status = "unavailable"
            elif route.status == "unsupported":
                execution_status = "unsupported"
            else:
                execution_status = "blocked"
        finalized.append(replace(route, execution_status=execution_status))
    return tuple(finalized)


def _run_execution_status(status: ProducerStatus) -> RouteExecutionStatus:
    if status in {"completed", "partial"}:
        return "executed"
    if status in {
        "skipped",
        "blocked",
        "failed",
        "timeout",
        "unavailable",
        "unsupported",
    }:
        return status
    raise ValueError("Unsupported producer execution outcome")


def route_profile(
    profile: str,
    *,
    target_kind: str,
    available: Mapping[str, bool],
    capability_available: Mapping[tuple[str, str], bool] | None = None,
    execution_mode: ExecutionMode,
    execution_modes: Mapping[str, ExecutionMode] | None = None,
    authorized: bool = True,
    local_semgrep_rules: bool = False,
    local_container_image: bool = False,
    include_history: bool = False,
    allow_high_cost: bool = False,
) -> tuple[ProducerRoute, ...]:
    """Plan one supported producer per requested capability; this function has no side effects."""
    if profile not in PRODUCER_PROFILES:
        raise ValueError(f"Unknown producer profile: {profile}")
    if target_kind not in {
        "directory",
        "source-file",
        "unsupported-file",
        "firmware-image",
        "sbom",
    }:
        raise ValueError("Unsupported target kind for producer routing")
    if execution_mode not in {"native", "host", "docker", "import"}:
        raise ValueError("Unsupported producer execution mode")
    if any(type(value) is not bool for value in available.values()):
        raise ValueError("Producer availability values must be booleans")
    capability_availability = capability_available or {}
    if any(type(value) is not bool for value in capability_availability.values()):
        raise ValueError("Capability availability values must be booleans")
    mode_overrides = execution_modes or {}
    if any(mode not in {"native", "host", "docker", "import"} for mode in mode_overrides.values()):
        raise ValueError("Invalid producer execution mode override")

    def mode_for(producer_id: str) -> ExecutionMode:
        return mode_overrides.get(producer_id, execution_mode)

    requested = _profile_capabilities(
        profile,
        target_kind=target_kind,
        include_history=include_history,
        allow_high_cost=allow_high_cost,
    )
    routes: list[ProducerRoute] = []
    for capability_id in requested:
        capability = CAPABILITIES[capability_id]
        if target_kind not in capability.input_kinds:
            routes.append(
                ProducerRoute(
                    capability_id,
                    None,
                    "unsupported",
                    capability.cost,
                    reason=f"This capability does not accept a {target_kind} input.",
                )
            )
            continue
        if not authorized:
            routes.append(
                ProducerRoute(
                    capability_id,
                    capability.preferred[0],
                    "blocked_by_policy",
                    capability.cost,
                    reason="The producer was not explicitly authorized.",
                    execution_mode=mode_for(capability.preferred[0]),
                )
            )
            continue
        if capability_id == "source.pattern" and not local_semgrep_rules:
            routes.append(
                ProducerRoute(
                    capability_id,
                    "semgrep",
                    "unsupported",
                    capability.cost,
                    reason="Semgrep requires an explicit local rule configuration; registry rules are not fetched.",
                    execution_mode=mode_for("semgrep"),
                )
            )
            continue
        if capability_id == "container.image" and not local_container_image:
            routes.append(
                ProducerRoute(
                    capability_id,
                    "trivy",
                    "unsupported",
                    capability.cost,
                    reason="No local container image was explicitly selected.",
                    execution_mode=mode_for("trivy"),
                )
            )
            continue

        pending: list[str] = []
        incompatible: list[str] = []
        unavailable: list[str] = []
        selected: str | None = None
        selected_mode: ExecutionMode | None = None
        for producer_id in capability.preferred:
            producer = PRODUCERS[producer_id]
            supports = capability_id in producer.active_capabilities
            candidate_mode = mode_for(producer_id)
            import_only = (
                candidate_mode == "import" and capability_id in producer.import_capabilities
            )
            if not supports and not import_only:
                if capability_id in producer.planned_capabilities:
                    pending.append(producer_id)
                continue
            capability_modes = dict(producer.capability_modes).get(
                capability_id, producer.execution_modes
            )
            if (
                candidate_mode not in producer.execution_modes
                or candidate_mode not in capability_modes
            ):
                incompatible.append(producer_id)
                continue
            if not available.get(producer_id, False) or not capability_availability.get(
                (producer_id, capability_id), True
            ):
                unavailable.append(producer_id)
                continue
            selected = producer_id
            selected_mode = candidate_mode
            break

        if selected is not None:
            is_fallback = selected != capability.preferred[0]
            display_name = PRODUCERS[selected].display_name
            reason = (
                f"Selected {display_name} as a fallback for {capability_id}."
                if is_fallback
                else f"Selected {display_name} for {capability_id}."
            )
            if capability_id in {
                "dependency.inventory",
                "dependency.advisory",
            } and not capability_availability.get(("trivy", capability_id), True):
                reason += " Trivy SCA requires an explicitly supplied local database cache."
            if selected_mode == "host":
                reason += " Host execution is less isolated than the Docker sandbox."
            routes.append(
                ProducerRoute(
                    capability_id,
                    selected,
                    "selected",
                    capability.cost,
                    is_fallback,
                    reason,
                    selected_mode,
                )
            )
        elif pending:
            unavailable_detail = (
                f" Other candidates are unavailable: {', '.join(unavailable)}."
                if unavailable
                else ""
            )
            pending_definition = PRODUCERS[pending[0]]
            integration_detail = (
                f"{pending_definition.display_name} is import-only; a live FUSE runner is not implemented."
                if capability_id in pending_definition.import_capabilities
                and execution_mode != "import"
                else f"{pending[0]} does not have a FUSE-managed active adapter for this capability yet."
            )
            routes.append(
                ProducerRoute(
                    capability_id,
                    pending[0],
                    "unsupported",
                    capability.cost,
                    reason=integration_detail + unavailable_detail,
                    execution_mode=mode_for(pending[0]),
                )
            )
        elif incompatible and not unavailable:
            routes.append(
                ProducerRoute(
                    capability_id,
                    incompatible[0],
                    "blocked_by_policy",
                    capability.cost,
                    reason="The selected sandbox mode does not meet this producer's isolation requirement.",
                    execution_mode=mode_for(incompatible[0]),
                )
            )
        else:
            reason = "No installed, supported producer is available for this capability."
            if capability_id in {
                "dependency.inventory",
                "dependency.advisory",
            } and not capability_availability.get(("trivy", capability_id), True):
                reason += " Trivy SCA requires an explicitly supplied local database cache."
            routes.append(
                ProducerRoute(
                    capability_id,
                    unavailable[0] if unavailable else capability.preferred[0],
                    "unavailable",
                    capability.cost,
                    reason=reason,
                    execution_mode=mode_for(
                        unavailable[0] if unavailable else capability.preferred[0]
                    ),
                )
            )
    return tuple(routes)


def _profile_capabilities(
    profile: str,
    *,
    target_kind: str,
    include_history: bool,
    allow_high_cost: bool,
) -> tuple[str, ...]:
    if profile != "full":
        return PROFILE_CAPABILITIES[profile]
    if target_kind == "firmware-image":
        selected = list(PROFILE_CAPABILITIES["firmware"])
        if allow_high_cost:
            selected.extend(PROFILE_CAPABILITIES["deep-firmware"][:2])
    elif target_kind == "unsupported-file":
        selected = list(PROFILE_CAPABILITIES["binary"])
    elif target_kind == "sbom":
        selected = ["dependency.inventory", "dependency.advisory"]
    else:
        selected = list(STANDARD_CAPABILITIES)
        if allow_high_cost:
            selected.append("source.semantic-flow")
    if include_history and target_kind == "directory":
        selected.append("secret.git-history")
    return tuple(selected)


def _producer_status(status: str) -> ProducerStatus:
    if status == "incompatible":
        return "unsupported"
    if status in {
        "completed",
        "partial",
        "unavailable",
        "unsupported",
        "failed",
        "timeout",
        "skipped",
        "blocked",
    }:
        return status  # type: ignore[return-value]
    return "failed"


def _safe_relative_path(value: str) -> str:
    _safe_text(value, 4096)
    path = PurePosixPath(value)
    windows_path = PureWindowsPath(value)
    if (
        value in {"", ".", ".."}
        or "\\" in value
        or path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise ValueError("Unsafe producer artifact path")
    return value


def _strict_fields(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("Producer envelope has missing or unknown fields")
    return value


def _bounded_text(value: object, maximum: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid bounded producer text")
    return _safe_text(value, maximum, allow_empty=allow_empty)


def _optional_bounded_text(value: object, maximum: int) -> str | None:
    return None if value is None else _bounded_text(value, maximum)


def _producer_status_value(value: object) -> ProducerStatus:
    if not isinstance(value, str) or value not in {
        "completed",
        "partial",
        "unavailable",
        "unsupported",
        "failed",
        "timeout",
        "blocked",
        "skipped",
    }:
        raise ValueError("Invalid producer status")
    return cast(ProducerStatus, value)


def _route_execution_status(value: object) -> RouteExecutionStatus:
    if not isinstance(value, str) or value not in {
        "planned",
        "executed",
        "skipped",
        "blocked",
        "failed",
        "timeout",
        "unavailable",
        "unsupported",
    }:
        raise ValueError("Invalid producer route execution status")
    return cast(RouteExecutionStatus, value)


def _execution_mode(value: object) -> ExecutionMode:
    if not isinstance(value, str) or value not in {"native", "host", "docker", "import"}:
        raise ValueError("Invalid producer execution mode")
    return cast(ExecutionMode, value)


def _network_mode(value: object) -> NetworkMode:
    if not isinstance(value, str) or value not in {
        "none",
        "bridge",
        "host-accessible",
        "not-applicable",
    }:
        raise ValueError("Invalid producer sandbox network mode")
    return cast(NetworkMode, value)


def _digest_value(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid producer SHA-256 digest")
    return _digest(value)


def _optional_digest_value(value: object) -> str | None:
    if value is None:
        return None
    return _digest_value(value)


def _count_value(value: object) -> int:
    if type(value) is not int:
        raise ValueError("Invalid producer coverage count")
    return _count(value)


def _safe_text(value: str, maximum: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > maximum or (not value and not allow_empty):
        raise ValueError("Invalid bounded producer text")
    if any(
        unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for character in value
    ):
        raise ValueError("Producer text contains control or formatting characters")
    return value


def _optional_text(value: str | None, maximum: int) -> str | None:
    if value is None:
        return None
    try:
        return _safe_text(value, maximum)
    except ValueError:
        return None


def _bounded_or_default(value: str) -> str:
    try:
        return _safe_text(value, MAX_LIMITATION_LENGTH)
    except ValueError:
        return "Producer supplied invalid or oversized status text; text was omitted."


def _digest(value: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError("Invalid producer SHA-256 digest")
    return value


def _optional_digest(value: str | None) -> str | None:
    if value is None:
        return None
    return value if isinstance(value, str) and _SHA256.fullmatch(value) else None


def _count(value: int) -> int:
    if type(value) is not int or not 0 <= value <= 1_000_000:
        raise ValueError("Invalid producer coverage count")
    return value
