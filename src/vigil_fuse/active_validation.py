"""Bounded, explicitly authorized live TLS observations."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import tempfile
import uuid
from typing import Any, Literal
from urllib.parse import urlsplit

from .analyzer_runtime import AdapterResult, resolve_analyzer_executable
from .model import AnalyzerStatus
from .scanner_contracts import (
    ACTIVE_SSLYZE_VERSION as SSLYZE_VERSION,
    AdapterInvocation,
    AdapterManifest,
    ExecutionAuthorization,
    ExecutionPolicy,
    ResourceLimits,
    TargetScope,
    run_safe_process,
)
from .scanner_redaction import redact_sensitive_text

AUTHORIZATION_SCHEMA = "fuse-target-authorization/1.0"
ACTIVE_VALIDATION_SCHEMA = "fuse-active-validation/1.0"
MAX_AUTHORIZATION_BYTES = 64 * 1024
MAX_SSLYZE_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_SOURCE_REPORT_BYTES = 16 * 1024 * 1024
MAX_APPROVAL_SECONDS = 24 * 60 * 60
DEFAULT_TIMEOUT_SECONDS = 180
SSLYZE_IMAGE_DIGEST = "1cda563b57148b73d16d2e3ca30cc966be91fe5b9430215747096b6d3f555d19"
_IMAGE_REFERENCE = re.compile(
    rf"nablac0d3/sslyze:{re.escape(SSLYZE_VERSION)}@sha256:([0-9a-f]{{64}})\Z"
)
_APPROVER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._@+-]{0,119}\Z")
_AUTHORIZATION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_PROTOCOLS = (
    ("tls_1_0_cipher_suites", "TLS 1.0"),
    ("tls_1_1_cipher_suites", "TLS 1.1"),
    ("tls_1_2_cipher_suites", "TLS 1.2"),
    ("tls_1_3_cipher_suites", "TLS 1.3"),
)
_AUTHORIZED_OPERATIONS = ("network", "tls_endpoint_validation")


def _pairs_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Non-finite JSON value: {value}")


def _decode_json(payload: bytes | str, *, limit: int, name: str) -> tuple[Any, bytes]:
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if not isinstance(raw, bytes) or len(raw) > limit:
        raise ValueError(f"{name} exceeds the byte limit")
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_pairs_without_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError(f"Malformed {name} JSON") from error
    return value, raw


def _timestamp(value: object, *, field: str) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _isoformat(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("Invalid validation JSON") from error


def _pinned_image_digest(image: str) -> str:
    match = _IMAGE_REFERENCE.fullmatch(image) if isinstance(image, str) else None
    if match is None or match.group(1) != SSLYZE_IMAGE_DIGEST:
        raise ValueError(
            f"SSLyze image must use the verified official {SSLYZE_VERSION} image digest"
        )
    return match.group(1)


def create_authorization_document(
    target_url: str,
    approved_by: str,
    *,
    authorization_id: str | None = None,
    expires_at: str | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Create a narrow operator-declared authorization for one HTTPS origin."""
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if not isinstance(approved_by, str) or not _APPROVER_ID.fullmatch(approved_by.strip()):
        raise ValueError("Approver must be a bounded name or team identifier")
    approver = redact_sensitive_text(approved_by.strip(), max_chars=120)
    identifier = authorization_id or uuid.uuid4().hex
    if not isinstance(identifier, str) or not _AUTHORIZATION_ID.fullmatch(identifier):
        raise ValueError("Authorization id is invalid")
    expiration = (
        _timestamp(expires_at, field="expires_at")
        if expires_at is not None
        else current + timedelta(hours=1)
    )
    if expiration <= current or expiration > current + timedelta(seconds=MAX_APPROVAL_SECONDS):
        raise ValueError("Authorization expiry must be within the next 24 hours")
    scope = TargetScope.from_url(target_url)
    return {
        "schema_version": AUTHORIZATION_SCHEMA,
        "authorization_id": identifier,
        "approved_by": approver,
        "created_at": _isoformat(current),
        "expires_at": _isoformat(expiration),
        "target_scope": {
            "kind": scope.kind,
            "canonical_target": scope.canonical_target,
            "sha256": scope.digest,
        },
        "operations": list(_AUTHORIZED_OPERATIONS),
    }


def parse_authorization_document(
    value: object,
    *,
    expected_scope: TargetScope,
    now: datetime | None = None,
) -> ExecutionAuthorization:
    """Validate a strict, exact-origin authorization and convert it to a policy grant."""
    fields = {
        "schema_version",
        "authorization_id",
        "approved_by",
        "created_at",
        "expires_at",
        "target_scope",
        "operations",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("Authorization document fields are invalid")
    if value["schema_version"] != AUTHORIZATION_SCHEMA:
        raise ValueError("Authorization schema version is unsupported")
    identifier = value["authorization_id"]
    approver = value["approved_by"]
    if not isinstance(identifier, str) or not _AUTHORIZATION_ID.fullmatch(identifier):
        raise ValueError("Authorization id is invalid")
    if not isinstance(approver, str) or not _APPROVER_ID.fullmatch(approver):
        raise ValueError("Approver is invalid")
    created = _timestamp(value["created_at"], field="created_at")
    expiration = _timestamp(value["expires_at"], field="expires_at")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if expiration <= current:
        raise ValueError("Authorization has expired")
    if created > current + timedelta(minutes=5):
        raise ValueError("Authorization creation time is in the future")
    if expiration <= created or expiration > created + timedelta(seconds=MAX_APPROVAL_SECONDS):
        raise ValueError("Authorization validity exceeds 24 hours")
    scope = value["target_scope"]
    if not isinstance(scope, dict) or set(scope) != {"kind", "canonical_target", "sha256"}:
        raise ValueError("Authorization target scope fields are invalid")
    try:
        declared_scope = TargetScope(
            kind=scope["kind"],
            canonical_target=scope["canonical_target"],
            digest=scope["sha256"],
        )
    except (TypeError, ValueError):
        raise ValueError("Authorization target scope is invalid") from None
    if declared_scope != expected_scope:
        raise ValueError("Authorization target scope does not match the requested target")
    if value["operations"] != list(_AUTHORIZED_OPERATIONS):
        raise ValueError("Authorization operations must be exactly the TLS validation grant")
    return ExecutionAuthorization(
        authorization_id=identifier,
        approved_by=redact_sensitive_text(approver, max_chars=120),
        target_identity=expected_scope.identity,
        target_path_sha256=None,
        operations=_AUTHORIZED_OPERATIONS,
        expires_at=_isoformat(expiration),
        target_scope_sha256=expected_scope.digest,
        target_scope_kind=expected_scope.kind,
    )


def decode_authorization_document(payload: bytes | str) -> dict[str, Any]:
    """Decode a bounded authorization file while rejecting duplicate JSON keys."""
    value, _ = _decode_json(payload, limit=MAX_AUTHORIZATION_BYTES, name="authorization")
    if not isinstance(value, dict):
        raise ValueError("Authorization document must be a JSON object")
    return value


def build_sslyze_command(scope: TargetScope, image: str) -> list[str]:
    """Build fixed, conservative SSLyze arguments for the exact authorized origin."""
    if scope.kind != "url-origin":
        raise ValueError("SSLyze requires a URL-origin scope")
    _pinned_image_digest(image)
    parsed = urlsplit(scope.canonical_target)
    if parsed.hostname is None or parsed.port is None:
        raise ValueError("Canonical TLS target is invalid")
    hostname = parsed.hostname
    target = f"[{hostname}]:{parsed.port}" if ":" in hostname else f"{hostname}:{parsed.port}"
    return [
        "docker",
        "run",
        "--rm",
        "--pull=never",
        "--network",
        "bridge",
        "--read-only",
        "--user",
        "65532:65532",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "128",
        "--memory",
        "512m",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=32m",
        image,
        "--tlsv1",
        "--tlsv1_1",
        "--tlsv1_2",
        "--tlsv1_3",
        "--json_out=-",
        target,
    ]


def parse_sslyze_output(payload: bytes | str, scope: TargetScope) -> dict[str, object]:
    """Normalize protocol support from one bounded SSLyze result."""
    value, raw = _decode_json(payload, limit=MAX_SSLYZE_OUTPUT_BYTES, name="SSLyze output")
    if not isinstance(value, dict) or value.get("sslyze_version") != SSLYZE_VERSION:
        raise ValueError("SSLyze output version is unsupported")
    results = value.get("server_scan_results")
    if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
        raise ValueError("SSLyze output must contain exactly one server result")
    row = results[0]
    location = row.get("server_location")
    if not isinstance(location, dict):
        raise ValueError("SSLyze server location is missing")
    host = location.get("hostname")
    port = location.get("port")
    if not isinstance(host, str) or type(port) is not int:
        raise ValueError("SSLyze server location is invalid")
    expected = urlsplit(scope.canonical_target)
    expected_host = expected.hostname
    if (
        host.casefold().rstrip(".") != (expected_host or "").casefold().rstrip(".")
        or port != expected.port
    ):
        raise ValueError("SSLyze output target does not match the authorized scope")
    if row.get("connectivity_status") != "COMPLETED" or row.get("scan_status") != "COMPLETED":
        return {
            "status": "partial",
            "tool_version": SSLYZE_VERSION,
            "output_sha256": hashlib.sha256(raw).hexdigest(),
            "observations": [],
            "coverage": [],
        }
    scan = row.get("scan_result")
    if not isinstance(scan, dict):
        raise ValueError("SSLyze completed result has no scan data")
    observations: list[dict[str, object]] = []
    coverage: list[str] = []
    for key, protocol in _PROTOCOLS:
        attempt = scan.get(key)
        if not isinstance(attempt, dict) or attempt.get("status") != "COMPLETED":
            continue
        result = attempt.get("result")
        if not isinstance(result, dict) or type(result.get("is_tls_version_supported")) is not bool:
            continue
        supported = result["is_tls_version_supported"]
        observations.append(
            {
                "kind": "tls.protocol.support",
                "protocol": protocol,
                "supported": supported,
                "status": "observed",
            }
        )
        coverage.append(protocol)
    return {
        "status": "completed" if len(observations) == len(_PROTOCOLS) else "partial",
        "tool_version": SSLYZE_VERSION,
        "output_sha256": hashlib.sha256(raw).hexdigest(),
        "observations": observations,
        "coverage": coverage,
    }


def active_validation_plan(scope: TargetScope, finding_id: str, image: str) -> dict[str, object]:
    """Return an inert plan. It never inspects Docker or contacts the target."""
    from .producer_federation import CAPABILITIES, PRODUCERS

    _pinned_image_digest(image)
    if (
        not isinstance(finding_id, str)
        or not 1 <= len(finding_id) <= 256
        or any(ord(character) < 32 for character in finding_id)
    ):
        raise ValueError("Finding identifier is invalid")
    capability = CAPABILITIES.get("tls.endpoint-validation")
    if capability is None or "sslyze" not in capability.preferred or "sslyze" not in PRODUCERS:
        raise RuntimeError("TLS endpoint validation is not available in the producer federation")
    return {
        "schema_version": ACTIVE_VALIDATION_SCHEMA,
        "mode": "plan-only",
        "status": "planned",
        "target_scope": {
            "kind": scope.kind,
            "canonical_target": scope.canonical_target,
            "sha256": scope.digest,
        },
        "source_finding_id": finding_id,
        "producer": "sslyze",
        "producer_route": {
            "capability_id": capability.capability_id,
            "producer_id": "sslyze",
            "status": "planned",
            "execution_mode": "docker",
        },
        "producer_version": SSLYZE_VERSION,
        "container_image": image,
        "container_digest": _pinned_image_digest(image),
        "execution_mode": "docker",
        "network_mode": "bridge",
        "authorization_required": True,
        "operations": list(_AUTHORIZED_OPERATIONS),
        "target_writes": False,
        "credential_access": False,
        "exploit_execution": False,
        "image_pull": False,
        "tool_execution": False,
    }


def source_finding_binding(report_payload: bytes, finding_id: str) -> tuple[str, str, str]:
    """Validate one source report and return its content and finding hashes."""
    report, raw = _decode_json(report_payload, limit=MAX_SOURCE_REPORT_BYTES, name="source report")
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("Source report does not contain a findings list")
    matches = [
        finding
        for finding in report["findings"]
        if isinstance(finding, dict)
        and (finding.get("id") == finding_id or finding.get("fingerprint") == finding_id)
    ]
    if len(matches) != 1:
        raise ValueError("Source finding id must match exactly one report finding")
    fingerprint = matches[0].get("fingerprint")
    if (
        not isinstance(fingerprint, str)
        or not 1 <= len(fingerprint) <= 256
        or any(ord(character) < 32 for character in fingerprint)
    ):
        raise ValueError("Source finding has no canonical fingerprint")
    return (
        hashlib.sha256(raw).hexdigest(),
        hashlib.sha256(_canonical_json(matches[0])).hexdigest(),
        fingerprint,
    )


def build_active_validation_artifact(
    *,
    source_report: bytes,
    source_finding_id: str,
    scope: TargetScope,
    authorization: ExecutionAuthorization,
    image: str,
    started_at: str,
    completed_at: str,
    status: str,
    normalized_result: dict[str, object] | None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Compose provenance and conservative assessment without modifying findings."""
    image_digest = _pinned_image_digest(image)
    report_digest, finding_digest, finding_fingerprint = source_finding_binding(
        source_report, source_finding_id
    )
    if (
        authorization.target_scope_sha256 != scope.digest
        or authorization.target_scope_kind != scope.kind
    ):
        raise ValueError("Authorization does not bind the active target scope")
    allowed_statuses = {"completed", "partial", "unavailable", "failed", "timeout", "blocked"}
    if not isinstance(status, str) or status not in allowed_statuses:
        raise ValueError("Active validation status is invalid")
    started = _isoformat(_timestamp(started_at, field="started_at"))
    completed = _isoformat(_timestamp(completed_at, field="completed_at"))
    started_time = _timestamp(started, field="started_at")
    if _timestamp(completed, field="completed_at") < started_time:
        raise ValueError("Active validation completion precedes its start")
    authorization_expiry = _timestamp(authorization.expires_at, field="authorization expiry")
    if authorization_expiry <= started_time:
        raise ValueError("Authorization was expired when active validation started")
    if authorization.operations != _AUTHORIZED_OPERATIONS:
        raise ValueError("Authorization does not grant exactly the TLS validation operations")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 600:
        raise ValueError("Active validation timeout is outside the supported bound")
    if normalized_result is not None and not isinstance(normalized_result, dict):
        raise ValueError("Active validation normalized result is invalid")
    parsed_result = normalized_result or {}
    result_version = parsed_result.get("tool_version", SSLYZE_VERSION)
    if result_version != SSLYZE_VERSION:
        raise ValueError("Active validation tool version is unsupported")
    observations = parsed_result.get("observations", [])
    coverage = parsed_result.get("coverage", [])
    if not isinstance(observations, list) or len(observations) > 4:
        raise ValueError("Active validation observation count is invalid")
    if not isinstance(coverage, list) or len(coverage) > 4:
        raise ValueError("Active validation coverage is invalid")
    if any(not isinstance(item, str) for item in coverage):
        raise ValueError("Active validation coverage is invalid")
    output_hash = parsed_result.get("output_sha256")
    if output_hash is not None and (
        not isinstance(output_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", output_hash)
    ):
        raise ValueError("Active validation output digest is invalid")
    if status in {"completed", "partial"} and output_hash is None:
        raise ValueError("Observed active validation requires a source output digest")
    if status == "completed" and set(coverage) != {label for _, label in _PROTOCOLS}:
        raise ValueError("Completed active validation requires complete TLS protocol coverage")
    if status not in {"completed", "partial"} and (
        observations or coverage or output_hash is not None
    ):
        raise ValueError("Unsuccessful active validation cannot contain observations")
    artifact: dict[str, object] = {
        "schema_version": ACTIVE_VALIDATION_SCHEMA,
        "source_report_hash": report_digest,
        "source_finding_id": source_finding_id,
        "source_finding_fingerprint": finding_fingerprint,
        "source_finding_hash": finding_digest,
        "target_scope": {
            "kind": scope.kind,
            "canonical_target": scope.canonical_target,
            "sha256": scope.digest,
        },
        "authorization": {
            "id": authorization.authorization_id,
            "operations": list(authorization.operations),
            "expires_at": authorization.expires_at,
        },
        "producer": {
            "id": "sslyze",
            "version": str(parsed_result.get("tool_version") or SSLYZE_VERSION),
            "execution_mode": "docker",
            "container_image": image,
            "container_digest": image_digest,
        },
        "run": {
            "started_at": started,
            "completed_at": completed,
            "status": status,
            "timeout_seconds": timeout_seconds,
            "network_mode": "bridge",
        },
        "coverage": coverage,
        "observations": observations,
        "raw_output_sha256": output_hash,
        "correlation": {
            "source_finding_id": source_finding_id,
            "evidence_for": [],
            "evidence_against": [],
            "unresolved": [
                "TLS endpoint observations are not by themselves correlated to the source finding."
            ],
        },
        "assessment": {
            "security_applicability": "unknown",
            "validation_state": "unresolved",
            "rationale": "The endpoint facts are separate evidence and do not change the source finding.",
        },
        "authority": {"canonical_finding_modified": False},
        "limitations": [
            "The producer checks TLS protocol support only.",
            "No exploit, credential, application request, or target mutation is performed.",
            "A partial or unavailable run provides no negative security conclusion.",
        ],
    }
    return validate_active_validation_artifact(artifact)


def validate_active_validation_artifact(value: object) -> dict[str, Any]:
    """Validate the stable artifact envelope before evidence-graph import."""
    fields = {
        "schema_version",
        "source_report_hash",
        "source_finding_id",
        "source_finding_fingerprint",
        "source_finding_hash",
        "target_scope",
        "authorization",
        "producer",
        "run",
        "coverage",
        "observations",
        "raw_output_sha256",
        "correlation",
        "assessment",
        "authority",
        "limitations",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("Active validation artifact fields are invalid")
    if value["schema_version"] != ACTIVE_VALIDATION_SCHEMA:
        raise ValueError("Active validation artifact schema is unsupported")
    for field in ("source_report_hash", "source_finding_hash"):
        if not isinstance(value[field], str) or not re.fullmatch(r"[0-9a-f]{64}", value[field]):
            raise ValueError(f"Active validation {field} is invalid")
    if any(
        not isinstance(value[field], str)
        or not 1 <= len(value[field]) <= 256
        or any(ord(character) < 32 for character in value[field])
        for field in ("source_finding_id", "source_finding_fingerprint")
    ):
        raise ValueError("Active validation finding binding is invalid")
    scope = value["target_scope"]
    if not isinstance(scope, dict) or set(scope) != {"kind", "canonical_target", "sha256"}:
        raise ValueError("Active validation scope fields are invalid")
    if not all(isinstance(scope[field], str) for field in ("kind", "canonical_target", "sha256")):
        raise ValueError("Active validation scope fields must be strings")
    scope_object = TargetScope(
        kind=scope["kind"], canonical_target=scope["canonical_target"], digest=scope["sha256"]
    )
    if (
        scope_object.kind != "url-origin"
        or TargetScope.from_url(scope_object.canonical_target) != scope_object
    ):
        raise ValueError("Active validation scope is not a canonical HTTPS origin")
    authorization = value["authorization"]
    if not isinstance(authorization, dict) or set(authorization) != {
        "id",
        "operations",
        "expires_at",
    }:
        raise ValueError("Active validation authorization fields are invalid")
    if (
        not isinstance(authorization["id"], str)
        or not _AUTHORIZATION_ID.fullmatch(authorization["id"])
        or authorization["operations"] != list(_AUTHORIZED_OPERATIONS)
    ):
        raise ValueError("Active validation authorization is invalid")
    authorization_expiry = _timestamp(authorization["expires_at"], field="authorization expiry")
    run = value["run"]
    if not isinstance(run, dict) or set(run) != {
        "started_at",
        "completed_at",
        "status",
        "timeout_seconds",
        "network_mode",
    }:
        raise ValueError("Active validation run fields are invalid")
    if not isinstance(run["status"], str) or run["status"] not in {
        "completed",
        "partial",
        "unavailable",
        "failed",
        "timeout",
        "blocked",
    }:
        raise ValueError("Active validation run status is invalid")
    if run["network_mode"] != "bridge":
        raise ValueError("Active validation network mode is invalid")
    started_at = _timestamp(run["started_at"], field="started_at")
    completed_at = _timestamp(run["completed_at"], field="completed_at")
    if completed_at < started_at:
        raise ValueError("Active validation completion precedes its start")
    if authorization_expiry <= started_at:
        raise ValueError("Authorization was expired when active validation started")
    if type(run["timeout_seconds"]) is not int or not 1 <= run["timeout_seconds"] <= 600:
        raise ValueError("Active validation timeout is invalid")
    producer = value["producer"]
    if not isinstance(producer, dict) or set(producer) != {
        "id",
        "version",
        "execution_mode",
        "container_image",
        "container_digest",
    }:
        raise ValueError("Active validation producer fields are invalid")
    if producer["id"] != "sslyze" or producer["execution_mode"] != "docker":
        raise ValueError("Active validation producer identity is invalid")
    if producer["version"] != SSLYZE_VERSION:
        raise ValueError("Active validation producer version is unsupported")
    digest = _pinned_image_digest(producer["container_image"])
    if producer["container_digest"] != digest:
        raise ValueError("Active validation container digest is inconsistent")
    if not isinstance(value["observations"], list) or len(value["observations"]) > 4:
        raise ValueError("Active validation observations are invalid")
    if not isinstance(value["coverage"], list) or len(value["coverage"]) > 4:
        raise ValueError("Active validation coverage is invalid")
    allowed_protocols = {label for _, label in _PROTOCOLS}
    if any(
        not isinstance(item, str) or item not in allowed_protocols for item in value["coverage"]
    ):
        raise ValueError("Active validation coverage contains an unknown protocol")
    protocols: set[str] = set()
    for observation in value["observations"]:
        if not isinstance(observation, dict) or set(observation) != {
            "kind",
            "protocol",
            "supported",
            "status",
        }:
            raise ValueError("Active validation observation fields are invalid")
        if (
            observation["kind"] != "tls.protocol.support"
            or not isinstance(observation["protocol"], str)
            or observation["protocol"] not in allowed_protocols
            or type(observation["supported"]) is not bool
            or observation["status"] != "observed"
            or observation["protocol"] in protocols
        ):
            raise ValueError("Active validation observation is invalid")
        protocols.add(observation["protocol"])
    if protocols != set(value["coverage"]):
        raise ValueError("Active validation coverage does not match observations")
    output_digest = value["raw_output_sha256"]
    if output_digest is not None and (
        not isinstance(output_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", output_digest)
    ):
        raise ValueError("Active validation raw output digest is invalid")
    if run["status"] in {"completed", "partial"} and output_digest is None:
        raise ValueError("Observed active validation requires a source output digest")
    if run["status"] == "completed" and protocols != allowed_protocols:
        raise ValueError("Completed active validation requires complete TLS protocol coverage")
    if run["status"] not in {"completed", "partial"} and (
        protocols or value["coverage"] or output_digest is not None
    ):
        raise ValueError("Unsuccessful active validation cannot contain observations")
    if value["authority"] != {"canonical_finding_modified": False}:
        raise ValueError("Active validation authority declaration is invalid")
    correlation = value["correlation"]
    if not isinstance(correlation, dict) or set(correlation) != {
        "source_finding_id",
        "evidence_for",
        "evidence_against",
        "unresolved",
    }:
        raise ValueError("Active validation correlation fields are invalid")
    if correlation["source_finding_id"] != value["source_finding_id"]:
        raise ValueError("Active validation correlation finding does not match")
    for field in ("evidence_for", "evidence_against", "unresolved"):
        items = correlation[field]
        if (
            not isinstance(items, list)
            or len(items) > 32
            or not all(
                isinstance(item, str)
                and 1 <= len(item) <= 512
                and not any(ord(c) < 32 for c in item)
                for item in items
            )
        ):
            raise ValueError("Active validation correlation list is invalid")
    if not correlation["unresolved"]:
        raise ValueError("Active validation correlation must preserve unresolved state")
    assessment = value["assessment"]
    if not isinstance(assessment, dict) or set(assessment) != {
        "security_applicability",
        "validation_state",
        "rationale",
    }:
        raise ValueError("Active validation assessment fields are invalid")
    if (
        assessment["security_applicability"] != "unknown"
        or assessment["validation_state"] != "unresolved"
        or not isinstance(assessment["rationale"], str)
        or not 1 <= len(assessment["rationale"]) <= 512
    ):
        raise ValueError("Active validation assessment must remain unresolved")
    limitations = value["limitations"]
    if (
        not isinstance(limitations, list)
        or not 1 <= len(limitations) <= 16
        or not all(
            isinstance(item, str) and 1 <= len(item) <= 512 and not any(ord(c) < 32 for c in item)
            for item in limitations
        )
    ):
        raise ValueError("Active validation limitations are invalid")
    return value


def sslyze_adapter_handler(
    invocation: AdapterInvocation, manifest: AdapterManifest
) -> AdapterResult:
    """Run the locally available, digest-pinned container through the safe process gate."""
    if invocation.target_scope is None:
        raise PermissionError("An explicit TLS target scope is required")
    image_value = invocation.adapter_settings.get("image")
    if not isinstance(image_value, str):
        raise ValueError("A digest-pinned SSLyze image is required")
    _pinned_image_digest(image_value)
    limits = ResourceLimits(
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        stdout_limit_bytes=MAX_SSLYZE_OUTPUT_BYTES,
        stderr_limit_bytes=64 * 1024,
    )
    inspect = run_safe_process(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image_value],
        invocation=invocation,
        manifest=manifest,
        limits=limits,
    )
    if inspect.returncode != 0:
        return AdapterResult(
            AnalyzerStatus(
                "sslyze",
                "unavailable",
                detail="The pinned SSLyze image or local Docker daemon is unavailable; no pull was attempted.",
            )
        )
    completed = run_safe_process(
        build_sslyze_command(invocation.target_scope, image_value),
        invocation=invocation,
        manifest=manifest,
        limits=limits,
    )
    if completed.returncode != 0:
        return AdapterResult(
            AnalyzerStatus("sslyze", "failed", detail="SSLyze returned a nonzero exit status.")
        )
    normalized = parse_sslyze_output(completed.stdout, invocation.target_scope)
    observations = normalized["observations"]
    if not isinstance(observations, list):
        raise ValueError("SSLyze normalized observations are invalid")
    output_dir = invocation.output_dir
    if not output_dir.is_dir() or output_dir.is_symlink():
        raise ValueError("Active validation output directory must be an existing private directory")
    destination = output_dir / "sslyze-normalized.json"
    with destination.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(normalized, sort_keys=True, indent=2) + "\n")
    status: Literal["completed", "partial"] = (
        "completed" if normalized["status"] == "completed" else "partial"
    )
    return AdapterResult(
        AnalyzerStatus(
            "sslyze",
            status,
            version=SSLYZE_VERSION,
            detail=f"Normalized {len(observations)} TLS protocol observations.",
        )
    )


def execute_sslyze(
    *,
    scope: TargetScope,
    authorization: ExecutionAuthorization,
    image: str,
    output_dir: Path,
) -> tuple[str, str, str, dict[str, object] | None]:
    """Execute the registered adapter under the exact target-scoped policy."""
    from .scanner_contracts import default_scanner_registry

    _pinned_image_digest(image)
    started_at = _isoformat(datetime.now(timezone.utc))
    if resolve_analyzer_executable("docker") is None:
        return "unavailable", started_at, _isoformat(datetime.now(timezone.utc)), None
    policy = ExecutionPolicy.for_profile(
        "active-validation",
        authorization=authorization,
        granted_operations=("subprocess", *_AUTHORIZED_OPERATIONS),
        network_access="allow",
        resource_class="standard",
        resource_limits=ResourceLimits(
            timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
            stdout_limit_bytes=MAX_SSLYZE_OUTPUT_BYTES,
            stderr_limit_bytes=64 * 1024,
        ),
    )
    registry = default_scanner_registry(include_active=True)
    invocation = AdapterInvocation(
        target=Path.cwd(),
        output_dir=output_dir,
        target_type="tls_endpoint",
        target_identity=scope.identity,
        target_scope=scope,
        policy=policy,
        adapter_settings={"image": image},
    )
    execution = registry.execute("sslyze", invocation, discover_executable=False)
    finished_at = execution.finished_at
    normalized: dict[str, object] | None = None
    if execution.normalized_result is not None:
        analyzer_status = execution.normalized_result.status
        if analyzer_status.status in {"completed", "partial"}:
            result_path = output_dir / "sslyze-normalized.json"
            if result_path.is_file() and not result_path.is_symlink():
                decoded, _ = _decode_json(
                    result_path.read_bytes(), limit=64 * 1024, name="normalized SSLyze result"
                )
                if isinstance(decoded, dict):
                    normalized = decoded
        if analyzer_status.status == "unavailable":
            final_status = "unavailable"
        elif analyzer_status.status == "timeout":
            final_status = "timeout"
        elif analyzer_status.status == "blocked":
            final_status = "blocked"
        elif analyzer_status.status == "partial":
            final_status = "partial"
        elif analyzer_status.status == "completed":
            final_status = "completed"
        else:
            final_status = "failed"
    else:
        final_status = {
            "success": "completed",
            "partial": "partial",
            "unavailable": "unavailable",
            "unsupported": "unavailable",
            "timeout": "timeout",
            "skipped": "blocked",
            "policy_blocked": "blocked",
            "cancelled": "blocked",
            "backend_error": "failed",
            "parse_error": "failed",
        }.get(execution.status.value, "failed")
    if final_status == "completed" and normalized is None:
        final_status = "failed"
    return final_status, execution.started_at or started_at, finished_at, normalized


def execute_active_validation(
    *,
    source_report: bytes,
    source_finding_id: str,
    scope: TargetScope,
    authorization: ExecutionAuthorization,
    image: str,
) -> dict[str, object]:
    """Run SSLyze and create a sidecar artifact; the source finding stays immutable."""
    report, _ = _decode_json(source_report, limit=MAX_SOURCE_REPORT_BYTES, name="source report")
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("Source report does not contain a findings list")
    finding_matches = [
        item
        for item in report["findings"]
        if isinstance(item, dict)
        and (item.get("id") == source_finding_id or item.get("fingerprint") == source_finding_id)
    ]
    if len(finding_matches) != 1:
        raise ValueError("Source finding id must match exactly one report finding")
    with tempfile.TemporaryDirectory(prefix="vigil-fuse-active-") as scratch:
        status, started_at, finished_at, normalized = execute_sslyze(
            scope=scope,
            authorization=authorization,
            image=image,
            output_dir=Path(scratch),
        )
    return build_active_validation_artifact(
        source_report=source_report,
        source_finding_id=source_finding_id,
        scope=scope,
        authorization=authorization,
        image=image,
        started_at=started_at,
        completed_at=finished_at,
        status=status,
        normalized_result=normalized,
    )


__all__ = [
    "ACTIVE_VALIDATION_SCHEMA",
    "AUTHORIZATION_SCHEMA",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_AUTHORIZATION_BYTES",
    "MAX_SOURCE_REPORT_BYTES",
    "SSLYZE_VERSION",
    "SSLYZE_IMAGE_DIGEST",
    "active_validation_plan",
    "build_active_validation_artifact",
    "build_sslyze_command",
    "create_authorization_document",
    "decode_authorization_document",
    "execute_active_validation",
    "parse_authorization_document",
    "parse_sslyze_output",
    "source_finding_binding",
    "sslyze_adapter_handler",
    "validate_active_validation_artifact",
]
