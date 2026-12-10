from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .analyzer_runtime import (
    MAX_ANALYZER_OUTPUT_BYTES,
    AdapterResult,
    AnalyzerOutputLimitError,
    _run,
    _tool_version,
    analyzer_sandbox_active,
    analyzer_unavailable_detail,
    resolve_analyzer_executable,
)
from .model import (
    AnalysisArtifact,
    AnalyzerStatus,
    DependencyComponent,
    Finding,
    Severity,
    SoftwareComponent,
)
from .path_safety import assert_no_path_aliases, safe_write_bytes

_MAX_RESULTS = 10_000
_MAX_PACKAGES = 10_000
_MAX_FINDINGS = 10_000
_PACKAGE = re.compile(r"[A-Za-z0-9@._/+:-]{1,256}\Z")
_VERSION = re.compile(r"[A-Za-z0-9._+~:-]{1,256}\Z")
_ADVISORY = re.compile(r"[A-Z0-9][A-Z0-9._:-]{0,199}\Z")
_SEVERITY: dict[str, Severity] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "unknown",
}
_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "Python",
    "python": "Python",
    "gomod": "Go",
    "golang": "Go",
    "maven": "Maven",
    "java": "Maven",
    "nuget": "NuGet",
    "composer": "Composer",
    "gem": "Bundler",
    "cargo": "Cargo",
}
_BIDI = {"\u061c", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e"}


@dataclass(frozen=True)
class TrivyScaReport:
    findings: tuple[Finding, ...]
    components: tuple[SoftwareComponent, ...]
    inventory_complete: bool
    advisory_complete: bool


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _valid_text(value: object, pattern: re.Pattern[str], *, maximum: int = 256) -> str | None:
    if not isinstance(value, str) or len(value) > maximum or not pattern.fullmatch(value):
        return None
    return value


def _valid_purl(value: object) -> str | None:
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or not value.startswith("pkg:")
        or any(ord(char) <= 32 or ord(char) == 127 or char in _BIDI for char in value)
    ):
        return None
    return value


def _target_path(value: object, target: Path) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 4096
        or "\\" in value
        or ":" in value
        or any(ord(char) < 32 or ord(char) == 127 or char in _BIDI for char in value)
    ):
        raise ValueError("invalid Trivy filesystem result path")
    prefix = "/fuse/input/"
    if value.startswith(prefix):
        value = value[len(prefix) :]
    if value.startswith("/"):
        raise ValueError("absolute Trivy filesystem result path")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("unsafe Trivy filesystem result path")
    root = target.resolve()
    try:
        assert_no_path_aliases(target.joinpath(*parts), allow_missing=True)
        resolved = target.joinpath(*parts).resolve().relative_to(root)
    except (OSError, RuntimeError, ValueError):
        raise ValueError("Trivy filesystem result path escaped the target") from None
    return resolved.as_posix()


def _component(package: object, package_type: object) -> SoftwareComponent | None:
    if not isinstance(package, dict):
        return None
    name = _valid_text(package.get("Name"), _PACKAGE)
    version = _valid_text(package.get("Version"), _VERSION)
    if name is None or version is None:
        return None
    identifier = package.get("Identifier")
    purl = _valid_purl(identifier.get("PURL")) if isinstance(identifier, dict) else None
    purl_type = purl[4:].split("/", 1)[0].split("@", 1)[0].casefold() if purl else ""
    type_name = package_type.casefold() if isinstance(package_type, str) else "unknown"
    relationship = package.get("Relationship")
    direct = True if relationship == "direct" else False if relationship == "indirect" else None
    return SoftwareComponent(
        name=name,
        version=version,
        ecosystem=_ECOSYSTEMS.get(purl_type, _ECOSYSTEMS.get(type_name, "unknown")),
        purl=purl,
        source="Trivy filesystem SCA report",
        direct_dependency=direct,
    )


def _reference(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 32 for c in value):
        return None
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return None
    return value


def _finding(value: object, *, input_sha256: str, path: str) -> Finding | None:
    if not isinstance(value, dict):
        return None
    advisory = _valid_text(value.get("VulnerabilityID"), _ADVISORY, maximum=200)
    package = _valid_text(value.get("PkgName"), _PACKAGE)
    version = _valid_text(value.get("InstalledVersion"), _VERSION)
    severity_text = value.get("Severity")
    if (
        advisory is None
        or package is None
        or version is None
        or not isinstance(severity_text, str)
        or severity_text.upper() not in _SEVERITY
    ):
        return None
    severity_key = severity_text.upper()
    identifier = value.get("PkgIdentifier")
    purl = _valid_purl(identifier.get("PURL")) if isinstance(identifier, dict) else None
    package_type = value.get("PkgType")
    purl_type = purl[4:].split("/", 1)[0].split("@", 1)[0].casefold() if purl else ""
    ecosystem = _ECOSYSTEMS.get(
        purl_type,
        _ECOSYSTEMS.get(package_type.casefold(), "unknown")
        if isinstance(package_type, str)
        else "unknown",
    )
    identity = "\0".join((input_sha256, path, advisory, package, version, purl or ""))
    fingerprint = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    fixed = _valid_text(value.get("FixedVersion"), re.compile(r"[A-Za-z0-9._+~,: -]{1,256}\Z"))
    references: list[str] = []
    primary = _reference(value.get("PrimaryURL"))
    if primary:
        references.append(primary)
    raw_references = value.get("References", [])
    if isinstance(raw_references, list):
        for item in raw_references:
            reference = _reference(item)
            if reference and reference not in references:
                references.append(reference)
            if len(references) >= 6:
                break
    remediation = f"Review advisory {advisory} and update {package} to a supported version."
    if fixed:
        remediation += f" Trivy reports a fixed version: {fixed}."
    return Finding(
        id=f"TRIVY-SCA:{fingerprint}",
        fingerprint=fingerprint,
        rule_id=f"TRIVY-SCA-{advisory}",
        rule_version="1",
        analyzer="trivy-sca",
        title=f"Dependency advisory {advisory} affects {package}",
        severity=_SEVERITY[severity_key],
        confidence="medium",
        category="dependency-vulnerability",
        file=path,
        start_line=None,
        end_line=None,
        evidence=f"Trivy reported {package}@{version} for {advisory}; source text omitted.",
        explanation=(
            "Trivy matched a package recorded in a recognized dependency manifest against its local "
            "advisory database. Build inclusion, deployment, and reachability are unknown; reachability "
            "is not established by this result."
        ),
        potential_impact="If affected code is included and reachable, the advisory may apply to the product.",
        remediation=remediation,
        references=tuple(references),
        applicability="unknown",
        validation_method="advisory-match",
        validation_status="not-validated",
        severity_basis="upstream-label",
        component=DependencyComponent(package, version, ecosystem, purl),
        engine_rule_id=advisory,
        external_severity=severity_key,
    )


def parse_trivy_sca_report(
    data: str,
    target: Path,
    *,
    input_sha256: str,
    version: str | None,
) -> TrivyScaReport:
    del version  # Version is recorded on the analyzer run, not copied into finding identity.
    if len(data.encode("utf-8")) > MAX_ANALYZER_OUTPUT_BYTES:
        raise ValueError("Trivy filesystem report exceeds byte limit")
    if not re.fullmatch(r"[a-f0-9]{64}", input_sha256):
        raise ValueError("Invalid scan input digest")
    document = json.loads(
        data,
        object_pairs_hook=_unique_object,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid number")),
    )
    if (
        not isinstance(document, dict)
        or type(document.get("SchemaVersion")) is not int
        or document.get("SchemaVersion") != 2
        or document.get("ArtifactType") != "filesystem"
    ):
        raise ValueError("Invalid Trivy filesystem SCA document")

    results_missing = "Results" not in document
    if results_missing:
        artifact_name = document.get("ArtifactName")
        metadata = document.get("Metadata")
        created_at = document.get("CreatedAt")
        if (
            not isinstance(artifact_name, str)
            or not artifact_name.strip()
            or len(artifact_name) > 4096
            or ("Metadata" in document and not isinstance(metadata, dict))
            or ("CreatedAt" in document and not isinstance(created_at, str))
        ):
            raise ValueError("Invalid Trivy filesystem SCA document")
        results: list[Any] = []
    else:
        raw_results = document.get("Results")
        if not isinstance(raw_results, list):
            raise ValueError("Invalid Trivy filesystem SCA document")
        results = raw_results
    if len(results) > _MAX_RESULTS:
        raise ValueError("Invalid Trivy filesystem SCA document")

    inventory_complete = bool(results)
    advisory_complete = results_missing or bool(results)
    packages_seen = 0
    findings_seen = 0
    components: dict[tuple[str, str, str, str], SoftwareComponent] = {}
    findings: dict[str, Finding] = {}
    for result in results:
        if not isinstance(result, dict):
            inventory_complete = False
            advisory_complete = False
            continue
        path = _target_path(result.get("Target"), target)
        package_type = result.get("Type")
        packages = result.get("Packages")
        if not isinstance(packages, list):
            inventory_complete = False
        else:
            for package in packages:
                packages_seen += 1
                if packages_seen > _MAX_PACKAGES:
                    inventory_complete = False
                    break
                component = _component(package, package_type)
                if component is None:
                    inventory_complete = False
                    continue
                if isinstance(package, dict):
                    identifier = package.get("Identifier")
                    raw_purl = identifier.get("PURL") if isinstance(identifier, dict) else None
                    if raw_purl is not None and component.purl is None:
                        inventory_complete = False
                key = (
                    component.ecosystem.casefold(),
                    component.name.casefold(),
                    component.version.casefold(),
                    (component.purl or "").casefold(),
                )
                components.setdefault(key, component)

        vulnerabilities = result.get("Vulnerabilities", [])
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            advisory_complete = False
            continue
        for vulnerability in vulnerabilities:
            findings_seen += 1
            if findings_seen > _MAX_FINDINGS:
                advisory_complete = False
                break
            finding = _finding(vulnerability, input_sha256=input_sha256, path=path)
            if finding is None:
                advisory_complete = False
                continue
            findings.setdefault(finding.fingerprint, finding)

    if packages_seen == 0:
        inventory_complete = False
    return TrivyScaReport(
        findings=tuple(sorted(findings.values(), key=lambda item: (item.id, item.file))),
        components=tuple(components[key] for key in sorted(components)),
        inventory_complete=inventory_complete,
        advisory_complete=advisory_complete,
    )


def _adapter_result(
    status: str,
    detail: str,
    *,
    version: str | None,
    include_inventory: bool,
    include_advisories: bool,
    report: TrivyScaReport | None = None,
    artifact: AnalysisArtifact | None = None,
    configuration_sha256: str | None = None,
) -> AdapterResult:
    statuses: list[AnalyzerStatus] = []
    if include_inventory:
        inventory_status = (
            status
            if status not in {"completed", "partial"}
            else "completed"
            if report is not None and report.inventory_complete
            else "partial"
        )
        statuses.append(
            AnalyzerStatus(
                "trivy-sca-inventory",
                inventory_status,  # type: ignore[arg-type]
                version=version,
                detail=(
                    f"{detail} Some package inventory records were missing or invalid."
                    if report is not None and not report.inventory_complete
                    else detail
                ),
                configuration_sha256=configuration_sha256,
            )
        )
    if include_advisories:
        advisory_status = status if status not in {"completed", "partial"} else "partial"
        statuses.append(
            AnalyzerStatus(
                "trivy-sca-advisory",
                advisory_status,  # type: ignore[arg-type]
                version=version,
                detail=(
                    f"{detail} Some advisory records were missing or invalid."
                    if report is not None and not report.advisory_complete
                    else f"{detail} Trivy database freshness is not independently verified."
                    if status in {"completed", "partial"}
                    else detail
                ),
                findings=len(report.findings) if report is not None and include_advisories else 0,
                configuration_sha256=configuration_sha256,
            )
        )
    if not statuses:
        statuses.append(
            AnalyzerStatus(
                "trivy-sca-inventory", "unsupported", detail="No SCA capability was selected."
            )
        )
    return AdapterResult(
        status=statuses[0],
        capability_statuses=tuple(statuses[1:]),
        findings=report.findings if report is not None and include_advisories else (),
        artifacts=(artifact,) if artifact is not None else (),
        software_components=(report.components if report is not None and include_inventory else ()),
        component_inventory_complete=(
            report.inventory_complete if report is not None and include_inventory else False
        ),
    )


def run_trivy_sca(
    target: Path,
    *,
    cache_dir: Path,
    output_dir: Path,
    input_sha256: str,
    include_inventory: bool = True,
    include_advisories: bool = True,
) -> AdapterResult:
    """Run offline Trivy filesystem SCA with an explicit read-only local database cache."""
    if not analyzer_sandbox_active():
        return _adapter_result(
            "skipped",
            "Filesystem SCA requires the no-network Docker analyzer sandbox.",
            version=None,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
        )
    if not target.is_dir():
        return _adapter_result(
            "unsupported",
            "A project directory is required for filesystem SCA.",
            version=None,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
        )
    try:
        target = target.resolve(strict=True)
        cache_dir = cache_dir.expanduser().resolve(strict=True)
        assert_no_path_aliases(target)
        assert_no_path_aliases(cache_dir)
        if not cache_dir.is_dir():
            raise ValueError("Trivy cache must be a directory")
        if target == cache_dir or target in cache_dir.parents or cache_dir in target.parents:
            raise ValueError("Trivy cache and scan target must not overlap")
    except (OSError, RuntimeError, ValueError):
        return _adapter_result(
            "failed",
            "The scan target or local Trivy cache directory is unsafe or unavailable.",
            version=None,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
        )
    executable = resolve_analyzer_executable("trivy", target=target)
    if executable is None:
        return _adapter_result(
            "unavailable",
            analyzer_unavailable_detail(
                "trivy", "Configure a local digest-pinned Trivy sandbox image."
            ),
            version=None,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
        )
    version = _tool_version(executable)
    options = (
        "fs",
        "--scanners=vuln",
        "--list-all-pkgs",
        "--format=json",
        "--no-progress",
        "--config=",
        "--ignorefile=",
        "--cache-dir",
        str(cache_dir),
        "--offline-scan",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-vex-repo-update",
        "--skip-version-check",
        "--disable-telemetry",
    )
    configuration_material = "\0".join(
        "<explicit-local-cache>" if item == str(cache_dir) else item for item in options[:-2]
    )
    configuration_sha256 = hashlib.sha256(configuration_material.encode("utf-8")).hexdigest()
    command = [executable, *options, str(target)]
    try:
        completed = _run(
            command,
            timeout=180,
            output_limit_bytes=MAX_ANALYZER_OUTPUT_BYTES,
            readonly_mounts=(cache_dir,),
        )
    except subprocess.TimeoutExpired:
        return _adapter_result(
            "timeout",
            "Trivy filesystem SCA exceeded its 180 second limit.",
            version=version,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
            configuration_sha256=configuration_sha256,
        )
    except (OSError, AnalyzerOutputLimitError, ValueError):
        return _adapter_result(
            "failed",
            "Trivy filesystem SCA could not complete within the sandbox limits.",
            version=version,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
            configuration_sha256=configuration_sha256,
        )
    if completed.returncode != 0:
        return _adapter_result(
            "failed",
            f"Trivy filesystem SCA exited {completed.returncode}; diagnostics omitted.",
            version=version,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
            configuration_sha256=configuration_sha256,
        )
    try:
        parsed = parse_trivy_sca_report(
            completed.stdout,
            target,
            input_sha256=input_sha256,
            version=version,
        )
    except (TypeError, ValueError, RecursionError):
        return _adapter_result(
            "failed",
            "Trivy emitted an invalid, unsafe, or over-limit filesystem SCA report.",
            version=version,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
            configuration_sha256=configuration_sha256,
        )

    raw = completed.stdout.encode("utf-8")
    try:
        artifact_path = safe_write_bytes(output_dir / "trivy-sca.json", raw)
    except (OSError, ValueError):
        return _adapter_result(
            "failed",
            "The validated Trivy report could not be stored safely.",
            version=version,
            include_inventory=include_inventory,
            include_advisories=include_advisories,
            configuration_sha256=configuration_sha256,
        )
    artifact = AnalysisArtifact(
        path=artifact_path.name,
        media_type="application/json",
        sha256=hashlib.sha256(raw).hexdigest(),
    )
    detail = (
        f"Offline filesystem SCA recorded {len(parsed.components)} package(s) and "
        f"{len(parsed.findings)} advisory match(es). Manifest/build inclusion and runtime reachability remain unknown."
    )
    return _adapter_result(
        "partial",
        detail,
        version=version,
        include_inventory=include_inventory,
        include_advisories=include_advisories,
        report=parsed,
        artifact=artifact,
        configuration_sha256=configuration_sha256,
    )
