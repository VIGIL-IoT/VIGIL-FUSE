from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Literal

from .analyzer_runtime import (
    MAX_SBOM_BYTES,
    AdapterResult,
    AnalyzerOutputLimitError,
    _artifact,
    _artifact_destination,
    _output_exclude_pattern,
    _run,
    _tool_version,
    analyzer_sandbox_active,
    analyzer_unavailable_detail,
    resolve_analyzer_executable,
)
from .model import AnalyzerStatus, Finding, SoftwareComponent
from .path_safety import (
    assert_no_path_aliases,
    ensure_safe_directory,
    safe_write_bytes,
    safe_write_text,
)
from .product_context import dependency_component


def generate_sbom(target: Path, output_dir: Path, *, timeout_seconds: int = 180) -> AdapterResult:
    """Generate a local CycloneDX inventory with Syft; never resolve image names."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
        return AdapterResult(
            AnalyzerStatus(
                "syft", "failed", detail="Syft timeout must be between 1 and 3600 seconds."
            )
        )
    executable = resolve_analyzer_executable("syft", target=target)
    if executable is None:
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "unavailable",
                detail=analyzer_unavailable_detail(
                    "syft", "Install Syft and rerun with --sbom or --vulnerabilities."
                ),
            )
        )

    version = _tool_version(executable)
    output_dir = ensure_safe_directory(output_dir)
    try:
        sbom_path = _artifact_destination(output_dir, "components.cdx.json")
    except OSError as error:
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "failed",
                version=version,
                detail=f"Syft output path could not be prepared ({type(error).__name__}).",
            )
        )
    source = f"{'dir' if target.is_dir() else 'file'}:{target.resolve()}"
    command = [executable, "scan", source]
    exclude_pattern = _output_exclude_pattern(target, output_dir)
    if exclude_pattern:
        command.extend(["--exclude", f"./{exclude_pattern}"])
    command.extend(["--output", "cyclonedx-json"])
    try:
        completed = _run(command, timeout=timeout_seconds, output_limit_bytes=MAX_SBOM_BYTES)
    except subprocess.TimeoutExpired:
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "timeout",
                version=version,
                detail=f"Syft exceeded its {timeout_seconds}-second wall-time limit.",
            )
        )
    except OSError as error:
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "failed",
                version=version,
                detail=f"Could not start Syft ({type(error).__name__}).",
            )
        )
    except AnalyzerOutputLimitError:
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "failed",
                version=version,
                detail="Syft output and diagnostics exceeded the combined 50 MiB limit.",
            )
        )

    if completed.returncode == 0 and completed.stdout:
        if len(completed.stdout.encode("utf-8")) > MAX_SBOM_BYTES:
            return AdapterResult(
                AnalyzerStatus(
                    "syft",
                    "failed",
                    version=version,
                    detail="Generated SBOM exceeded 50 MiB limit.",
                )
            )
        try:
            safe_write_text(sbom_path, completed.stdout)
        except OSError as error:
            detail = (
                "Generated Syft inventory could not be stored because the output is hard-linked."
                if error.errno == errno.EMLINK
                else f"Generated Syft inventory could not be stored ({type(error).__name__})."
            )
            return AdapterResult(
                AnalyzerStatus(
                    "syft",
                    "failed",
                    version=version,
                    detail=detail,
                )
            )

    if completed.returncode != 0 or not sbom_path.is_file():
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "failed",
                version=version,
                detail=f"Syft could not create the requested CycloneDX inventory (exit {completed.returncode}). Diagnostics were omitted from the report.",
            )
        )
    if sbom_path.stat().st_size > MAX_SBOM_BYTES:
        return AdapterResult(
            AnalyzerStatus(
                "syft", "failed", version=version, detail="Generated SBOM exceeded 50 MiB limit."
            )
        )
    try:
        artifact = _artifact(sbom_path, "application/vnd.cyclonedx+json", output_dir)
        document = json.loads(
            sbom_path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object
        )
    except (OSError, ValueError, TypeError):
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "failed",
                version=version,
                detail="Syft did not emit readable CycloneDX JSON.",
            )
        )
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "failed",
                version=version,
                detail="Syft output was not a CycloneDX document.",
            )
        )
    components = _software_components(document)
    component_count = len(components[0])
    inventory_complete = components[1]
    component_status: Literal["completed", "partial"] = (
        "completed" if inventory_complete else "partial"
    )
    return AdapterResult(
        AnalyzerStatus(
            "syft",
            component_status,
            version=version,
            detail=(
                f"Generated CycloneDX component inventory ({component_count} components)."
                if inventory_complete
                else f"Generated a bounded CycloneDX component inventory ({component_count} components); additional entries were omitted."
            ),
        ),
        artifacts=(artifact,),
        software_components=components[0],
        component_inventory_complete=inventory_complete,
    )


_MAX_SOFTWARE_COMPONENTS = 10_000
_MAX_COMPONENT_TEXT = 2_048
_PURL_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "Python",
    "golang": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "composer": "Composer",
    "gem": "Bundler",
    "cargo": "Cargo",
    "pub": "Dart",
    "hex": "Hex",
    "cran": "R",
    "conan": "Conan",
}


def _software_components(
    document: dict[str, Any], *, source: str = "CycloneDX SBOM"
) -> tuple[tuple[SoftwareComponent, ...], bool]:
    """Extract a bounded, non-executable package inventory from CycloneDX data."""
    roots = document.get("components")
    if not isinstance(roots, list):
        return (), "components" not in document
    pending: list[tuple[object, int]] = [(item, 0) for item in roots[:_MAX_SOFTWARE_COMPONENTS]]
    found: dict[tuple[str, str, str], SoftwareComponent] = {}
    complete = len(roots) <= _MAX_SOFTWARE_COMPONENTS
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if not isinstance(item, dict):
            complete = False
            continue
        if depth > 16:
            complete = False
            continue
        nested = item.get("components", [])
        if isinstance(nested, list):
            remaining = max(0, _MAX_SOFTWARE_COMPONENTS - visited - len(pending))
            pending.extend((child, depth + 1) for child in nested[:remaining])
            if len(nested) > remaining:
                complete = False
        elif "components" in item:
            complete = False
        name = item.get("name")
        version = item.get("version")
        if not isinstance(name, str) or not name.strip() or any(ord(char) < 32 for char in name):
            complete = False
            continue
        name = name.strip()
        if len(name) > _MAX_COMPONENT_TEXT:
            complete = False
            continue
        if version is not None and not isinstance(version, str):
            complete = False
            continue
        version = version.strip() if version else "unknown"
        if len(version) > _MAX_COMPONENT_TEXT or any(ord(char) < 32 for char in version):
            complete = False
            continue
        purl = item.get("purl")
        if (
            not isinstance(purl, str)
            or len(purl) > _MAX_COMPONENT_TEXT
            or not purl.startswith("pkg:")
            or any(ord(char) < 32 for char in purl)
        ):
            purl = None
        ecosystem = _ecosystem_for_purl(purl)
        key = (ecosystem.casefold(), name.casefold(), version.casefold())
        component = SoftwareComponent(
            name=name,
            version=version or "unknown",
            ecosystem=ecosystem,
            purl=purl,
            source=source,
        )
        previous = found.get(key)
        if previous is None or (component.purl or "") < (previous.purl or ""):
            found[key] = component
        if visited >= _MAX_SOFTWARE_COMPONENTS and pending:
            complete = False
            break
    ordered = tuple(found[key] for key in sorted(found)[:_MAX_SOFTWARE_COMPONENTS])
    return ordered, complete


def _ecosystem_for_purl(purl: str | None) -> str:
    if not purl:
        return "unknown"
    purl_type = purl[4:].split("/", 1)[0].split("@", 1)[0].casefold()
    return _PURL_ECOSYSTEMS.get(purl_type, "unknown")


def _spdx_package_purl(package: dict[str, Any]) -> tuple[str | None, bool]:
    references = package.get("externalRefs", [])
    if not isinstance(references, list):
        return None, False
    complete = len(references) <= 1000
    for reference in references[:1000]:
        if not isinstance(reference, dict):
            complete = False
            continue
        reference_type = reference.get("referenceType")
        if not isinstance(reference_type, str) or reference_type.casefold() != "purl":
            continue
        locator = reference.get("referenceLocator")
        if (
            isinstance(locator, str)
            and len(locator) <= _MAX_COMPONENT_TEXT
            and locator.startswith("pkg:")
            and not any(ord(char) < 32 for char in locator)
        ):
            return locator, complete
        complete = False
    return None, complete


def _spdx_software_components(
    document: dict[str, Any],
) -> tuple[tuple[SoftwareComponent, ...], bool]:
    packages = document.get("packages")
    if not isinstance(packages, list):
        return (), False
    complete = len(packages) <= _MAX_SOFTWARE_COMPONENTS
    found: dict[tuple[str, str, str], SoftwareComponent] = {}
    for package in packages[:_MAX_SOFTWARE_COMPONENTS]:
        if not isinstance(package, dict):
            complete = False
            continue
        name = package.get("name")
        version = package.get("versionInfo")
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > _MAX_COMPONENT_TEXT
            or any(ord(char) < 32 for char in name)
        ):
            complete = False
            continue
        if version is not None and (
            not isinstance(version, str)
            or len(version) > _MAX_COMPONENT_TEXT
            or any(ord(char) < 32 for char in version)
        ):
            complete = False
            continue
        purl, references_complete = _spdx_package_purl(package)
        complete = complete and references_complete
        version = version.strip() if version and version.strip() else "unknown"
        name = name.strip()
        ecosystem = _ecosystem_for_purl(purl)
        component = SoftwareComponent(
            name=name,
            version=version,
            ecosystem=ecosystem,
            purl=purl,
            source="supplied SPDX SBOM",
        )
        key = (ecosystem.casefold(), name.casefold(), version.casefold())
        previous = found.get(key)
        if previous is None or (component.purl or "") < (previous.purl or ""):
            found[key] = component
    ordered = tuple(found[key] for key in sorted(found))
    return ordered, complete


def _read_bounded_sbom(path: Path) -> str:
    with path.open("rb") as stream:
        raw = stream.read(MAX_SBOM_BYTES + 1)
    if len(raw) > MAX_SBOM_BYTES:
        raise ValueError("SBOM exceeded byte limit")
    return raw.decode("utf-8")


def read_sbom_components(path: Path) -> AdapterResult:
    """Read a supplied bounded CycloneDX file for reporting without running a tool."""
    try:
        assert_no_path_aliases(path)
        if path.stat().st_size > MAX_SBOM_BYTES:
            return AdapterResult(
                AnalyzerStatus(
                    "syft", "partial", detail="SBOM exceeded the 50 MiB inventory limit."
                ),
                component_inventory_complete=False,
            )
        document = json.loads(
            _read_bounded_sbom(path),
            object_pairs_hook=_unique_json_object,
        )
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "failed",
                detail="Supplied SBOM could not be parsed for its package inventory.",
            )
        )
    if not isinstance(document, dict):
        return AdapterResult(
            AnalyzerStatus(
                "syft", "unsupported", detail="Package inventory reporting requires a JSON SBOM."
            )
        )
    if document.get("bomFormat") == "CycloneDX":
        components, complete = _software_components(document, source="supplied CycloneDX SBOM")
    elif isinstance(document.get("spdxVersion"), str) and document["spdxVersion"].startswith(
        "SPDX-2."
    ):
        components, complete = _spdx_software_components(document)
    else:
        return AdapterResult(
            AnalyzerStatus(
                "syft",
                "unsupported",
                detail="Package inventory reporting supports CycloneDX JSON and SPDX 2.x JSON.",
            )
        )
    status: Literal["completed", "partial"] = "completed" if complete else "partial"
    return AdapterResult(
        AnalyzerStatus(
            "syft",
            status,
            detail=f"Read {len(components)} components from the supplied SBOM.",
        ),
        software_components=components,
        component_inventory_complete=complete,
    )


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _source_location(source_path: str, target: Path) -> str:
    source = Path(source_path)
    if not source.is_absolute():
        base = target if target.is_dir() else target.parent
        source = base / source
    try:
        return source.resolve().relative_to(target.resolve()).as_posix()
    except (OSError, ValueError):
        return source.name or source_path


def _severity(vulnerability: dict[str, Any]) -> str:
    return _severity_details(vulnerability)[0]


def _severity_label(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def _severity_details(
    vulnerability: dict[str, Any],
) -> tuple[str, str, float | None, str | None, str | None]:
    """Return severity label, basis, score, vector, and CVSS version."""
    database_specific = vulnerability.get("database_specific")
    advisory_label: str | None = None
    if isinstance(database_specific, dict):
        label = database_specific.get("severity")
        if isinstance(label, str):
            normalized = label.casefold()
            if normalized in {"critical", "high", "medium", "low"}:
                advisory_label = normalized

    severity_items = vulnerability.get("severity", [])
    if not isinstance(severity_items, list):
        severity_items = []
    score_value: float | None = None
    vector: str | None = None
    cvss_version: str | None = None
    basis = "unknown"
    for item in severity_items:
        if not isinstance(item, dict):
            continue
        severity_type = item.get("type")
        severity_type = severity_type if isinstance(severity_type, str) else ""
        if severity_type == "CVSS_V4":
            cvss_version = "4.0"
        elif severity_type == "CVSS_V3":
            cvss_version = "3.x"
        score = item.get("score")
        value: float | None
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            value = float(score)
        elif isinstance(score, str) and re.fullmatch(r"\d+(?:\.\d+)?", score.strip()):
            value = float(score)
        elif isinstance(score, str):
            vector = score.strip()
            value = _cvss_v3_score(vector)
            if vector.startswith("CVSS:"):
                cvss_version = vector.split("/", 1)[0].removeprefix("CVSS:")
            elif severity_type.endswith("_V4"):
                cvss_version = "4.0"
            elif severity_type.endswith("_V3"):
                cvss_version = "3.x"
        else:
            continue
        if value is not None and (not math.isfinite(value) or not 0 <= value <= 10):
            continue
        if value is None:
            if vector is not None:
                basis = "cvss-vector"
            continue
        score_value = value
        basis = "cvss-score"
        break

    if advisory_label is not None:
        return advisory_label, "upstream-label", score_value, vector, cvss_version
    if score_value is not None:
        return _severity_label(score_value), "cvss-score", score_value, vector, cvss_version
    if vector is not None:
        return "unknown", "cvss-vector", None, vector, cvss_version
    return "unknown", basis, None, None, cvss_version


def _cvss_v3_score(vector: str) -> float | None:
    """Calculate a CVSS v3.0/v3.1 base score from its standard vector string."""
    parts = vector.strip().split("/")
    if not parts or parts[0] not in {"CVSS:3.0", "CVSS:3.1"}:
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        metrics[key] = value
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(metrics):
        return None
    if metrics["S"] not in {"U", "C"}:
        return None

    attack_vector = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}.get(metrics["AV"])
    attack_complexity = {"L": 0.77, "H": 0.44}.get(metrics["AC"])
    user_interaction = {"N": 0.85, "R": 0.62}.get(metrics["UI"])
    impact_value = {"H": 0.56, "L": 0.22, "N": 0.0}
    confidentiality = impact_value.get(metrics["C"])
    integrity = impact_value.get(metrics["I"])
    availability = impact_value.get(metrics["A"])
    if (
        attack_vector is None
        or attack_complexity is None
        or user_interaction is None
        or confidentiality is None
        or integrity is None
        or availability is None
    ):
        return None

    scope_changed = metrics["S"] == "C"
    privileges = (
        {"N": 0.85, "L": 0.68, "H": 0.50} if scope_changed else {"N": 0.85, "L": 0.62, "H": 0.27}
    ).get(metrics["PR"])
    if privileges is None:
        return None

    impact_subscore = 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))
    if scope_changed:
        impact = 7.52 * (impact_subscore - 0.029) - 3.25 * (impact_subscore - 0.02) ** 15
    else:
        impact = 6.42 * impact_subscore
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * attack_vector * attack_complexity * privileges * user_interaction
    raw_score = min(impact + exploitability, 10.0)
    if scope_changed:
        raw_score = min(1.08 * (impact + exploitability), 10.0)
    return math.ceil(raw_score * 10 - 1e-8) / 10


def _canonical_id(ids: set[str]) -> str:
    return min(ids, key=lambda value: (not value.upper().startswith("CVE-"), value))


def osv_findings(
    document: dict[str, Any], target: Path, version: str | None
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, str, str]] = set()
    source_results = document.get("results", [])
    if not isinstance(source_results, list):
        return ()
    for result in source_results:
        if not isinstance(result, dict):
            continue
        source = result.get("source")
        source_path = source.get("path", "unknown") if isinstance(source, dict) else "unknown"
        location = _source_location(str(source_path), target)
        package_results = result.get("packages", [])
        if not isinstance(package_results, list):
            continue
        for package_result in package_results:
            if not isinstance(package_result, dict):
                continue
            package = package_result.get("package")
            if not isinstance(package, dict):
                continue
            name = str(package.get("name") or "unknown-package")
            package_version = str(package.get("version") or "unknown-version")
            ecosystem = str(package.get("ecosystem") or "unknown ecosystem")
            group_by_id: dict[str, set[str]] = {}
            groups = package_result.get("groups", [])
            if not isinstance(groups, list):
                groups = []
            for group in groups:
                if not isinstance(group, dict):
                    continue
                ids = group.get("ids", [])
                if not isinstance(ids, list):
                    continue
                group_ids = {str(item) for item in ids if item}
                for advisory_id in group_ids:
                    group_by_id[advisory_id] = group_ids

            vulnerabilities = package_result.get("vulnerabilities", [])
            if not isinstance(vulnerabilities, list):
                vulnerabilities = []
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    continue
                advisory_id = str(vulnerability.get("id") or "OSV-UNKNOWN")
                alias_items = vulnerability.get("aliases", [])
                aliases = (
                    {str(item) for item in alias_items if item}
                    if isinstance(alias_items, list)
                    else set()
                )
                ids = group_by_id.get(advisory_id, {advisory_id, *aliases})
                canonical = _canonical_id(ids)
                dedup_key = (canonical, name, package_version, location)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                summary = str(vulnerability.get("summary") or "").strip()
                severity, severity_basis, severity_score, severity_vector, severity_version = (
                    _severity_details(vulnerability)
                )
                title = f"Known vulnerable dependency: {name}@{package_version} ({canonical})"
                evidence = f"{ecosystem} package {name}@{package_version}; advisory {canonical}; source {location}"
                if not summary and severity == "unknown":
                    evidence += "; no advisory severity score was supplied"
                references = [f"https://osv.dev/vulnerability/{canonical}"]
                advisory_references = vulnerability.get("references", [])
                if not isinstance(advisory_references, list):
                    advisory_references = []
                for reference in advisory_references:
                    if isinstance(reference, dict) and isinstance(reference.get("url"), str):
                        url = reference["url"]
                        if url.startswith("https://") and url not in references:
                            references.append(url)
                fingerprint_source = "\0".join(
                    (canonical, ecosystem, name, package_version, location)
                )
                fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()
                short_summary = summary.replace("\n", " ")[:240]
                findings.append(
                    Finding(
                        id=f"OSV:{canonical}:{name}@{package_version}:{location}",
                        fingerprint=fingerprint,
                        rule_id=f"OSV-{canonical}",
                        rule_version=version or "unknown",
                        analyzer="osv-scanner",
                        title=title,
                        severity=severity,  # type: ignore[arg-type]
                        confidence="high",
                        category="dependency-vulnerability",
                        file=location,
                        start_line=None,
                        end_line=None,
                        evidence=evidence,
                        explanation=(
                            f"OSV-Scanner matched the identified {ecosystem} package and version "
                            f"to advisory {canonical}. This inventory match does not establish "
                            "that vulnerable code is reachable or active in the device."
                            + (f" Advisory summary: {short_summary}" if short_summary else "")
                        ),
                        potential_impact=(
                            "If the affected component is present in the deployed artifact and "
                            "the vulnerable behavior is reachable, it may expose the device or "
                            "service to the impact described by the advisory."
                        ),
                        remediation=(
                            "Review the linked advisory and update to a vendor-supported version "
                            "outside the affected range; rebuild the firmware and rescan its inventory."
                        ),
                        references=tuple(references),
                        applicability="unknown",
                        validation_method="advisory-match",
                        validation_status="not-validated",
                        severity_basis=severity_basis,  # type: ignore[arg-type]
                        severity_score=severity_score,
                        severity_vector=severity_vector,
                        severity_version=severity_version,
                        component=dependency_component(
                            name,
                            package_version,
                            ecosystem,
                            package.get("purl") or package_result.get("purl"),
                        ),
                    )
                )
    return tuple(findings)


def scan_vulnerabilities(
    target: Path,
    output_dir: Path,
    *,
    sbom_path: Path | None = None,
    offline: bool = False,
    no_network: bool = False,
) -> AdapterResult:
    executable = resolve_analyzer_executable("osv-scanner", target=target)
    if executable is None:
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner",
                "unavailable",
                detail=analyzer_unavailable_detail(
                    "osv-scanner", "Install OSV-Scanner and rerun with --vulnerabilities."
                ),
            )
        )

    version = _tool_version(executable)
    command = [executable]
    if no_network:
        command.append("--offline")
    elif offline:
        command.append("--offline-vulnerabilities")
    command.extend(["scan", "source", "--format", "json"])
    inventory_path = sbom_path
    if inventory_path is not None:
        command.extend(["-L", str(inventory_path.resolve())])
    elif target.is_dir():
        exclude_pattern = _output_exclude_pattern(target, output_dir) if output_dir else None
        if exclude_pattern:
            command.extend(["--x-exclude", f"g:{exclude_pattern}"])
        command.extend(["--recursive", str(target.resolve())])
    else:
        command.extend(["-L", str(target.resolve())])

    try:
        if analyzer_sandbox_active() and inventory_path is not None:
            with tempfile.TemporaryDirectory(prefix="vigil-fuse-osv-input-") as temporary:
                mount_directory = ensure_safe_directory(Path(temporary))
                mounted_input = _copy_bounded_osv_input(inventory_path, mount_directory)
                command[command.index("-L") + 1] = str(mounted_input)
                completed = _run(command, readonly_mounts=(mount_directory,))
        else:
            completed = _run(command)
    except subprocess.TimeoutExpired:
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner", "timeout", version=version, detail="Timed out after 180 seconds."
            )
        )
    except OSError as error:
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner",
                "failed",
                version=version,
                detail=f"Could not prepare the OSV input or start OSV-Scanner ({type(error).__name__}).",
            )
        )
    except ValueError as error:
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner",
                "failed",
                version=version,
                detail=f"Could not prepare the OSV input or start OSV-Scanner ({type(error).__name__}).",
            )
        )
    except AnalyzerOutputLimitError:
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner",
                "failed",
                version=version,
                detail="Analyzer output exceeded 10 MiB limit.",
            )
        )
    try:
        document = json.loads(completed.stdout)
        if not isinstance(document, dict) or not isinstance(document.get("results", []), list):
            raise ValueError("JSON does not contain an OSV results array")
    except (json.JSONDecodeError, ValueError):
        diagnostics = f"{completed.stdout}\n{completed.stderr}"
        if completed.returncode == 128 and "No package sources found" in diagnostics:
            return AdapterResult(
                AnalyzerStatus(
                    "osv-scanner",
                    "partial",
                    version=version,
                    detail=(
                        "No package sources were found, so OSV advisory matching was not performed."
                    ),
                )
            )
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner",
                "failed",
                version=version,
                detail="OSV-Scanner did not emit valid JSON results; diagnostics were omitted from the report.",
            )
        )

    output_dir = ensure_safe_directory(output_dir)
    try:
        result_path = _artifact_destination(output_dir, "osv-results.json")
        safe_write_text(
            result_path,
            json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n",
        )
    except OSError as error:
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner",
                "failed",
                version=version,
                detail=f"OSV-Scanner results could not be stored ({type(error).__name__}).",
            )
        )
    status_name = "completed" if completed.returncode in (0, 1) else "partial"
    detail = (
        "Matched the generated CycloneDX inventory against OSV advisories."
        if inventory_path
        else "Checked source manifests/lockfiles against OSV advisories."
    )
    if completed.returncode == 128:
        status_name = "partial"
        detail += " No packages were recognized by OSV-Scanner."
    elif completed.returncode not in (0, 1):
        detail += f" OSV-Scanner exited with code {completed.returncode}."
    findings = osv_findings(document, target, version)
    try:
        artifact = _artifact(result_path, "application/json", output_dir)
    except OSError as error:
        return AdapterResult(
            AnalyzerStatus(
                "osv-scanner",
                "failed",
                detail=f"OSV-Scanner results could not be verified ({type(error).__name__}).",
            )
        )
    return AdapterResult(
        AnalyzerStatus(
            "osv-scanner",
            status_name,  # type: ignore[arg-type]
            version=version,
            detail=detail,
            findings=len(findings),
        ),
        findings=findings,
        artifacts=(artifact,),
    )


def _copy_bounded_osv_input(source: Path, mount_directory: Path) -> Path:
    """Copy one stable, bounded SBOM into a directory containing no other inputs."""
    source_path = assert_no_path_aliases(source)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(source_path, flags)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_SBOM_BYTES:
            raise OSError(errno.EFBIG, "OSV SBOM must be a regular file within the size limit")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            content = stream.read(MAX_SBOM_BYTES + 1)
        after = os.fstat(descriptor)
        path_after = os.stat(source_path, follow_symlinks=False)
        assert_no_path_aliases(source_path)
        identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        identity_path = (
            path_after.st_dev,
            path_after.st_ino,
            path_after.st_size,
            path_after.st_mtime_ns,
        )
        if len(content) > MAX_SBOM_BYTES or len(content) != before.st_size:
            raise OSError(errno.EFBIG, "OSV SBOM changed or exceeded the size limit")
        if identity_before != identity_after or identity_before != identity_path:
            raise OSError(errno.EBUSY, "OSV SBOM changed while it was copied")
    finally:
        os.close(descriptor)

    destination = mount_directory / source_path.name
    safe_write_bytes(destination, content)
    return destination
