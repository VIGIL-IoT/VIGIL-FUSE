from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from . import __version__
from .build_context import _is_possible_windows_short_name_alias
from .path_safety import assert_no_path_aliases, is_path_alias, safe_write_text
from .report_compatibility import require_canonical_report
from .text_safety import contains_unsafe_report_control, safe_report_text

MAX_APPLICABILITY_INPUT_BYTES = 50 * 1024 * 1024
MAX_APPLICABILITY_FINDINGS = 100_000
MAX_COMPILATION_DATABASE_ENTRIES = 100_000
MAX_SHORT_NAME_ALIAS_COMPARISONS = 10_000
MAX_SHORT_NAME_ALIAS_PATH_CHARACTERS = 32 * 1024 * 1024
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_NATIVE_SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm"}
_NATIVE_HEADER_SUFFIXES = {".h", ".hh", ".hpp", ".hxx"}
_VEX_JUSTIFICATIONS = {
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
}
_ANALYZER_STATUSES = {
    "completed",
    "partial",
    "unavailable",
    "incompatible",
    "timeout",
    "unsupported",
    "skipped",
    "failed",
}


def _read_report(path: Path) -> tuple[dict[str, Any], str]:
    assert_no_path_aliases(path)
    if is_path_alias(path):
        raise ValueError(f"Refusing to read a symbolic-link or reparse-point report: {path}")
    if not path.is_file():
        raise ValueError(f"Applicability input is not a regular file: {path}")
    if path.stat().st_size > MAX_APPLICABILITY_INPUT_BYTES:
        raise ValueError(
            f"Applicability input exceeds the {MAX_APPLICABILITY_INPUT_BYTES // (1024 * 1024)} MiB limit: {path}"
        )
    with path.open("rb") as stream:
        data = stream.read(MAX_APPLICABILITY_INPUT_BYTES + 1)
    if len(data) > MAX_APPLICABILITY_INPUT_BYTES:
        raise ValueError(
            f"Applicability input exceeds the {MAX_APPLICABILITY_INPUT_BYTES // (1024 * 1024)} MiB limit: {path}"
        )
    try:
        report = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError(f"Applicability input is not valid UTF-8 JSON: {path}") from error
    if not isinstance(report, dict):
        raise ValueError("Applicability input must contain a FUSE report object")
    tool = report.get("tool")
    if not isinstance(tool, dict) or tool.get("name") != "FUSE":
        raise ValueError("Applicability input is not a FUSE report")
    if not isinstance(report.get("schema_version"), str):
        raise ValueError("FUSE report is missing its schema version")
    require_canonical_report(report)
    if not isinstance(report.get("findings"), list):
        raise ValueError("FUSE report is missing its findings array")
    if len(report["findings"]) > MAX_APPLICABILITY_FINDINGS:
        raise ValueError(f"FUSE report exceeds the {MAX_APPLICABILITY_FINDINGS}-finding limit")
    return report, hashlib.sha256(data).hexdigest()


def _text(value: object, label: str, *, limit: int = 1000) -> str:
    cleaned = safe_report_text(value, limit=limit)
    if not cleaned:
        raise ValueError(f"FUSE report contains invalid {label}")
    return cleaned


def _claim(
    *,
    fingerprint: str,
    subject: str,
    predicate: str,
    value: str,
    source: str,
    artifact_digest: str,
    location: str,
    extraction_method: str,
    confidence: str,
    target_identity: dict[str, str],
    limitations: tuple[str, ...],
    source_version: str | None = None,
    justification: str | None = None,
    detail: str | None = None,
    observation_context: str = "STATIC",
) -> dict[str, Any]:
    identity = "\0".join((fingerprint, predicate, value, source, artifact_digest))
    result: dict[str, Any] = {
        "claim_id": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
        "subject": subject,
        "predicate": predicate,
        "value": value,
        "source": source,
        "source_version": source_version,
        "artifact_digest": artifact_digest,
        "target_identity": target_identity,
        "location": location,
        "extraction_method": extraction_method,
        "confidence": confidence,
        "coverage": "observed",
        "observation_context": observation_context,
        "limitations": list(limitations),
    }
    if justification is not None:
        result["justification"] = justification
    if detail is not None:
        result["detail"] = detail
    return result


def _state(
    value: str,
    *,
    claim_ids: tuple[str, ...] = (),
    confidence: str = "low",
    limitations: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "value": value,
        "confidence": confidence,
        "claim_ids": list(claim_ids),
        "limitations": list(limitations),
    }


def _analyzer_version(report: dict[str, Any], name: str) -> str | None:
    coverage = report.get("coverage")
    analyzers = coverage.get("analyzers") if isinstance(coverage, dict) else None
    if not isinstance(analyzers, list):
        return None
    for analyzer in analyzers:
        if isinstance(analyzer, dict) and analyzer.get("name") == name:
            value = safe_report_text(analyzer.get("version"), limit=100)
            return value
    return None


def _analyzer_status(report: dict[str, Any], name: str) -> str:
    coverage = report.get("coverage")
    analyzers = coverage.get("analyzers") if isinstance(coverage, dict) else None
    if isinstance(analyzers, list):
        for analyzer in analyzers:
            status = analyzer.get("status") if isinstance(analyzer, dict) else None
            if (
                isinstance(analyzer, dict)
                and analyzer.get("name") == name
                and isinstance(status, str)
                and status in _ANALYZER_STATUSES
            ):
                return status
    return "not-reported"


def _target_identity(project: dict[str, Any]) -> dict[str, str]:
    identity: dict[str, str] = {}
    for key in ("framework", "target", "board", "framework_version"):
        value = safe_report_text(project.get(key), limit=240)
        if value:
            identity[key] = value
    return identity


def _relative_source_path(value: object) -> str | None:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 32_768
        or contains_unsafe_report_control(value)
    ):
        return None
    windows_path = PureWindowsPath(value)
    posix_path = PurePosixPath(value)
    if (
        posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        # Without path-flavor metadata, a leading backslash is ambiguous between
        # a POSIX filename and a drive-less rooted Windows path.
        or (windows_path.root and not windows_path.drive)
        or ".." in posix_path.parts
        or ".." in windows_path.parts
        or any(part.endswith((".", " ")) for part in posix_path.parts)
    ):
        return None
    result = posix_path.as_posix()
    if result in {"", "."} or result.startswith("/"):
        return None
    return result


def _possible_short_name_path_alias(left: str, right: str) -> bool:
    left_parts = PurePosixPath(left).parts
    right_parts = PurePosixPath(right).parts
    if len(left_parts) != len(right_parts):
        return False
    found_alias = False
    for left_part, right_part in zip(left_parts, right_parts, strict=True):
        if left_part.casefold() == right_part.casefold():
            continue
        if (
            "\\" not in left_part
            and "\\" not in right_part
            and (
                _is_possible_windows_short_name_alias(left_part, right_part)
                or _is_possible_windows_short_name_alias(right_part, left_part)
            )
        ):
            found_alias = True
            continue
        return False
    return found_alias


def _source_build_assessments(report: dict[str, Any]) -> list[dict[str, Any]]:
    build_context = report.get("build_context")
    build_context = build_context if isinstance(build_context, dict) else {}
    database = build_context.get("compilation_database")
    database = database if isinstance(database, dict) else {}
    status = database.get("status")
    context_id_value = database.get("context_id")
    context_id = (
        context_id_value.casefold()
        if isinstance(context_id_value, str) and _SHA256.fullmatch(context_id_value.casefold())
        else None
    )
    digest_value = database.get("sha256")
    digest = (
        digest_value.casefold()
        if isinstance(digest_value, str) and _SHA256.fullmatch(digest_value.casefold())
        else None
    )
    database_path = _relative_source_path(database.get("path"))
    selection_source = database.get("selection_source")
    path_case_sensitive = database.get("path_case_sensitive")
    valid_case_sensitivity = path_case_sensitive is None or isinstance(path_case_sensitive, bool)
    source_membership_complete = database.get("source_membership_complete") is True
    source_rows = database.get("sources")
    source_index: dict[str, int] = {}
    source_paths: list[str] = []
    casefold_source_paths: set[str] = set()
    source_entry_total = 0
    source_index_valid = isinstance(source_rows, list) and len(source_rows) <= 10_000
    if source_index_valid:
        assert isinstance(source_rows, list)
        for row in source_rows:
            if not isinstance(row, dict):
                source_index_valid = False
                break
            path = _relative_source_path(row.get("path"))
            entry_count = row.get("entry_count")
            if (
                path is None
                or not isinstance(entry_count, int)
                or isinstance(entry_count, bool)
                or entry_count < 1
                or entry_count > 100_000
            ):
                source_index_valid = False
                break
            key = path.casefold() if path_case_sensitive is False else path
            if key in source_index:
                source_index_valid = False
                break
            source_index[key] = entry_count
            source_paths.append(path)
            casefold_source_paths.add(path.casefold())
            source_entry_total += entry_count

    in_target_source_count = database.get("in_target_source_count")
    in_target_count_valid = (
        isinstance(in_target_source_count, int)
        and not isinstance(in_target_source_count, bool)
        and 0 <= in_target_source_count <= MAX_COMPILATION_DATABASE_ENTRIES
    )
    malformed_entries = database.get("malformed_entries")
    omitted_source_count = database.get("omitted_source_count")
    membership_counters_clear = all(
        isinstance(value, int) and not isinstance(value, bool) and value == 0
        for value in (malformed_entries, omitted_source_count)
    )
    if source_index_valid and not in_target_count_valid:
        source_index_valid = False
    if source_index_valid and source_membership_complete and not membership_counters_clear:
        source_index_valid = False
    if (
        source_index_valid
        and source_membership_complete
        and source_entry_total != in_target_source_count
    ):
        source_index_valid = False
    expected_context_id = (
        hashlib.sha256(
            f"compile-database\0{database_path}\0{digest}\0{path_case_sensitive}".encode("utf-8")
        ).hexdigest()
        if database_path is not None and digest is not None and valid_case_sensitivity
        else None
    )

    valid_context = (
        status in {"indexed", "partial"}
        and context_id is not None
        and digest is not None
        and database_path is not None
        and selection_source in {"explicit", "conventional-default"}
        and valid_case_sensitivity
        and context_id == expected_context_id
    )
    platformio = build_context.get("platformio")
    platformio = platformio if isinstance(platformio, dict) else {}
    configuration_selection = (
        "ambiguous" if platformio.get("selection_source") == "ambiguous" else "unresolved"
    )
    findings = report.get("findings")
    if not isinstance(findings, list):
        return []

    assessments: list[dict[str, Any]] = []
    short_name_alias_comparisons = 0
    short_name_alias_path_characters = 0
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("category") == "dependency-vulnerability":
            continue
        location = finding.get("location")
        location = location if isinstance(location, dict) else {}
        raw_source = location.get("file")
        source_path = _relative_source_path(raw_source)
        native_suffix = PurePosixPath(
            str(raw_source) if isinstance(raw_source, str) else ""
        ).suffix.casefold()
        if native_suffix not in _NATIVE_SOURCE_SUFFIXES | _NATIVE_HEADER_SUFFIXES:
            continue
        fingerprint = finding.get("fingerprint")
        if not isinstance(fingerprint, str) or not _SHA256.fullmatch(fingerprint):
            continue

        observed_entries = 0
        if source_path is not None and source_index_valid and valid_case_sensitivity:
            key = source_path.casefold() if path_case_sensitive is False else source_path
            observed_entries = source_index.get(key, 0)
        case_only_alias = (
            path_case_sensitive is None
            and source_path is not None
            and source_path not in source_index
            and source_path.casefold() in casefold_source_paths
        )
        short_name_alias = False
        short_name_alias_check_complete = True
        if (
            source_path is not None
            and source_path not in source_index
            and source_index_valid
            and valid_context
            and status == "indexed"
            and source_membership_complete
            and native_suffix in _NATIVE_SOURCE_SUFFIXES
            and not observed_entries
            and not case_only_alias
        ):
            for indexed_path in source_paths:
                comparison_path_characters = len(source_path) + len(indexed_path)
                if (
                    short_name_alias_comparisons >= MAX_SHORT_NAME_ALIAS_COMPARISONS
                    or short_name_alias_path_characters + comparison_path_characters
                    > MAX_SHORT_NAME_ALIAS_PATH_CHARACTERS
                ):
                    short_name_alias_check_complete = False
                    break
                short_name_alias_comparisons += 1
                short_name_alias_path_characters += comparison_path_characters
                if _possible_short_name_path_alias(source_path, indexed_path):
                    short_name_alias = True
                    break
        if (
            valid_context
            and status == "indexed"
            and source_membership_complete
            and source_index_valid
            and observed_entries
        ):
            state = "CONFIRMED_INCLUDED"
            limitations = [
                "The compilation database records a compile recipe for this source; it does not identify a selected target configuration or prove that the command ran, the object was linked, or code was released, deployed, or executed."
            ]
        elif (
            valid_context
            and status == "indexed"
            and source_membership_complete
            and source_index_valid
            and isinstance(database.get("in_target_source_count"), int)
            and not isinstance(database.get("in_target_source_count"), bool)
            and database.get("in_target_source_count", 0) > 0
            and source_path is not None
            and native_suffix in _NATIVE_SOURCE_SUFFIXES
            and not case_only_alias
            and not short_name_alias
            and short_name_alias_check_complete
        ):
            state = "NOT_OBSERVED_IN_COMPILE_DATABASE"
            limitations = [
                "This source is absent from the complete selected compilation database only; the database may aggregate configurations, and this does not exclude other databases, targets, generated sources, or runtime behavior."
            ]
        else:
            state = "UNKNOWN"
            if native_suffix in _NATIVE_HEADER_SUFFIXES:
                limitations = [
                    "A translation-unit database does not establish whether this header is included by a compiled source."
                ]
            elif not valid_context:
                limitations = ["No valid selected compilation database context is available."]
            elif not source_index_valid:
                limitations = ["Compilation database source membership is malformed or ambiguous."]
            elif case_only_alias:
                limitations = [
                    "A case-only source path match exists, but filesystem case behavior is unknown."
                ]
            elif not short_name_alias_check_complete:
                limitations = [
                    "The bounded source-path alias comparison budget was exhausted; source membership is unknown."
                ]
            elif short_name_alias:
                limitations = [
                    "A Windows short-name alias may identify this finding path; source membership is unknown."
                ]
            elif status != "indexed" or not source_membership_complete:
                limitations = ["Compilation database source membership is incomplete."]
            else:
                limitations = ["The finding path is not a safe target-relative source path."]

        evidence = None
        if valid_context:
            evidence = {
                "source": "compile_commands.json",
                "path": database_path,
                "sha256": digest,
                "entry_count": observed_entries,
            }
        assessments.append(
            {
                "finding_fingerprint": fingerprint,
                "source_path": source_path,
                "context_id": context_id if valid_context else None,
                "configuration_selection": configuration_selection,
                "state": state,
                "evidence": evidence,
                "limitations": limitations,
            }
        )
    assessments.sort(key=lambda item: item["finding_fingerprint"])
    return assessments


def _component_resolution(
    component: dict[str, str], project: dict[str, Any]
) -> tuple[str, str | None, str | None]:
    if project.get("framework") != "esp-idf" or "esp-idf" not in component["ecosystem"].casefold():
        return "UNKNOWN", None, None
    lock = project.get("component_lock")
    if not isinstance(lock, dict):
        return "UNKNOWN", None, None
    components = lock.get("components")
    if not isinstance(components, list) or len(components) > MAX_APPLICABILITY_FINDINGS:
        return "UNKNOWN", None, None
    matching_names = [
        item
        for item in components
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and item["name"].casefold() == component["name"].casefold()
    ]
    if not matching_names:
        return "UNKNOWN", None, None
    digest_value = lock.get("sha256")
    digest = digest_value.casefold() if isinstance(digest_value, str) else ""
    if not _SHA256.fullmatch(digest):
        return "UNKNOWN", None, None
    location = "project_context.component_lock"
    exact = [item for item in matching_names if item.get("version") == component["version"]]
    if lock.get("selected_target_match") is False:
        return "CONTRADICTORY", location, digest
    if (
        len(exact) == 1
        and lock.get("status") == "target-matches"
        and lock.get("selected_target_match") is True
    ):
        return "TRUE", location, digest
    if (
        len(exact) == 1
        and lock.get("status") == "partial"
        and lock.get("selected_target_match") is True
    ):
        return "PARTIAL", location, digest
    if (
        not exact
        and lock.get("status") == "target-matches"
        and lock.get("selected_target_match") is True
    ):
        return "CONTRADICTORY", location, digest
    return "UNKNOWN", None, None


def analyze_report(path: Path) -> dict[str, Any]:
    """Compose dependency, configured-target, and exact VEX evidence from a FUSE report."""
    report, report_digest = _read_report(path)
    raw_findings = report["findings"]
    if not all(isinstance(item, dict) for item in raw_findings):
        raise ValueError("FUSE report contains a malformed finding")
    project = report.get("project_context")
    project = project if isinstance(project, dict) else {}
    target_identity = _target_identity(project)
    product_context = report.get("product_context")
    product_context = product_context if isinstance(product_context, dict) else {}
    vex_import = product_context.get("vex_import")
    vex_import = vex_import if isinstance(vex_import, dict) else {}
    analyzer_version = _analyzer_version(report, "osv-scanner")
    source_coverage = report.get("coverage")
    build_context_report = report.get("build_context")
    build_context_report = build_context_report if isinstance(build_context_report, dict) else {}
    compilation_database_report = build_context_report.get("compilation_database")
    compilation_database_report = (
        compilation_database_report if isinstance(compilation_database_report, dict) else {}
    )
    source_build_assessments = _source_build_assessments(report)

    claims: list[dict[str, Any]] = []
    assessments: list[dict[str, Any]] = []
    seen_fingerprints: set[str] = set()
    for finding in raw_findings:
        if finding.get("category") != "dependency-vulnerability":
            continue
        component_data = finding.get("component")
        if not isinstance(component_data, dict):
            raise ValueError("Dependency finding is missing its component identity")
        component = {
            key: _text(component_data.get(key), f"component {key}", limit=1000)
            for key in ("name", "version", "ecosystem")
        }
        purl = safe_report_text(component_data.get("purl"), limit=2048)
        if purl:
            component["purl"] = purl
        rule_id = _text(finding.get("rule_id"), "finding rule ID", limit=500)
        analyzer = _text(finding.get("analyzer"), "finding analyzer", limit=100)
        raw_fingerprint = finding.get("fingerprint")
        if not isinstance(raw_fingerprint, str) or not _SHA256.fullmatch(raw_fingerprint):
            raise ValueError("FUSE report contains an invalid finding fingerprint")
        fingerprint = raw_fingerprint
        if fingerprint in seen_fingerprints:
            raise ValueError("FUSE report contains duplicate dependency finding fingerprints")
        seen_fingerprints.add(fingerprint)
        subject = component.get("purl") or f"{component['name']}@{component['version']}"
        location = f"finding:{fingerprint}"
        finding_confidence = finding.get("confidence")
        confidence = (
            finding_confidence
            if isinstance(finding_confidence, str)
            and finding_confidence in {"high", "medium", "low"}
            else "low"
        )

        finding_claim = _claim(
            fingerprint=fingerprint,
            subject=subject,
            predicate="DEPENDENCY_PRESENT",
            value="TRUE",
            source="FUSE finding",
            source_version=analyzer_version if analyzer == "osv-scanner" else None,
            artifact_digest=report_digest,
            location=location,
            extraction_method="normalized-fuse-report",
            confidence=confidence,
            target_identity=target_identity,
            limitations=("A dependency finding does not establish build inclusion or deployment.",),
        )
        claims.append(finding_claim)
        dependency_state = _state(
            "TRUE", claim_ids=(finding_claim["claim_id"],), confidence=confidence
        )

        advisory_match = (
            analyzer == "osv-scanner"
            and finding.get("validation_method") == "advisory-match"
            and rule_id.startswith("OSV-")
        )
        version_claim: dict[str, Any] | None = None
        if advisory_match:
            version_claim = _claim(
                fingerprint=fingerprint,
                subject=subject,
                predicate="VERSION_AFFECTED",
                value="TRUE",
                source="OSV-Scanner advisory match",
                source_version=analyzer_version,
                artifact_digest=report_digest,
                location=location,
                extraction_method="osv-finding-exact-component-version",
                confidence=confidence,
                target_identity=target_identity,
                limitations=(
                    "This preserves the upstream advisory match; FUSE does not independently verify advisory version ranges.",
                ),
            )
            claims.append(version_claim)
        version_state = (
            _state("TRUE", claim_ids=(version_claim["claim_id"],), confidence=confidence)
            if version_claim
            else _state(
                "UNKNOWN",
                limitations=("No supported OSV advisory match was recorded for this finding.",),
            )
        )

        resolution, resolution_location, resolution_digest = _component_resolution(
            component, project
        )
        resolution_claim: dict[str, Any] | None = None
        if resolution_location and resolution_digest:
            resolution_claim = _claim(
                fingerprint=fingerprint,
                subject=subject,
                predicate="COMPONENT_RESOLVED_FOR_CONFIGURED_TARGET",
                value=resolution,
                source="ESP-IDF dependencies.lock",
                artifact_digest=resolution_digest,
                location=resolution_location,
                extraction_method="exact-component-name-version-match",
                confidence="high" if resolution == "TRUE" else "medium",
                target_identity=target_identity,
                limitations=(
                    "Lock resolution does not prove that the component was compiled into or shipped in a firmware image.",
                ),
            )
            claims.append(resolution_claim)
        resolution_state = _state(
            resolution,
            claim_ids=(resolution_claim["claim_id"],) if resolution_claim else (),
            confidence="high" if resolution == "TRUE" else "medium" if resolution_claim else "low",
            limitations=("Only exact ESP-IDF component name and version matches are correlated.",),
        )

        vex_review = finding.get("vex_review")
        vex_digest_value = vex_import.get("sha256")
        vex_digest = (
            vex_digest_value.casefold()
            if isinstance(vex_digest_value, str) and _SHA256.fullmatch(vex_digest_value.casefold())
            else None
        )
        vex_review_valid = (
            isinstance(vex_review, dict)
            and vex_import.get("status") in {"imported", "partial"}
            and vex_digest is not None
            and isinstance(vex_import.get("product_purl"), str)
            and vex_import.get("product_purl") == product_context.get("product_purl")
            and bool(component.get("purl"))
        )
        vex_claim: dict[str, Any] | None = None
        assessment = "UNDER_INVESTIGATION" if advisory_match else "UNKNOWN"
        assessment_source = "evidence-gap" if advisory_match else "unsupported-advisory-provider"
        if vex_review_valid and isinstance(vex_review, dict) and vex_digest is not None:
            vex_state = vex_review.get("state")
            justification = safe_report_text(vex_review.get("justification"), limit=240)
            detail = safe_report_text(vex_review.get("detail"), limit=1000)
            if vex_state in {"exploitable", "not_affected"} and (
                vex_state != "not_affected" or justification in _VEX_JUSTIFICATIONS
            ):
                assessment = "AFFECTED" if vex_state == "exploitable" else "NOT_AFFECTED"
                assessment_source = "reviewed-vex"
                vex_claim = _claim(
                    fingerprint=fingerprint,
                    subject=subject,
                    predicate="REVIEWED_VEX_ASSESSMENT",
                    value=assessment,
                    source="CycloneDX VEX review",
                    artifact_digest=vex_digest,
                    location=location,
                    extraction_method="exact-product-component-advisory-match",
                    confidence="medium",
                    target_identity=target_identity,
                    limitations=(
                        "Imported VEX is review metadata; its signature is not verified by FUSE.",
                    ),
                    justification=justification,
                    detail=detail,
                    observation_context="REVIEWED",
                )
                claims.append(vex_claim)

        assessment_claims = (
            (vex_claim["claim_id"],)
            if vex_claim
            else ((version_claim["claim_id"],) if version_claim else (finding_claim["claim_id"],))
        )
        states = {
            "DEPENDENCY_PRESENT": dependency_state,
            "VERSION_AFFECTED": version_state,
            "COMPONENT_RESOLVED_FOR_CONFIGURED_TARGET": resolution_state,
            "BUILD_INCLUDED": _state(
                "UNKNOWN",
                limitations=("The report has no component-to-compiled-object evidence.",),
            ),
            "FEATURE_ENABLED": _state(
                "UNKNOWN", limitations=("No advisory-to-configuration mapping is available.",)
            ),
            "DEVICE_ENABLED": _state(
                "UNKNOWN", limitations=("No device instantiation evidence is correlated.",)
            ),
            "BINARY_PRESENT": _state(
                "UNKNOWN",
                limitations=(
                    "The scan report does not link this component to a firmware artifact.",
                ),
            ),
            "RUNTIME_REACHABLE": _state(
                "UNKNOWN", limitations=("No runtime reachability evidence was supplied.",)
            ),
            "PHYSICALLY_EXPOSED": _state(
                "UNKNOWN",
                limitations=("No physical interface evidence is correlated to this finding.",),
            ),
        }
        vulnerability_id = rule_id.removeprefix("OSV-") if rule_id.startswith("OSV-") else rule_id
        assessments.append(
            {
                "finding_fingerprint": fingerprint,
                "vulnerability_id": vulnerability_id,
                "component": component,
                "assessment": assessment,
                "assessment_source": assessment_source,
                "assessment_claim_ids": list(assessment_claims),
                "states": states,
            }
        )

    assessments.sort(key=lambda item: item["finding_fingerprint"])
    claims.sort(key=lambda item: item["claim_id"])
    counts = {name: 0 for name in ("AFFECTED", "NOT_AFFECTED", "UNDER_INVESTIGATION", "UNKNOWN")}
    for item in assessments:
        counts[item["assessment"]] += 1
    return {
        "schema_version": "1.1",
        "tool": {"name": "FUSE", "version": __version__},
        "source_report": {
            "schema_version": report["schema_version"],
            "sha256": report_digest,
        },
        "summary": {"assessment_count": len(assessments), "assessment_states": counts},
        "coverage": {
            "source_discovery_complete": (
                source_coverage.get("discovery_complete")
                if isinstance(source_coverage, dict)
                and isinstance(source_coverage.get("discovery_complete"), bool)
                else None
            ),
            "dependency_analyzer_status": _analyzer_status(report, "osv-scanner"),
            "findings_assessed": len(assessments),
            "build_inclusion_context_status": (
                compilation_database_report.get("status")
                if compilation_database_report.get("status")
                in {"not-detected", "indexed", "partial", "invalid"}
                else "not-reported"
            ),
            "source_findings_assessed": len(source_build_assessments),
        },
        "claims": claims,
        "assessments": assessments,
        "source_build_assessments": source_build_assessments,
        "limitations": [
            "FUSE does not infer AFFECTED or NOT_AFFECTED from inventory, lock, build, configuration, binary, or hardware metadata alone.",
            "AFFECTED and NOT_AFFECTED are emitted only when an exact imported VEX review explicitly records that state.",
            "Imported VEX signatures, reviewers, and authorities are not authenticated.",
            "Source build inclusion describes translation-unit membership in one selected compilation database and does not establish successful compilation, linking, deployment, or execution.",
        ],
    }


def write_report(input_path: Path, output_path: Path, report: dict[str, Any]) -> None:
    assert_no_path_aliases(input_path)
    assert_no_path_aliases(output_path, allow_missing=True)
    input_resolved = input_path.resolve(strict=True)
    output_resolved = output_path.resolve(strict=False)
    if os.path.normcase(str(input_resolved)) == os.path.normcase(str(output_resolved)):
        raise ValueError("Applicability output cannot overwrite its source FUSE report")
    safe_write_text(output_path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
