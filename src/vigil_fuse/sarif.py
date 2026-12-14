from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from urllib.parse import quote

from . import __version__
from .attribution import generated_by_metadata
from .branding import PRODUCT_NAME, REPOSITORY_URL
from .model import Finding, ScanResult
from .software_summary import software_summary

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "warning",
    "info": "note",
    "unknown": "note",
}
MAX_SARIF_BYTES = 9 * 1024 * 1024


def _primary_location_fingerprints(findings: tuple[Finding, ...]) -> dict[int, str]:
    """Build line-shift-stable GitHub fingerprints without exposing raw secrets.

    FUSE evidence is already redacted before it reaches the report model. Hashing
    that normalized evidence keeps identities stable when a finding moves, while
    an occurrence counter distinguishes repeated matches in one file.
    """
    ordered = sorted(
        enumerate(findings),
        key=lambda item: (
            item[1].file.replace("\\", "/"),
            item[1].start_line or 0,
            item[1].rule_id,
            item[1].id,
            item[0],
        ),
    )
    seen: defaultdict[tuple[str, str, str], int] = defaultdict(int)
    fingerprints: dict[int, str] = {}
    for index, finding in ordered:
        evidence = " ".join(finding.evidence.split())
        if not evidence:
            evidence = "\0".join(
                (finding.analyzer, finding.rule_id, finding.category, finding.title)
            )
        evidence_hash = hashlib.sha256(evidence.encode("utf-8")).hexdigest()
        occurrence_key = (finding.file.replace("\\", "/"), finding.rule_id, evidence_hash)
        seen[occurrence_key] += 1
        fingerprints[index] = f"{evidence_hash}:{seen[occurrence_key]}"
    return fingerprints


def to_sarif(result: ScanResult) -> str:
    """Serialize FUSE findings as SARIF 2.1.0 for CI and code-scanning tools."""
    definitions: dict[str, dict[str, object]] = {}
    for finding in result.findings:
        definitions.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.explanation},
                "defaultConfiguration": {"level": _LEVEL[finding.severity]},
                "properties": {
                    "severity": finding.severity,
                    "severityBasis": finding.severity_basis,
                    "severityScore": finding.severity_score,
                    "severityVector": finding.severity_vector,
                    "severityVersion": finding.severity_version,
                    "confidence": finding.confidence,
                    "applicability": finding.applicability,
                    "validationMethod": finding.validation_method,
                    "validationStatus": finding.validation_status,
                    "category": finding.category,
                    "version": finding.rule_version,
                    **(
                        {"ruleProvenance": finding.rule_provenance.to_dict()}
                        if finding.rule_provenance is not None
                        else {}
                    ),
                },
                **({"helpUri": finding.references[0]} if finding.references else {}),
            },
        )

    results: list[dict[str, object]] = []
    primary_fingerprints = _primary_location_fingerprints(result.findings)
    for index, finding in enumerate(result.findings):
        physical_location: dict[str, object] = {
            "artifactLocation": {
                "uri": quote(finding.file, safe="/._-"),
                "uriBaseId": "%SRCROOT%",
            }
        }
        if finding.start_line is not None:
            region: dict[str, int] = {"startLine": finding.start_line}
            if finding.end_line is not None:
                region["endLine"] = finding.end_line
            physical_location["region"] = region
        location = {"physicalLocation": physical_location}

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _LEVEL[finding.severity],
                "message": {
                    "text": f"{finding.title}. {finding.explanation} Evidence: {finding.evidence}"
                },
                "locations": [location],
                "partialFingerprints": {
                    "primaryLocationLineHash": primary_fingerprints[index],
                    "vigilIoTFingerprint/v1": finding.fingerprint,
                },
                "properties": {
                    "fuseId": finding.id,
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "category": finding.category,
                    "analyzer": finding.analyzer,
                    "potentialImpact": finding.potential_impact,
                    "remediation": finding.remediation,
                    "evidence": finding.evidence,
                    "references": list(finding.references),
                    "component": (
                        {
                            "name": finding.component.name,
                            "version": finding.component.version,
                            "ecosystem": finding.component.ecosystem,
                            "purl": finding.component.purl,
                        }
                        if finding.component
                        else None
                    ),
                    "vexReview": (
                        {
                            "state": finding.vex_review.state,
                            "justification": finding.vex_review.justification,
                            "detail": finding.vex_review.detail,
                        }
                        if finding.vex_review
                        else None
                    ),
                },
            }
        )

    for entry, finding in zip(results, result.findings):
        properties = entry["properties"]
        assert isinstance(properties, dict)
        if finding.rule_provenance is not None:
            properties["ruleProvenance"] = finding.rule_provenance.to_dict()
        if finding.correlation_group:
            properties["correlationGroup"] = finding.correlation_group
        if finding.engine_rule_id:
            properties["engineRuleId"] = finding.engine_rule_id
        if finding.engine_rule_name:
            properties["engineRuleName"] = finding.engine_rule_name
        if finding.external_severity:
            properties["externalSeverity"] = finding.external_severity
        if finding.precision:
            properties["precision"] = finding.precision
        if finding.cwe:
            properties["cwe"] = list(finding.cwe)
        if finding.code_flow:
            entry["codeFlows"] = [
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {
                                                "uri": quote(loc.file, safe="/._-"),
                                                "uriBaseId": "%SRCROOT%",
                                            },
                                            "region": {"startLine": loc.line},
                                        }
                                    },
                                    **({"kinds": list(loc.kinds)} if loc.kinds else {}),
                                }
                                for loc in path
                            ]
                        }
                    ]
                }
                for path in finding.code_flow
            ]

    run_properties: dict[str, object] = {
        "generatedBy": generated_by_metadata(),
        "target": result.target,
        "targetLabel": result.target_label,
        "profile": result.profile,
        "projectIdentity": result.project_identity.to_dict(),
        "networkPolicy": result.network_policy,
        "softwareSecurity": software_summary(result),
        "inputManifestSha256": result.input_manifest_sha256,
        "analysisPerformed": result.analysis_performed,
        "analyzers": [
            {
                "name": analyzer.name,
                "status": analyzer.status,
                "version": analyzer.version,
                "configurationSha256": analyzer.configuration_sha256,
                **(
                    {"parseCoverage": analyzer.parse_coverage.to_report_dict()}
                    if analyzer.parse_coverage is not None
                    else {}
                ),
            }
            for analyzer in result.analyzers
        ],
        "sarifExport": {
            "resultsAvailable": len(results),
            "resultsIncluded": len(results),
            "resultsOmitted": 0,
            "maxBytes": MAX_SARIF_BYTES,
        },
    }
    if result.rule_packs:
        run_properties["rulePacks"] = [pack.to_dict() for pack in result.rule_packs]
        run_properties["factsAvailable"] = len(result.facts)
    run_document: dict[str, object] = {
        "tool": {
            "driver": {
                "name": PRODUCT_NAME,
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": REPOSITORY_URL,
                "rules": list(definitions.values()),
            }
        },
        "artifacts": [
            {
                "location": {"uri": quote(artifact.path, safe="/._-")},
                "mimeType": artifact.media_type,
                "hashes": {"sha-256": artifact.sha256},
            }
            for artifact in result.artifacts
        ],
        "originalUriBaseIds": {
            "%SRCROOT%": {"uri": "./"},
        },
        "results": results,
        "properties": run_properties,
    }
    report = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_document],
    }
    serialized = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if len(serialized.encode("utf-8")) <= MAX_SARIF_BYTES:
        return serialized

    left, right = 0, len(results)
    while left < right:
        included = (left + right + 1) // 2
        run_document["results"] = results[:included]
        run_properties["sarifExport"] = {
            "resultsAvailable": len(results),
            "resultsIncluded": included,
            "resultsOmitted": len(results) - included,
            "maxBytes": MAX_SARIF_BYTES,
        }
        candidate = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if len(candidate.encode("utf-8")) <= MAX_SARIF_BYTES:
            left = included
        else:
            right = included - 1

    run_document["results"] = results[:left]
    run_properties["sarifExport"] = {
        "resultsAvailable": len(results),
        "resultsIncluded": left,
        "resultsOmitted": len(results) - left,
        "maxBytes": MAX_SARIF_BYTES,
    }
    serialized = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    return serialized
