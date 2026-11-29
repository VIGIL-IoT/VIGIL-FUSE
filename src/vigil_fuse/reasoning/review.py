"""Evidence-request review loop; canonical FUSE reports remain the source of truth."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from ..path_safety import assert_no_path_aliases, safe_write_text
from ..text_safety import safe_terminal_text
from .context import (
    build_context,
    encode_context,
    load_report,
    read_report,
    report_hash,
    select_findings,
)
from .investigation import InvestigationBudget, ReadOnlyRepositoryTools, REQUEST_TYPES
from .providers import ReasoningProvider
from .review_protocol import GroundingError, validate_review_response

REVIEW_ARTIFACT_SCHEMA = "reasoning_review_artifact_v1"


def _canonical_hash(value: object) -> str:
    raw = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def review_report(
    raw: bytes,
    repository_root: Path,
    provider: ReasoningProvider,
    *,
    finding_id: str,
    budget: InvestigationBudget | None = None,
) -> dict[str, Any]:
    """Review exactly one canonical finding through fixed read-only repository tools."""
    report = load_report(raw)
    selected = select_findings(report, finding_id)
    if len(selected) != 1:
        raise ValueError("Repository investigation requires one exact finding instance ID")
    finding = selected[0]
    limits = budget or InvestigationBudget()
    graph = report.get("evidence_graph")
    tools = ReadOnlyRepositoryTools(
        repository_root,
        limits,
        evidence_graph=graph if isinstance(graph, dict) else None,
        finding_fingerprint=finding["fingerprint"],
    )
    context_limit = provider.metadata.configuration.get("context_tokens", 8192)
    if type(context_limit) is not int or context_limit < 4096:
        context_limit = 8192
    context = build_context(report, finding, context_tokens=context_limit)
    evidence_items: list[dict[str, Any]] = []
    tool_results: list[dict[str, Any]] = []
    verdict: dict[str, Any] | None = None
    review_status = "failed"
    failure_code: str | None = None
    rounds_used = 0
    packet_hashes: list[str] = []

    for round_number in range(1, limits.max_rounds + 1):
        rounds_used = round_number
        packet: dict[str, Any] = {
            "schema_version": "reasoning_review_packet_v1",
            "round": round_number,
            "fuse_evidence": context,
            "repository_evidence": list(evidence_items),
            "tool_results": list(tool_results),
            "tools": {
                "allowlist": sorted(REQUEST_TYPES),
                "arbitrary_shell": False,
                "filesystem_writes": False,
                "network_requests": False,
                "target_program_execution": False,
            },
            "budgets": limits.to_dict(),
            "budget_used": tools.used_budget,
            "repository_content_is_untrusted_data": True,
        }
        packet_hashes.append(report_hash(encode_context(packet)))
        try:
            response = provider.review(packet)
        except Exception:
            failure_code = "provider_unavailable"
            review_status = "failed"
            verdict = None
            break
        try:
            if len(response) > limits.max_model_response_bytes:
                raise ValueError("oversized_response")
            verdict = validate_review_response(response, packet)
        except Exception as error:
            failure_code = (
                "grounding_failure"
                if isinstance(error, GroundingError)
                else "oversized_response"
                if str(error) == "oversized_response"
                else "invalid_structured_response"
            )
            review_status = "failed"
            verdict = None
            break

        requests = verdict["requested_context"]
        if not requests:
            review_status = "partial" if tools.partial_reasons else "completed"
            break
        for request in requests:
            result = tools.execute(request)
            tool_results.append({"request": request, **result})
            evidence_items.extend(result["items"])
        if round_number == limits.max_rounds:
            review_status = "partial"
            if verdict["disposition"] == "NEEDS_MORE_EVIDENCE":
                verdict = {
                    **verdict,
                    "disposition": "UNABLE_TO_DETERMINE",
                    "recommended_action": "INVESTIGATE_FURTHER",
                }
            break
        if tools.used_budget["tool_calls"] >= limits.max_tool_calls:
            review_status = "partial"
            break

    if review_status == "failed" and failure_code is None:
        failure_code = "review_loop_failed"
    if review_status == "partial" and not tools.partial_reasons:
        tools.mark_partial("maximum review rounds or tool calls reached")

    reviewed_at = _now()
    finding_result: dict[str, Any] = {
        "finding_id": finding["id"],
        "finding_fingerprint": finding["fingerprint"],
        "canonical_finding_sha256": _canonical_hash(finding),
        "review_status": review_status,
        "rounds_used": rounds_used,
        "evidence_packet_sha256": packet_hashes,
        "tool_results": tool_results,
        "budget_used": tools.used_budget,
        "budget_limits": limits.to_dict(),
        "limitations": list(tools.partial_reasons),
    }
    if verdict is not None:
        finding_result["review"] = verdict
    if failure_code is not None:
        finding_result["failure_code"] = failure_code
    return {
        "schema_version": REVIEW_ARTIFACT_SCHEMA,
        "source_report_sha256": report_hash(raw),
        "canonical_findings_sha256": _canonical_hash(report["findings"]),
        "reviewed_at": reviewed_at,
        "provider": provider.metadata.to_dict(reviewed_at),
        "repository_label": safe_terminal_text(repository_root.name)[:128],
        "target_commit": report.get("scan", {}).get("commit")
        if isinstance(report.get("scan"), dict)
        else None,
        "finding_count": 1,
        "findings": [finding_result],
        "authority": {
            "canonical_findings_modified": False,
            "reasoning_is_non_authoritative": True,
            "review_status": review_status,
        },
    }


def write_review_artifact(
    path: Path,
    artifact: dict[str, Any],
    *,
    source_report: Path | None = None,
) -> None:
    if source_report is not None:
        assert_no_path_aliases(source_report)
        assert_no_path_aliases(path, allow_missing=True)
        if path.resolve() == source_report.resolve():
            raise ValueError("Review artifact must not overwrite the canonical report")
    safe_write_text(
        path,
        json.dumps(artifact, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
    )


def render_review(artifact: dict[str, Any]) -> str:
    lines = [
        "OPTIONAL LOCAL EVIDENCE REVIEW",
        "Canonical FUSE findings remain unchanged and authoritative.",
        f"Provider: {artifact['provider']['provider']} / {artifact['provider']['model']}",
    ]
    for finding in artifact["findings"]:
        lines.extend(["", f"Finding: {finding['finding_id']}"])
        lines.append(f"Review state: {finding['review_status']}")
        if "review" in finding:
            review = finding["review"]
            lines.append(f"Disposition: {review['disposition']}")
            lines.append(f"Model confidence: {review['model_confidence']}")
            lines.append("Rationale: " + review["rationale"])
            lines.extend("Missing evidence: " + item for item in review["missing_evidence"])
        lines.extend("Limit: " + item for item in finding["limitations"])
        if finding.get("failure_code"):
            lines.append("Review unavailable: " + finding["failure_code"])
    return safe_terminal_text("\n".join(lines) + "\n")


def read_and_review(
    report_path: Path,
    repository_root: Path,
    provider: ReasoningProvider,
    *,
    finding_id: str,
    output_path: Path,
    budget: InvestigationBudget | None = None,
) -> dict[str, Any]:
    report_path = report_path.expanduser()
    raw = read_report(report_path)
    artifact = review_report(
        raw,
        repository_root,
        provider,
        finding_id=finding_id,
        budget=budget,
    )
    write_review_artifact(output_path, artifact, source_report=report_path)
    return artifact
