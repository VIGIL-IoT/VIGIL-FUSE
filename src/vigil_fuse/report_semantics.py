"""Shared status rules for zero-finding report surfaces."""

from __future__ import annotations

from collections.abc import Iterable

from .model import AnalyzerStatus
from .text_safety import safe_report_text


MAX_ANALYZER_DETAIL_LENGTH = 512
MAX_ANALYZER_PRESENTATION_DETAIL_LENGTH = 480


INCOMPLETE_ANALYZER_STATUSES = frozenset(
    {"failed", "partial", "unavailable", "incompatible", "blocked", "timeout"}
)


def incomplete_analyzer_names(analyzers: Iterable[AnalyzerStatus]) -> tuple[str, ...]:
    """Return analyzers whose results cannot support a complete-coverage statement."""
    return tuple(
        analyzer.name for analyzer in analyzers if analyzer.status in INCOMPLETE_ANALYZER_STATUSES
    )


def advisory_analysis_summary(analyzers: Iterable[AnalyzerStatus]) -> str | None:
    """Summarize advisory execution without treating omission as a zero result."""
    names = {"osv-scanner": "OSV-Scanner", "trivy-sca-advisory": "Trivy SCA"}
    details: list[str] = []
    for analyzer in analyzers:
        label = names.get(analyzer.name.casefold())
        if label is None:
            continue
        if analyzer.status == "skipped":
            details.append(f"{label} NOT RUN")
        elif analyzer.status == "completed":
            details.append(
                f"{label} completed; {max(0, analyzer.findings)} advisories observed in evaluated coverage"
            )
        else:
            details.append(f"{label} {analyzer.status.upper()}")
    return f"Advisory analysis: {'; '.join(details)}" if details else None


def analyzer_presentation_detail(value: object) -> str | None:
    """Return sanitized analyzer detail with a concise human-report bound."""
    detail = safe_report_text(value, limit=MAX_ANALYZER_DETAIL_LENGTH)
    if detail and len(detail) > MAX_ANALYZER_PRESENTATION_DETAIL_LENGTH:
        return f"{detail[: MAX_ANALYZER_PRESENTATION_DETAIL_LENGTH - 1]}…"
    return detail
