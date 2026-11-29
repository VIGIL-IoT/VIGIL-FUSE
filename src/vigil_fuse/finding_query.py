"""Pure sorting and filtering helpers shared by the CLI and desktop GUI."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TypeVar

FindingRecord = TypeVar("FindingRecord")

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2, "unknown": 3}


def _value(record: object, key: str, default: object = None) -> object:
    if isinstance(record, Mapping):
        return record.get(key, default)
    return getattr(record, key, default)


def _location_value(record: object, key: str) -> object:
    direct = _value(record, key)
    if direct is not None:
        return direct
    location = _value(record, "location")
    return _value(location, key) if location is not None else None


def _text(value: object, default: str = "unknown") -> str:
    return default if value is None else str(value)


def _normalized_text(value: object, default: str = "unknown") -> str:
    return _text(value, default).casefold()


def _component_name(record: object) -> str:
    component = _value(record, "component")
    return _text(_value(component, "name"), "") if component is not None else ""


def _cwe_values(record: object) -> tuple[str, ...]:
    value = _value(record, "cwe", ())
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Iterable):
        return tuple(str(item) for item in value if item is not None)
    return ()


def finding_sort_key(record: object) -> tuple[object, ...]:
    """Return the deterministic review order for a typed finding or report mapping."""
    severity = _normalized_text(_value(record, "severity"))
    confidence = _normalized_text(_value(record, "confidence"))
    line = _location_value(record, "start_line")
    line_number = line if isinstance(line, int) and not isinstance(line, bool) else 2**63 - 1
    rule_id = _text(_value(record, "rule_id"), "")
    file_name = _text(_location_value(record, "file"), "")
    fingerprint = _text(_value(record, "fingerprint"), "")
    finding_id = _text(_value(record, "id"), "")
    return (
        _SEVERITY_ORDER.get(severity, len(_SEVERITY_ORDER)),
        severity,
        _CONFIDENCE_ORDER.get(confidence, len(_CONFIDENCE_ORDER)),
        confidence,
        rule_id.casefold(),
        rule_id,
        file_name.casefold(),
        file_name,
        line_number,
        fingerprint.casefold(),
        fingerprint,
        finding_id.casefold(),
        finding_id,
    )


def sort_findings(findings: Iterable[FindingRecord]) -> list[FindingRecord]:
    """Sort records by canonical severity, confidence, and stable identity fields."""
    return sorted(findings, key=finding_sort_key)


def _searchable_text(record: object) -> str:
    """Fields safe and useful for search; evidence and impact text are intentionally excluded."""
    location = _location_value(record, "file")
    fields = (
        _value(record, "rule_id", ""),
        _value(record, "title", ""),
        _value(record, "analyzer", ""),
        _value(record, "category", ""),
        location,
        *_cwe_values(record),
        _component_name(record),
    )
    return " ".join(str(value) for value in fields if value is not None).casefold()


def _search_matches(needle: str, searchable: str) -> bool:
    terms = needle.casefold().split()
    return all(term in searchable for term in terms)


def filter_findings(
    findings: list[FindingRecord], text: str, field: str, value: str
) -> list[FindingRecord]:
    """Retain the GUI's original single-facet filter contract for both UIs."""
    needle = text.casefold().strip()
    result: list[FindingRecord] = []
    for finding in findings:
        selected = _normalized_text(_value(finding, field, "unknown"))
        if (not needle or _search_matches(needle, _searchable_text(finding))) and (
            value == "all" or selected == value.casefold()
        ):
            result.append(finding)
    return result


def filter_review_findings(
    findings: Iterable[FindingRecord], filters: Mapping[str, str]
) -> list[FindingRecord]:
    """Apply composable review filters to report mappings or typed ScanResult findings."""
    result: list[FindingRecord] = []
    for finding in findings:
        matches = True
        for name, raw_value in filters.items():
            value = raw_value.casefold().strip()
            if not value:
                continue
            if name == "search":
                matches = _search_matches(value, _searchable_text(finding))
            elif name == "rule":
                matches = value == _normalized_text(_value(finding, "rule_id"))
            elif name in {"severity", "confidence", "analyzer", "applicability"}:
                matches = value == _normalized_text(_value(finding, name))
            elif name == "validation":
                matches = value in {
                    _normalized_text(_value(finding, "validation_status")),
                    _normalized_text(_value(finding, "validation_method")),
                }
            elif name == "file":
                matches = value in _normalized_text(_location_value(finding, "file"), "")
            elif name == "cwe":
                matches = any(value in item.casefold() for item in _cwe_values(finding))
            elif name == "component":
                matches = value in _component_name(finding).casefold()
            else:
                raise ValueError(f"Unknown finding filter: {name}")
            if not matches:
                break
        if matches:
            result.append(finding)
    return sort_findings(result)


def paginate_findings(
    findings: list[FindingRecord], page: int, page_size: int = 250
) -> tuple[list[FindingRecord], int, int]:
    """Return one bounded page and clamp its zero-based page index."""
    if page_size < 1:
        raise ValueError("Page size must be positive")
    max_page = max(0, (len(findings) - 1) // page_size)
    current_page = min(max(0, page), max_page)
    start = current_page * page_size
    return findings[start : start + page_size], current_page, max_page
