from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Callable, Generic, Literal, TypeVar

ParseState = Literal["full", "partial", "unparseable", "unsupported", "failed"]
ParseReason = Literal[
    "syntax-error",
    "invalid-source",
    "resource-limit",
    "unsupported-syntax",
    "dependency-unavailable",
    "parser-error",
    "analyzer-error",
    "recovery-error",
]
PARSE_REASONS: tuple[ParseReason, ...] = (
    "syntax-error",
    "invalid-source",
    "resource-limit",
    "unsupported-syntax",
    "dependency-unavailable",
    "parser-error",
    "analyzer-error",
    "recovery-error",
)

PARSE_STATES: tuple[ParseState, ...] = (
    "full",
    "partial",
    "unparseable",
    "unsupported",
    "failed",
)
MAX_PARSE_DIAGNOSTICS_PER_RESULT = 8
MAX_PARSE_DIAGNOSTICS_PER_ANALYZER = 20
MAX_PARSE_PATH_LENGTH = 512
MAX_PARSER_NAME_LENGTH = 80
MAX_DIAGNOSTIC_REASON_LENGTH = 64
MAX_PARSE_MESSAGE_LENGTH = 240
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_DRIVE_PATH = re.compile(r"^[A-Za-z]:")
T = TypeVar("T")


def _safe_path(path: str) -> str:
    normalized = str(path).replace("\\", "/")
    has_drive = bool(_WINDOWS_DRIVE_PATH.match(normalized))
    if has_drive:
        normalized = normalized[2:]
    absolute = normalized.startswith("/") or has_drive
    unsafe_relative = ".." in PurePosixPath(normalized).parts
    if absolute:
        normalized = f"<absolute-path>/{PurePosixPath(normalized).name}"
    elif unsafe_relative:
        parts = [part for part in PurePosixPath(normalized).parts if part not in {"", ".", ".."}]
        normalized = "<outside-root>" + (f"/{'/'.join(parts)}" if parts else "")
    normalized = _CONTROL_CHARACTERS.sub("?", normalized)
    if len(normalized) > MAX_PARSE_PATH_LENGTH:
        normalized = "…" + normalized[-(MAX_PARSE_PATH_LENGTH - 1) :]
    return normalized or "<unknown>"


def _safe_parser(parser: str) -> str:
    value = _CONTROL_CHARACTERS.sub("?", str(parser)).strip()
    return value[:MAX_PARSER_NAME_LENGTH] or "unknown-parser"


@dataclass(frozen=True)
class ParseDiagnostic:
    path: str
    parser: str
    status: ParseState
    reason: ParseReason
    error_count: int = 1
    recovered_regions: int | None = None
    line: int | None = None
    column: int | None = None
    message: str | None = None

    def __post_init__(self) -> None:
        if self.status not in PARSE_STATES:
            raise ValueError(f"unknown parse diagnostic state: {self.status}")
        if self.reason not in PARSE_REASONS:
            raise ValueError(f"unknown parse diagnostic reason: {self.reason}")
        if self.message is not None and not isinstance(self.message, str):
            raise ValueError("parse diagnostic message must be text")

    def to_report_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "path": _safe_path(self.path),
            "parser": _safe_parser(self.parser),
            "status": self.status,
            "reason": self.reason[:MAX_DIAGNOSTIC_REASON_LENGTH],
            "error_count": min(1_000_000_000, max(0, int(self.error_count))),
            "recovered_regions": (
                None
                if self.recovered_regions is None
                else min(1_000_000_000, max(0, int(self.recovered_regions)))
            ),
        }
        if self.line is not None:
            result["line"] = min(1_000_000_000, max(1, int(self.line)))
        if self.column is not None:
            result["column"] = min(1_000_000_000, max(1, int(self.column)))
        if self.message is not None:
            message = _CONTROL_CHARACTERS.sub("?", self.message).strip()
            result["message"] = message[:MAX_PARSE_MESSAGE_LENGTH]
        return result


@dataclass(frozen=True)
class ParseResult(Generic[T]):
    """A parser outcome. Unexpected adapter exceptions must still escape to FUSE."""

    parser: str
    status: ParseState
    value: T | None = None
    diagnostics: tuple[ParseDiagnostic, ...] = ()
    diagnostics_omitted: int = 0

    def __post_init__(self) -> None:
        if self.status not in PARSE_STATES:
            raise ValueError(f"unknown parse state: {self.status}")
        bounded = tuple(self.diagnostics[:MAX_PARSE_DIAGNOSTICS_PER_RESULT])
        omitted = min(
            1_000_000_000,
            max(0, int(self.diagnostics_omitted)) + max(0, len(self.diagnostics) - len(bounded)),
        )
        object.__setattr__(self, "parser", _safe_parser(self.parser))
        object.__setattr__(self, "diagnostics", bounded)
        object.__setattr__(self, "diagnostics_omitted", omitted)

    def to_report_dict(self) -> dict[str, object]:
        return {
            "parser": self.parser,
            "status": self.status,
            "diagnostics": [item.to_report_dict() for item in self.diagnostics],
            "diagnostics_omitted": self.diagnostics_omitted,
        }

    @classmethod
    def full(cls, parser: str, value: T) -> ParseResult[T]:
        return cls(parser=parser, status="full", value=value)

    @classmethod
    def partial(
        cls,
        parser: str,
        value: T | None,
        diagnostics: tuple[ParseDiagnostic, ...],
        *,
        diagnostics_omitted: int = 0,
    ) -> ParseResult[T]:
        return cls(
            parser=parser,
            status="partial",
            value=value,
            diagnostics=diagnostics,
            diagnostics_omitted=diagnostics_omitted,
        )

    @classmethod
    def unparseable(cls, parser: str, diagnostics: tuple[ParseDiagnostic, ...]) -> ParseResult[T]:
        return cls(parser=parser, status="unparseable", diagnostics=diagnostics)

    @classmethod
    def unsupported(cls, parser: str, diagnostics: tuple[ParseDiagnostic, ...]) -> ParseResult[T]:
        return cls(parser=parser, status="unsupported", diagnostics=diagnostics)

    @classmethod
    def failed(
        cls,
        parser: str,
        diagnostic: ParseDiagnostic,
    ) -> ParseResult[T]:
        return cls(parser=parser, status="failed", diagnostics=(diagnostic,))

    @classmethod
    def from_report_dict(cls, data: object) -> ParseResult[None] | None:
        if not isinstance(data, dict):
            return None
        parser = data.get("parser")
        status = data.get("status")
        raw_diagnostics = data.get("diagnostics", [])
        if not isinstance(parser, str) or status not in PARSE_STATES:
            return None
        if not isinstance(raw_diagnostics, list):
            return None
        diagnostics: list[ParseDiagnostic] = []
        for item in raw_diagnostics[:MAX_PARSE_DIAGNOSTICS_PER_RESULT]:
            if not isinstance(item, dict):
                continue
            diag_status = item.get("status")
            reason = item.get("reason")
            if diag_status not in PARSE_STATES or not isinstance(reason, str):
                continue
            path = item.get("path")
            diag_parser = item.get("parser")
            if not isinstance(path, str) or not isinstance(diag_parser, str):
                continue
            message = item.get("message")
            if isinstance(message, str):
                message = message[:MAX_PARSE_MESSAGE_LENGTH]
            else:
                message = None
            diagnostics.append(
                ParseDiagnostic(
                    path=path,
                    parser=diag_parser,
                    status=diag_status,
                    reason=reason if reason in PARSE_REASONS else "parser-error",
                    error_count=_safe_int(item.get("error_count"), 1),
                    recovered_regions=_optional_safe_int(item.get("recovered_regions")),
                    line=_optional_safe_int(item.get("line")),
                    column=_optional_safe_int(item.get("column")),
                    message=message,
                )
            )
        return ParseResult[None](
            parser=parser,
            status=status,
            diagnostics=tuple(diagnostics),
            diagnostics_omitted=_safe_int(data.get("diagnostics_omitted"), 0),
        )


def parse_with(
    *,
    parser: str,
    path: str,
    operation: Callable[[], T],
    input_errors: tuple[type[Exception], ...],
    reason_for: Callable[[Exception], ParseReason],
) -> ParseResult[T]:
    """Classify expected target-input errors without hiding adapter defects."""
    try:
        value = operation()
    except input_errors as error:
        diagnostic = ParseDiagnostic(
            path=path,
            parser=parser,
            status="unparseable",
            reason=reason_for(error),
            error_count=1,
            recovered_regions=0,
            line=getattr(error, "lineno", None),
            column=getattr(error, "offset", None),
        )
        return ParseResult.unparseable(parser, (diagnostic,))
    return ParseResult.full(parser, value)


@dataclass(frozen=True)
class ParseCoverage:
    parser: str
    selected_files: int
    fully_parsed_files: int
    partially_parsed_files: int
    unparseable_files: int
    unsupported_files: int
    failed_files: int
    not_processed_files: int
    diagnostics: tuple[ParseDiagnostic, ...] = ()
    diagnostics_omitted: int = 0

    def to_report_dict(self) -> dict[str, object]:
        return {
            "parser": _safe_parser(self.parser),
            "selected_files": max(0, self.selected_files),
            "fully_parsed_files": max(0, self.fully_parsed_files),
            "partially_parsed_files": max(0, self.partially_parsed_files),
            "unparseable_files": max(0, self.unparseable_files),
            "unsupported_files": max(0, self.unsupported_files),
            "failed_files": max(0, self.failed_files),
            "not_processed_files": max(0, self.not_processed_files),
            "diagnostics": [item.to_report_dict() for item in self.diagnostics],
            "diagnostics_omitted": max(0, self.diagnostics_omitted),
        }


def _safe_int(value: object, default: int) -> int:
    return value if type(value) is int and value >= 0 else default


def _optional_safe_int(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


@dataclass
class ParseCoverageAccumulator:
    parser: str
    max_diagnostics: int = MAX_PARSE_DIAGNOSTICS_PER_ANALYZER
    _counts: Counter[ParseState] = field(default_factory=Counter, init=False)
    _diagnostics: list[ParseDiagnostic] = field(default_factory=list, init=False)
    _diagnostics_omitted: int = field(default=0, init=False)

    def record(self, result: ParseResult[Any]) -> None:
        if result.parser != self.parser:
            raise ValueError("parse result belongs to a different parser")
        self._counts[result.status] += 1
        self._diagnostics_omitted += result.diagnostics_omitted
        for diagnostic in result.diagnostics:
            self._diagnostics.append(diagnostic)
            self._diagnostics.sort(key=_diagnostic_sort_key)
            if len(self._diagnostics) > self.max_diagnostics:
                self._diagnostics.pop()
                self._diagnostics_omitted += 1

    def record_failure(self, path: str, reason: ParseReason = "analyzer-error") -> None:
        self.record(
            ParseResult.failed(
                self.parser,
                ParseDiagnostic(
                    path=path,
                    parser=self.parser,
                    status="failed",
                    reason=reason,
                ),
            )
        )

    def build(self, selected_files: int) -> ParseCoverage:
        selected = max(0, selected_files)
        analyzed = sum(self._counts.values())
        if analyzed > selected:
            raise ValueError("parse outcomes exceed selected file count")
        return ParseCoverage(
            parser=self.parser,
            selected_files=selected,
            fully_parsed_files=self._counts["full"],
            partially_parsed_files=self._counts["partial"],
            unparseable_files=self._counts["unparseable"],
            unsupported_files=self._counts["unsupported"],
            failed_files=self._counts["failed"],
            not_processed_files=selected - analyzed,
            diagnostics=tuple(sorted(self._diagnostics, key=_diagnostic_sort_key)),
            diagnostics_omitted=self._diagnostics_omitted,
        )


def _diagnostic_sort_key(item: ParseDiagnostic) -> tuple[str, str, str, str, int, int]:
    return (
        _safe_path(item.path),
        _safe_parser(item.parser),
        item.status,
        item.reason,
        item.line or 0,
        item.column or 0,
    )
