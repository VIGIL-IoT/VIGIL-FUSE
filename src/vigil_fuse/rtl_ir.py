"""Parser-neutral RTL syntax and structural facts owned by FUSE."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import PurePosixPath
import re

MAX_RTL_IR_TEXT = 512
MAX_RTL_IR_FACTS_PER_UNIT = 1000
MAX_RTL_IR_TOKENS_PER_UNIT = 200_000
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SCALAR = str | int | float | bool | None | tuple[str, ...]


def _bounded_text(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_RTL_IR_TEXT
        or _CONTROL.search(value)
    ):
        raise ValueError(f"RTL IR {field} must be non-empty bounded text")
    return value


@dataclass(frozen=True, order=True)
class RTLSourceLocation:
    """A one-based source coordinate whose path is relative to the scan root."""

    path: str
    line: int
    column: int

    def __post_init__(self) -> None:
        normalized = self.path.replace("\\", "/") if isinstance(self.path, str) else ""
        parsed = PurePosixPath(normalized)
        if (
            not normalized
            or len(normalized) > MAX_RTL_IR_TEXT
            or normalized.startswith("/")
            or _WINDOWS_DRIVE.match(normalized)
            or ":" in normalized
            or ".." in parsed.parts
            or _CONTROL.search(normalized)
        ):
            raise ValueError("RTL IR source path must be root-relative")
        if not isinstance(self.line, int) or isinstance(self.line, bool) or self.line < 1:
            raise ValueError("RTL IR source line must be a positive integer")
        if not isinstance(self.column, int) or isinstance(self.column, bool) or self.column < 1:
            raise ValueError("RTL IR source column must be a positive integer")
        object.__setattr__(self, "path", str(parsed))

    def to_report_dict(self) -> dict[str, object]:
        return {"path": self.path, "line": self.line, "column": self.column}


@dataclass(frozen=True)
class RTLToken:
    """A parser-independent token with no reference to a third-party parse tree."""

    text: str
    kind: str
    location: RTLSourceLocation
    conditional: bool = False

    def __post_init__(self) -> None:
        _bounded_text(self.text, "token text")
        _bounded_text(self.kind, "token kind")
        if not isinstance(self.location, RTLSourceLocation):
            raise ValueError("RTL IR token location must be an RTLSourceLocation")
        if not isinstance(self.conditional, bool):
            raise ValueError("RTL IR conditional flag must be boolean")


@dataclass(frozen=True)
class RTLUnitSyntax:
    """The bounded source span and tokens for one module, interface, package, or program."""

    kind: str
    name: str
    location: RTLSourceLocation
    header: tuple[RTLToken, ...]
    body: tuple[RTLToken, ...]

    def __post_init__(self) -> None:
        _bounded_text(self.kind, "unit kind")
        _bounded_text(self.name, "unit name")
        tokens = (*self.header, *self.body)
        if len(tokens) > MAX_RTL_IR_TOKENS_PER_UNIT:
            raise ValueError("RTL IR unit token limit exceeded")
        if any(token.location.path != self.location.path for token in tokens):
            raise ValueError("RTL IR unit token paths must match the unit path")


@dataclass(frozen=True)
class RTLFact:
    """One bounded, normalized structural fact with scalar, non-expression attributes."""

    kind: str
    name: str
    location: RTLSourceLocation
    attributes: tuple[tuple[str, _SCALAR], ...] = ()

    def __post_init__(self) -> None:
        _bounded_text(self.kind, "fact kind")
        _bounded_text(self.name, "fact name")
        if len(self.attributes) > 32:
            raise ValueError("RTL IR fact attribute limit exceeded")
        seen: set[str] = set()
        for key, value in self.attributes:
            _bounded_text(key, "attribute name")
            if key in seen:
                raise ValueError("RTL IR fact attribute names must be unique")
            seen.add(key)
            if isinstance(value, str):
                _bounded_text(value, "attribute value")
            elif isinstance(value, tuple):
                if len(value) > 100 or any(not isinstance(item, str) for item in value):
                    raise ValueError("RTL IR string-list attribute exceeds its limit")
                for item in value:
                    _bounded_text(item, "attribute value")
            elif isinstance(value, float) and not math.isfinite(value):
                raise ValueError("RTL IR numeric attributes must be finite")
            elif value is not None and not isinstance(value, (bool, int, float)):
                raise ValueError("RTL IR attributes must contain JSON scalar values")
        object.__setattr__(self, "attributes", tuple(sorted(self.attributes)))

    def to_report_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "name": self.name,
            "location": self.location.to_report_dict(),
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True)
class RTLUnitIR:
    """FUSE-owned RTL facts shared by parser adapters and evidence extraction."""

    syntax: RTLUnitSyntax
    facts: tuple[RTLFact, ...] = ()
    evidence: tuple[RTLFact, ...] = ()

    def __post_init__(self) -> None:
        if len(self.facts) + len(self.evidence) > MAX_RTL_IR_FACTS_PER_UNIT:
            raise ValueError("RTL IR fact limit exceeded")
        expected_path = self.syntax.location.path
        if any(fact.location.path != expected_path for fact in (*self.facts, *self.evidence)):
            raise ValueError("RTL IR facts must refer to the unit source path")

    def to_report_dict(self) -> dict[str, object]:
        ordered_facts = sorted(
            self.facts,
            key=lambda fact: (
                fact.kind,
                fact.name,
                fact.location.line,
                fact.location.column,
                repr(fact.attributes),
            ),
        )
        ordered_evidence = sorted(
            self.evidence,
            key=lambda fact: (
                fact.kind,
                fact.name,
                fact.location.line,
                fact.location.column,
                repr(fact.attributes),
            ),
        )
        return {
            "kind": self.syntax.kind,
            "name": self.syntax.name,
            "location": self.syntax.location.to_report_dict(),
            "facts": [fact.to_report_dict() for fact in ordered_facts],
            "evidence": [fact.to_report_dict() for fact in ordered_evidence],
        }


@dataclass(frozen=True)
class RTLFileIR:
    """Bounded parser-neutral tokens and top-level design units for one RTL file."""

    path: str
    tokens: tuple[RTLToken, ...]
    directives: tuple[RTLToken, ...]
    units: tuple[RTLUnitSyntax, ...]
    omitted_units: int = 0

    def __post_init__(self) -> None:
        source = RTLSourceLocation(self.path, 1, 1)
        object.__setattr__(self, "path", source.path)
        if len(self.tokens) > MAX_RTL_IR_TOKENS_PER_UNIT:
            raise ValueError("RTL IR file token limit exceeded")
        if len(self.units) > 500:
            raise ValueError("RTL IR file unit limit exceeded")
        if self.omitted_units < 0:
            raise ValueError("RTL IR omitted unit count cannot be negative")
        if any(token.location.path != self.path for token in (*self.tokens, *self.directives)):
            raise ValueError("RTL IR file tokens must use the file's root-relative path")
        if any(unit.location.path != self.path for unit in self.units):
            raise ValueError("RTL IR units must use the file's root-relative path")
