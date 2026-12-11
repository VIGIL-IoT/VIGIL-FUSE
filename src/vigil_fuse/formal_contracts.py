"""Normalized, immutable contracts for opt-in formal hardware validation."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
from pathlib import PurePosixPath
import re
from types import MappingProxyType
from typing import ClassVar, Literal, Mapping


FormalMethod = Literal["bounded-model-checking", "unbounded-proof"]
_PROPERTY_ID = re.compile(r"FUSE-PROP-[A-Z0-9-]+@[1-9][0-9]*\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,127}\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_REQUIRED_EVIDENCE = (
    "debug-control-path",
    "authorization-guard",
    "clocked-target",
    "synchronous-reset",
)
MAX_FORMAL_ARTIFACT_BYTES = 32 * 1024
_EVIDENCE_KINDS = frozenset(_REQUIRED_EVIDENCE)
_NATIVE_STATUSES = frozenset(
    {
        "SAT",
        "UNSAT",
        "PASS",
        "FAIL",
        "UNKNOWN",
        "TIMEOUT",
        "ERROR",
        "UNSUPPORTED",
        "MODEL_INCOMPLETE",
        "SOLVER_DISAGREEMENT",
    }
)


class FormalOutcome(str, Enum):
    """Meaning of a formal run, independent of backend-native status text."""

    COUNTEREXAMPLE_FOUND = "COUNTEREXAMPLE_FOUND"
    BOUNDED_NO_COUNTEREXAMPLE = "BOUNDED_NO_COUNTEREXAMPLE"
    PROPERTY_PROVEN = "PROPERTY_PROVEN"
    UNKNOWN = "UNKNOWN"
    TIMEOUT = "TIMEOUT"
    UNSUPPORTED = "UNSUPPORTED"
    TOOL_ERROR = "TOOL_ERROR"
    MODEL_INCOMPLETE = "MODEL_INCOMPLETE"
    VALIDATION_CONFLICT = "VALIDATION_CONFLICT"


def _require_text(value: object, field: str, *, maximum: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or _CONTROL.search(value):
        raise ValueError(f"{field} must be non-empty bounded text")
    return value


def _require_identifier(value: object, field: str) -> str:
    text = _require_text(value, field, maximum=128)
    if _IDENTIFIER.fullmatch(text) is None:
        raise ValueError(f"{field} must be a simple RTL identifier")
    return text


def _require_sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{field} must be a lowercase SHA-256 fingerprint")
    return value


def _require_relative_source_path(value: object) -> str:
    text = _require_text(value, "Formal source path", maximum=512).replace("\\", "/")
    path = PurePosixPath(text)
    if text.startswith("/") or re.match(r"^[A-Za-z]:", text) or ".." in path.parts or ":" in text:
        raise ValueError("Formal source path must be root-relative")
    if not path.parts or str(path) == ".":
        raise ValueError("Formal source path must identify a file within the scan root")
    return str(path)


def _require_string_tuple(values: object, field: str, *, max_items: int = 64) -> tuple[str, ...]:
    if not isinstance(values, tuple) or len(values) > max_items:
        raise ValueError(f"{field} must be a bounded tuple")
    if any(
        not isinstance(value, str) or not value or len(value) > 512 or _CONTROL.search(value)
        for value in values
    ):
        raise ValueError(f"{field} contains invalid text")
    if len(set(values)) != len(values):
        raise ValueError(f"{field} must not contain duplicates")
    return values


def _object_fields(
    value: object, required: set[str], *, optional: set[str] | None = None
) -> dict[str, object]:
    allowed = required | (optional or set())
    if (
        not isinstance(value, dict)
        or not required.issubset(value)
        or not set(value).issubset(allowed)
    ):
        raise ValueError("Formal artifact has missing or unknown fields")
    return value


def _string_list(value: object, field: str, *, maximum: int = 64) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{field} must be a bounded list")
    return tuple(_require_text(item, field) for item in value)


def formal_candidate_fingerprint(
    *,
    source_sha256: str,
    module_name: str,
    target_signal: str,
    guard_signal: str,
    clock_signal: str,
    reset_signal: str,
    request_signal: str,
) -> str:
    """Fingerprint the source and exact signals used for one formal candidate."""
    _require_sha256(source_sha256, "Formal source fingerprint")
    for name, value in (
        ("Formal module", module_name),
        ("Formal target", target_signal),
        ("Formal guard", guard_signal),
        ("Formal clock", clock_signal),
        ("Formal reset", reset_signal),
        ("Formal request", request_signal),
    ):
        _require_identifier(value, name)
    material = "\0".join(
        (
            source_sha256,
            module_name,
            target_signal,
            guard_signal,
            clock_signal,
            reset_signal,
            request_signal,
        )
    )
    return hashlib.sha256(
        b"VIGIL-FUSE-FORMAL-CANDIDATE-v1\0" + material.encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class PropertyDefinition:
    """Versioned security intent and applicability contract for one property."""

    property_id: str
    property_version: int
    name: str
    description: str
    security_intent: str
    required_signals: tuple[str, ...]
    required_evidence: tuple[str, ...]
    assumptions: tuple[str, ...]
    supported_methods: tuple[FormalMethod, ...]
    bounded_only: bool
    interpretation: str
    limitations: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.property_id, str)
            or _PROPERTY_ID.fullmatch(self.property_id) is None
        ):
            raise ValueError("Formal property ID must include a stable version suffix")
        if type(self.property_version) is not int or self.property_version < 1:
            raise ValueError("Formal property version must be a positive integer")
        suffix = int(self.property_id.rsplit("@", 1)[1])
        if suffix != self.property_version:
            raise ValueError("Formal property ID and version do not match")
        for field_name in ("name", "description", "security_intent", "interpretation"):
            _require_text(getattr(self, field_name), f"Property {field_name}")
        signals = _require_string_tuple(self.required_signals, "Property required signals")
        evidence = _require_string_tuple(self.required_evidence, "Property required evidence")
        assumptions = _require_string_tuple(self.assumptions, "Property assumptions")
        limitations = _require_string_tuple(self.limitations, "Property limitations")
        if not assumptions or not limitations:
            raise ValueError("Formal property assumptions and limitations must be explicit")
        methods = _require_string_tuple(self.supported_methods, "Property supported methods")
        if signals != ("target", "guard", "clock", "reset"):
            raise ValueError(
                "Debug authorization property requires target, guard, clock, and reset"
            )
        if evidence != _REQUIRED_EVIDENCE:
            raise ValueError(
                "Debug authorization property has an invalid structural evidence contract"
            )
        if methods != ("bounded-model-checking",):
            raise ValueError(
                "Debug authorization property currently supports bounded validation only"
            )
        if type(self.bounded_only) is not bool or not self.bounded_only:
            raise ValueError("Debug authorization property is bounded-only")


_DEBUG_AUTH_PROPERTY = PropertyDefinition(
    property_id="FUSE-PROP-RTL-DEBUG-AUTH@1",
    property_version=1,
    name="Debug enable requires authorization",
    description=(
        "A modeled debug-enable state must not be asserted when the sampled authorization guard is false."
    ),
    security_intent="Prevent the modeled debug path from becoming enabled without its authorization guard.",
    required_signals=("target", "guard", "clock", "reset"),
    required_evidence=_REQUIRED_EVIDENCE,
    assumptions=(
        "One positive-edge clock domain is modeled.",
        "Reset is synchronous and active-low.",
        "The modeled logic uses two-state Boolean values; SystemVerilog X/Z behavior is not represented.",
    ),
    supported_methods=("bounded-model-checking",),
    bounded_only=True,
    interpretation=(
        "A counterexample violates this encoded invariant under the recorded assumptions; "
        "no counterexample within a finite bound is not an unbounded proof."
    ),
    limitations=(
        "Does not establish the selected build, physical interfaces, deployed lifecycle, or exploitability.",
        "Does not model asynchronous reset, multiple clocks, or four-state X/Z semantics.",
    ),
)

PROPERTY_REGISTRY: Mapping[str, PropertyDefinition] = MappingProxyType(
    {_DEBUG_AUTH_PROPERTY.property_id: _DEBUG_AUTH_PROPERTY}
)


def list_property_definitions() -> tuple[PropertyDefinition, ...]:
    """Return a deterministic immutable sequence of catalog entries."""
    return tuple(PROPERTY_REGISTRY[key] for key in sorted(PROPERTY_REGISTRY))


def get_property_definition(property_id: str) -> PropertyDefinition:
    """Return one known property definition or raise ``KeyError``."""
    return PROPERTY_REGISTRY[property_id]


@dataclass(frozen=True)
class StructuralEvidence:
    """One source-bound structural relation used to justify property bindings."""

    kind: Literal[
        "debug-control-path", "authorization-guard", "clocked-target", "synchronous-reset"
    ]
    source_path: str
    source_sha256: str
    candidate_fingerprint: str
    module_name: str
    source_signal: str
    target_signal: str

    def __post_init__(self) -> None:
        if self.kind not in _EVIDENCE_KINDS:
            raise ValueError("Structural evidence kind is unsupported")
        object.__setattr__(self, "source_path", _require_relative_source_path(self.source_path))
        _require_sha256(self.source_sha256, "Structural evidence source fingerprint")
        _require_sha256(self.candidate_fingerprint, "Structural evidence candidate fingerprint")
        _require_identifier(self.module_name, "Structural evidence module")
        _require_identifier(self.source_signal, "Structural evidence source signal")
        _require_identifier(self.target_signal, "Structural evidence target signal")
        if self.source_signal == self.target_signal:
            raise ValueError("Structural evidence must relate distinct signals")


@dataclass(frozen=True)
class PropertyBinding:
    """Exact candidate-to-property signal bindings backed by structural evidence."""

    property_id: str
    candidate_id: str
    candidate_fingerprint: str
    source_path: str
    source_sha256: str
    module_name: str
    target_signal: str
    guard_signal: str
    clock_signal: str
    reset_signal: str
    reset_polarity: Literal["active-low", "active-high"]
    reset_style: Literal["synchronous", "asynchronous"]
    structural_evidence: tuple[StructuralEvidence, ...]
    assumptions: tuple[str, ...]

    def __post_init__(self) -> None:
        definition = get_property_definition(self.property_id)
        _require_text(self.candidate_id, "Formal candidate ID", maximum=128)
        _require_sha256(self.candidate_fingerprint, "Formal candidate fingerprint")
        object.__setattr__(self, "source_path", _require_relative_source_path(self.source_path))
        _require_sha256(self.source_sha256, "Formal source fingerprint")
        _require_identifier(self.module_name, "Formal module")
        for field_name in ("target_signal", "guard_signal", "clock_signal", "reset_signal"):
            _require_identifier(getattr(self, field_name), f"Formal {field_name}")
        if (
            len(
                {
                    self.target_signal,
                    self.guard_signal,
                    self.clock_signal,
                    self.reset_signal,
                }
            )
            != 4
        ):
            raise ValueError("Formal target, guard, clock, and reset bindings must be distinct")
        if self.reset_polarity != "active-low" or self.reset_style != "synchronous":
            raise ValueError("Debug authorization property requires synchronous active-low reset")
        if not isinstance(self.structural_evidence, tuple) or any(
            not isinstance(item, StructuralEvidence) for item in self.structural_evidence
        ):
            raise ValueError("Formal structural evidence must be a tuple of typed evidence")
        observed_kinds = tuple(item.kind for item in self.structural_evidence)
        if len(set(observed_kinds)) != len(observed_kinds):
            raise ValueError("Formal structural evidence must not contain duplicate relations")
        if set(observed_kinds) != set(definition.required_evidence):
            raise ValueError("Formal property requires complete structural evidence")
        expected_sources = {
            "authorization-guard": self.guard_signal,
            "clocked-target": self.clock_signal,
            "synchronous-reset": self.reset_signal,
        }
        for evidence in self.structural_evidence:
            if (
                evidence.source_path.replace("\\", "/") != self.source_path.replace("\\", "/")
                or evidence.source_sha256 != self.source_sha256
                or evidence.candidate_fingerprint != self.candidate_fingerprint
                or evidence.module_name != self.module_name
                or evidence.target_signal != self.target_signal
            ):
                raise ValueError(
                    "Structural evidence source, candidate fingerprint, or target does not match binding"
                )
            expected_source = expected_sources.get(evidence.kind)
            if expected_source is not None and evidence.source_signal != expected_source:
                raise ValueError(
                    f"Structural evidence {evidence.kind} does not match the bound signal"
                )
            if evidence.kind == "debug-control-path" and evidence.source_signal in {
                self.target_signal,
                self.guard_signal,
                self.clock_signal,
                self.reset_signal,
            }:
                raise ValueError(
                    "Structural debug-control evidence must identify a separate request signal"
                )
        request_signal = next(
            item.source_signal
            for item in self.structural_evidence
            if item.kind == "debug-control-path"
        )
        expected_fingerprint = formal_candidate_fingerprint(
            source_sha256=self.source_sha256,
            module_name=self.module_name,
            target_signal=self.target_signal,
            guard_signal=self.guard_signal,
            clock_signal=self.clock_signal,
            reset_signal=self.reset_signal,
            request_signal=request_signal,
        )
        if self.candidate_fingerprint != expected_fingerprint:
            raise ValueError("Formal candidate fingerprint does not match its source and bindings")
        assumptions = _require_string_tuple(self.assumptions, "Formal binding assumptions")
        if not self.assumptions:
            raise ValueError("Formal binding assumptions must be explicit")
        if not set(definition.assumptions).issubset(assumptions):
            raise ValueError("Formal binding must include all property assumptions")

    @classmethod
    def from_dict(cls, value: object) -> PropertyBinding:
        """Decode a strict source-bound property binding."""
        row = _object_fields(
            value,
            {
                "property_id",
                "candidate_id",
                "candidate_fingerprint",
                "source",
                "module",
                "signals",
                "reset",
                "structural_evidence",
                "assumptions",
            },
        )
        property_id = _require_text(row["property_id"], "Formal property ID", maximum=128)
        source = _object_fields(row["source"], {"path", "sha256"})
        signals = _object_fields(row["signals"], {"target", "guard", "clock", "reset"})
        reset = _object_fields(row["reset"], {"polarity", "style"})
        raw_evidence = row["structural_evidence"]
        if not isinstance(raw_evidence, list) or len(raw_evidence) > 4:
            raise ValueError("Formal structural evidence must be a bounded list")
        source_path = _require_relative_source_path(source["path"])
        source_sha256 = _require_sha256(source["sha256"], "Formal source fingerprint")
        candidate_fingerprint = _require_sha256(
            row["candidate_fingerprint"], "Formal candidate fingerprint"
        )
        module_name = _require_identifier(row["module"], "Formal module")
        target_signal = _require_identifier(signals["target"], "Formal target")
        evidence: list[StructuralEvidence] = []
        for raw_item in raw_evidence:
            item = _object_fields(raw_item, {"kind", "source_signal", "target_signal"})
            evidence.append(
                StructuralEvidence(
                    kind=item["kind"],  # type: ignore[arg-type]
                    source_path=source_path,
                    source_sha256=source_sha256,
                    candidate_fingerprint=candidate_fingerprint,
                    module_name=module_name,
                    source_signal=item["source_signal"],  # type: ignore[arg-type]
                    target_signal=item["target_signal"],  # type: ignore[arg-type]
                )
            )
        return cls(
            property_id=property_id,
            candidate_id=row["candidate_id"],  # type: ignore[arg-type]
            candidate_fingerprint=candidate_fingerprint,
            source_path=source_path,
            source_sha256=source_sha256,
            module_name=module_name,
            target_signal=target_signal,
            guard_signal=signals["guard"],  # type: ignore[arg-type]
            clock_signal=signals["clock"],  # type: ignore[arg-type]
            reset_signal=signals["reset"],  # type: ignore[arg-type]
            reset_polarity=reset["polarity"],  # type: ignore[arg-type]
            reset_style=reset["style"],  # type: ignore[arg-type]
            structural_evidence=tuple(evidence),
            assumptions=_string_list(row["assumptions"], "Formal binding assumptions"),
        )

    def to_dict(self) -> dict[str, object]:
        """Serialize only explicit bindings and compact source-bound relations."""
        evidence = sorted(
            self.structural_evidence,
            key=lambda item: (item.kind, item.source_signal, item.target_signal),
        )
        return {
            "property_id": self.property_id,
            "candidate_id": self.candidate_id,
            "candidate_fingerprint": self.candidate_fingerprint,
            "source": {
                "path": _require_relative_source_path(self.source_path),
                "sha256": self.source_sha256,
            },
            "module": self.module_name,
            "signals": {
                "target": self.target_signal,
                "guard": self.guard_signal,
                "clock": self.clock_signal,
                "reset": self.reset_signal,
            },
            "reset": {"polarity": self.reset_polarity, "style": self.reset_style},
            "structural_evidence": [
                {
                    "kind": item.kind,
                    "source_signal": item.source_signal,
                    "target_signal": item.target_signal,
                }
                for item in evidence
            ],
            "assumptions": list(self.assumptions),
        }


def normalize_formal_outcome(
    method: FormalMethod, native_status: str, *, model_complete: bool = True
) -> FormalOutcome:
    """Map native statuses without treating bounded success as a proof."""
    if not model_complete:
        return FormalOutcome.MODEL_INCOMPLETE
    if method not in {"bounded-model-checking", "unbounded-proof"}:
        return FormalOutcome.TOOL_ERROR
    if not isinstance(native_status, str):
        return FormalOutcome.TOOL_ERROR
    status = native_status.strip().upper()
    if status not in _NATIVE_STATUSES:
        return FormalOutcome.TOOL_ERROR
    common = {
        "UNKNOWN": FormalOutcome.UNKNOWN,
        "TIMEOUT": FormalOutcome.TIMEOUT,
        "UNSUPPORTED": FormalOutcome.UNSUPPORTED,
        "MODEL_INCOMPLETE": FormalOutcome.MODEL_INCOMPLETE,
        "SOLVER_DISAGREEMENT": FormalOutcome.VALIDATION_CONFLICT,
    }
    if status in common:
        return common[status]
    if status == "ERROR":
        return FormalOutcome.TOOL_ERROR
    if status in {"SAT", "FAIL"}:
        return FormalOutcome.COUNTEREXAMPLE_FOUND
    if method == "bounded-model-checking" and status in {"UNSAT", "PASS"}:
        return FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE
    if method == "unbounded-proof" and status == "PASS":
        return FormalOutcome.PROPERTY_PROVEN
    return FormalOutcome.TOOL_ERROR


@dataclass(frozen=True)
class FormalBackendRun:
    """One bounded external or custom formal run with native provenance."""

    backend: Literal["custom-smt", "symbiyosys", "spin", "z3", "cvc5"]
    backend_version: str
    method: FormalMethod
    native_status: str
    bound: int | None
    model_fingerprint: str
    assumptions: tuple[str, ...]
    runtime_ms: int
    timeout_ms: int
    model_complete: bool = True
    solver_id: str | None = None
    solver_version: str | None = None
    diagnostic_code: str | None = None
    engine_depth: int | None = None
    yosys_version: str | None = None

    def __post_init__(self) -> None:
        if self.backend not in {"custom-smt", "symbiyosys", "spin", "z3", "cvc5"}:
            raise ValueError("Formal backend identifier is unsupported")
        _require_text(self.backend_version, "Formal backend version", maximum=128)
        if self.method not in {"bounded-model-checking", "unbounded-proof"}:
            raise ValueError("Formal method is unsupported")
        if (
            not isinstance(self.native_status, str)
            or self.native_status.strip().upper() not in _NATIVE_STATUSES
        ):
            raise ValueError("Formal native status is unsupported")
        if self.method == "bounded-model-checking":
            if type(self.bound) is not int or not 1 <= self.bound <= 1000:
                raise ValueError("Bounded formal run requires a bound from 1 through 1000")
        elif self.bound is not None:
            raise ValueError("Unbounded proof run must not declare a finite bound")
        if self.engine_depth is not None:
            if (
                type(self.engine_depth) is not int
                or self.method != "bounded-model-checking"
                or not 1 <= self.engine_depth <= 1001
            ):
                raise ValueError("Formal engine depth is invalid")
            if (
                self.backend != "symbiyosys"
                or self.bound is None
                or self.engine_depth != self.bound + 1
            ):
                raise ValueError("SymbiYosys engine depth must equal the semantic bound plus one")
        elif self.backend == "symbiyosys" and self.method == "bounded-model-checking":
            raise ValueError("SymbiYosys runs must record their engine depth")
        _require_sha256(self.model_fingerprint, "Formal model fingerprint")
        _require_string_tuple(self.assumptions, "Formal backend assumptions")
        if type(self.runtime_ms) is not int or not 0 <= self.runtime_ms <= 300_000:
            raise ValueError("Formal backend runtime is invalid")
        if type(self.timeout_ms) is not int or not 1 <= self.timeout_ms <= 300_000:
            raise ValueError("Formal backend timeout is invalid")
        if type(self.model_complete) is not bool:
            raise ValueError("Formal model-complete flag must be Boolean")
        if self.solver_id is not None:
            _require_text(self.solver_id, "Formal solver ID", maximum=64)
        if self.solver_version is not None:
            _require_text(self.solver_version, "Formal solver version", maximum=128)
        if self.yosys_version is not None:
            _require_text(self.yosys_version, "Yosys version", maximum=256)
        if self.yosys_version is not None and self.backend != "symbiyosys":
            raise ValueError("Yosys version is only valid for a SymbiYosys backend run")
        if self.diagnostic_code is not None:
            _require_text(self.diagnostic_code, "Formal diagnostic code", maximum=128)

    @classmethod
    def from_dict(cls, value: object) -> FormalBackendRun:
        """Decode one backend result and verify its declared normalized outcome."""
        row = _object_fields(
            value,
            {
                "backend",
                "backend_version",
                "solver",
                "method",
                "native_status",
                "outcome",
                "bound",
                "engine_depth",
                "model_fingerprint",
                "assumptions",
                "runtime_ms",
                "timeout_ms",
                "model_complete",
                "diagnostic_code",
                "yosys_version",
            },
        )
        solver = _object_fields(row["solver"], {"id", "version"})
        run = cls(
            backend=_require_text(row["backend"], "Formal backend", maximum=64),  # type: ignore[arg-type]
            backend_version=_require_text(
                row["backend_version"], "Formal backend version", maximum=128
            ),
            method=_require_text(row["method"], "Formal method", maximum=64),  # type: ignore[arg-type]
            native_status=_require_text(row["native_status"], "Formal native status", maximum=64),
            bound=row["bound"],  # type: ignore[arg-type]
            engine_depth=row["engine_depth"],  # type: ignore[arg-type]
            model_fingerprint=_require_sha256(row["model_fingerprint"], "Formal model fingerprint"),
            assumptions=_string_list(row["assumptions"], "Formal backend assumptions"),
            runtime_ms=row["runtime_ms"],  # type: ignore[arg-type]
            timeout_ms=row["timeout_ms"],  # type: ignore[arg-type]
            model_complete=row["model_complete"],  # type: ignore[arg-type]
            solver_id=solver["id"],  # type: ignore[arg-type]
            solver_version=solver["version"],  # type: ignore[arg-type]
            diagnostic_code=row["diagnostic_code"],  # type: ignore[arg-type]
            yosys_version=row["yosys_version"],  # type: ignore[arg-type]
        )
        if row["outcome"] != run.outcome.value:
            raise ValueError("Formal backend declared outcome does not match its native result")
        return run

    @property
    def outcome(self) -> FormalOutcome:
        return normalize_formal_outcome(
            self.method, self.native_status, model_complete=self.model_complete
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "backend_version": self.backend_version,
            "solver": {"id": self.solver_id, "version": self.solver_version},
            "method": self.method,
            "native_status": self.native_status.strip().upper(),
            "outcome": self.outcome.value,
            "bound": self.bound,
            "engine_depth": self.engine_depth,
            "model_fingerprint": self.model_fingerprint,
            "assumptions": list(self.assumptions),
            "runtime_ms": self.runtime_ms,
            "timeout_ms": self.timeout_ms,
            "model_complete": self.model_complete,
            "diagnostic_code": self.diagnostic_code,
            "yosys_version": self.yosys_version,
        }


FormalTraceScalar = Literal["0", "1", "x", "z"]


@dataclass(frozen=True)
class FormalTraceSample:
    """One scalar property state sampled at a formal engine cycle."""

    step: int
    target: FormalTraceScalar
    guard: FormalTraceScalar
    reset: FormalTraceScalar

    def __post_init__(self) -> None:
        if type(self.step) is not int or not 0 <= self.step <= 1000:
            raise ValueError("Formal trace step is invalid")
        for field_name in ("target", "guard", "reset"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or value not in {"0", "1", "x", "z"}:
                raise ValueError(f"Formal trace {field_name} must be a four-state scalar")

    def to_dict(self) -> dict[str, object]:
        return {
            "step": self.step,
            "target": self.target,
            "guard": self.guard,
            "reset": self.reset,
        }

    @classmethod
    def from_dict(cls, value: object) -> FormalTraceSample:
        row = _object_fields(value, {"step", "target", "guard", "reset"})
        return cls(
            step=row["step"],  # type: ignore[arg-type]
            target=row["target"],  # type: ignore[arg-type]
            guard=row["guard"],  # type: ignore[arg-type]
            reset=row["reset"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class FormalTraceSummary:
    """Small deterministic trace excerpt, with no retained VCD or tool paths."""

    trace_sha256: str
    samples: tuple[FormalTraceSample, ...]
    violation_step: int
    trace_format: ClassVar[str] = "fuse-sby-vcd-scalar-1"

    def __post_init__(self) -> None:
        _require_sha256(self.trace_sha256, "Formal trace fingerprint")
        if (
            not isinstance(self.samples, tuple)
            or not 2 <= len(self.samples) <= 12
            or any(not isinstance(sample, FormalTraceSample) for sample in self.samples)
        ):
            raise ValueError("Formal trace summary requires two through twelve typed samples")
        if tuple(sample.step for sample in self.samples) != tuple(range(len(self.samples))):
            raise ValueError("Formal trace samples must start at zero and be contiguous")
        if type(self.violation_step) is not int or not 1 <= self.violation_step < len(self.samples):
            raise ValueError("Formal trace violation step is invalid")
        current = self.samples[self.violation_step]
        previous = self.samples[self.violation_step - 1]
        if current.target != "1" or previous.guard != "0":
            raise ValueError("Formal trace does not demonstrate the bound authorization violation")
        first_violation = next(
            (
                sample.step
                for sample in self.samples[1:]
                if sample.target == "1" and self.samples[sample.step - 1].guard == "0"
            ),
            None,
        )
        if first_violation != self.violation_step:
            raise ValueError("Formal trace must identify its first property violation")

    @property
    def cycle_count(self) -> int:
        return len(self.samples)

    def to_dict(self) -> dict[str, object]:
        return {
            "format": self.trace_format,
            "sha256": self.trace_sha256,
            "cycle_count": self.cycle_count,
            "violation_step": self.violation_step,
            "samples": [sample.to_dict() for sample in self.samples],
        }

    @classmethod
    def from_dict(cls, value: object) -> FormalTraceSummary:
        row = _object_fields(
            value, {"format", "sha256", "cycle_count", "violation_step", "samples"}
        )
        if row["format"] != cls.trace_format:
            raise ValueError("Formal trace format is unsupported")
        if type(row["cycle_count"]) is not int:
            raise ValueError("Formal trace cycle count must be an integer")
        raw_samples = row["samples"]
        if not isinstance(raw_samples, list) or len(raw_samples) > 12:
            raise ValueError("Formal trace samples must be a bounded list")
        trace = cls(
            trace_sha256=_require_sha256(row["sha256"], "Formal trace fingerprint"),
            samples=tuple(FormalTraceSample.from_dict(item) for item in raw_samples),
            violation_step=row["violation_step"],  # type: ignore[arg-type]
        )
        if row["cycle_count"] != trace.cycle_count:
            raise ValueError("Formal trace declared cycle count does not match its samples")
        return trace


@dataclass(frozen=True)
class FormalValidationArtifact:
    """Stable, source-minimal record of a property validation and backend runs."""

    schema_version: ClassVar[str] = "fuse-formal-validation-2"
    validation_id: str
    binding: PropertyBinding
    model_fingerprint: str
    backend_runs: tuple[FormalBackendRun, ...]
    limitations: tuple[str, ...] = ()
    finding_fingerprint: str | None = None
    trace: FormalTraceSummary | None = None

    def __post_init__(self) -> None:
        _require_text(self.validation_id, "Formal validation ID", maximum=128)
        if not isinstance(self.binding, PropertyBinding):
            raise ValueError("Formal validation artifact requires an exact property binding")
        _require_sha256(self.model_fingerprint, "Formal artifact model fingerprint")
        if (
            not isinstance(self.backend_runs, tuple)
            or not self.backend_runs
            or len(self.backend_runs) > 8
            or any(not isinstance(run, FormalBackendRun) for run in self.backend_runs)
        ):
            raise ValueError("Formal artifact requires one through eight typed backend runs")
        if any(run.model_fingerprint != self.model_fingerprint for run in self.backend_runs):
            raise ValueError("Formal backend runs must share the artifact model fingerprint")
        definition = get_property_definition(self.binding.property_id)
        if any(run.method not in definition.supported_methods for run in self.backend_runs):
            raise ValueError("Formal backend method is not supported by property")
        binding_assumptions = set(self.binding.assumptions)
        if any(not binding_assumptions.issubset(set(run.assumptions)) for run in self.backend_runs):
            raise ValueError("Formal backend run must preserve property assumptions")
        if self.trace is not None:
            if not isinstance(self.trace, FormalTraceSummary):
                raise ValueError("Formal artifact trace must be a normalized scalar summary")
            if not any(
                run.outcome is FormalOutcome.COUNTEREXAMPLE_FOUND for run in self.backend_runs
            ):
                raise ValueError("Formal trace summary requires a counterexample backend result")
        if self.finding_fingerprint is not None:
            _require_sha256(self.finding_fingerprint, "Formal finding fingerprint")
        _require_string_tuple(self.limitations, "Formal artifact limitations")
        ordered = tuple(
            sorted(
                self.backend_runs,
                key=lambda run: (run.backend, run.solver_id or "", run.method, run.backend_version),
            )
        )
        object.__setattr__(self, "backend_runs", ordered)

    @classmethod
    def from_dict(cls, value: object) -> FormalValidationArtifact:
        """Decode a bounded, strict v2 artifact and verify duplicated envelope fields."""
        row = _object_fields(
            value,
            {
                "schema_version",
                "validation_id",
                "candidate",
                "property",
                "source",
                "model_fingerprint",
                "binding",
                "backend_runs",
                "outcome",
                "interpretation",
                "limitations",
            },
            optional={"finding_fingerprint", "trace"},
        )
        try:
            encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
            if len(encoded.encode("utf-8")) > MAX_FORMAL_ARTIFACT_BYTES:
                raise ValueError("Formal artifact exceeds its byte limit")
        except (TypeError, UnicodeError, RecursionError) as error:
            raise ValueError("Formal artifact must be bounded JSON data") from error
        if row["schema_version"] != cls.schema_version:
            raise ValueError("Formal artifact schema version is unsupported")
        binding = PropertyBinding.from_dict(row["binding"])
        candidate = _object_fields(row["candidate"], {"id", "fingerprint"})
        property_row = _object_fields(row["property"], {"id", "version"})
        source = _object_fields(row["source"], {"path", "sha256"})
        definition = get_property_definition(binding.property_id)
        if (
            _require_text(candidate["id"], "Formal candidate ID", maximum=128)
            != binding.candidate_id
            or _require_sha256(candidate["fingerprint"], "Formal candidate fingerprint")
            != binding.candidate_fingerprint
        ):
            raise ValueError("Formal artifact candidate envelope does not match its binding")
        if (
            property_row["id"] != definition.property_id
            or type(property_row["version"]) is not int
            or property_row["version"] != definition.property_version
        ):
            raise ValueError("Formal artifact property envelope does not match its binding")
        if (
            _require_relative_source_path(source["path"]) != binding.source_path
            or _require_sha256(source["sha256"], "Formal source fingerprint")
            != binding.source_sha256
        ):
            raise ValueError("Formal artifact source envelope does not match its binding")
        raw_runs = row["backend_runs"]
        if not isinstance(raw_runs, list) or not 1 <= len(raw_runs) <= 8:
            raise ValueError("Formal artifact backend runs must be a bounded list")
        limitations = _string_list(row["limitations"], "Formal artifact limitations")
        trace = FormalTraceSummary.from_dict(row["trace"]) if "trace" in row else None
        artifact = cls(
            validation_id=_require_text(row["validation_id"], "Formal validation ID", maximum=128),
            binding=binding,
            model_fingerprint=_require_sha256(
                row["model_fingerprint"], "Formal artifact model fingerprint"
            ),
            backend_runs=tuple(FormalBackendRun.from_dict(item) for item in raw_runs),
            limitations=limitations,
            finding_fingerprint=(
                _require_sha256(row["finding_fingerprint"], "Formal finding fingerprint")
                if "finding_fingerprint" in row
                else None
            ),
            trace=trace,
        )
        if row["outcome"] != artifact.outcome.value:
            raise ValueError("Formal artifact declared outcome does not match backend results")
        if (
            _require_text(row["interpretation"], "Formal artifact interpretation")
            != definition.interpretation
        ):
            raise ValueError("Formal artifact interpretation does not match its property version")
        if artifact.to_dict() != value:
            raise ValueError("Formal artifact is not in canonical serialized form")
        return artifact

    @property
    def outcome(self) -> FormalOutcome:
        outcomes = {run.outcome for run in self.backend_runs}
        if FormalOutcome.VALIDATION_CONFLICT in outcomes:
            return FormalOutcome.VALIDATION_CONFLICT
        if FormalOutcome.MODEL_INCOMPLETE in outcomes:
            return FormalOutcome.MODEL_INCOMPLETE
        if FormalOutcome.COUNTEREXAMPLE_FOUND in outcomes and outcomes.intersection(
            {FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE, FormalOutcome.PROPERTY_PROVEN}
        ):
            return FormalOutcome.VALIDATION_CONFLICT
        if FormalOutcome.PROPERTY_PROVEN in outcomes:
            return FormalOutcome.PROPERTY_PROVEN
        for outcome in (
            FormalOutcome.COUNTEREXAMPLE_FOUND,
            FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE,
            FormalOutcome.UNSUPPORTED,
            FormalOutcome.TIMEOUT,
            FormalOutcome.TOOL_ERROR,
            FormalOutcome.UNKNOWN,
        ):
            if outcome in outcomes:
                return outcome
        return FormalOutcome.UNKNOWN

    def to_dict(self) -> dict[str, object]:
        definition = get_property_definition(self.binding.property_id)
        limitations = tuple(dict.fromkeys((*definition.limitations, *self.limitations)))
        result: dict[str, object] = {
            "schema_version": self.schema_version,
            "validation_id": self.validation_id,
            "candidate": {
                "id": self.binding.candidate_id,
                "fingerprint": self.binding.candidate_fingerprint,
            },
            "property": {
                "id": definition.property_id,
                "version": definition.property_version,
            },
            "source": {
                "path": _require_relative_source_path(self.binding.source_path),
                "sha256": self.binding.source_sha256,
            },
            "model_fingerprint": self.model_fingerprint,
            "binding": self.binding.to_dict(),
            "backend_runs": [run.to_dict() for run in self.backend_runs],
            "outcome": self.outcome.value,
            "interpretation": definition.interpretation,
            "limitations": list(limitations),
        }
        if self.finding_fingerprint is not None:
            result["finding_fingerprint"] = self.finding_fingerprint
        if self.trace is not None:
            result["trace"] = self.trace.to_dict()
        return result
