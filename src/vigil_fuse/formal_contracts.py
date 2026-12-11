"""Normalized, immutable contracts for opt-in formal hardware validation."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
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
        assumptions = _require_string_tuple(self.assumptions, "Formal binding assumptions")
        if not self.assumptions:
            raise ValueError("Formal binding assumptions must be explicit")
        if not set(definition.assumptions).issubset(assumptions):
            raise ValueError("Formal binding must include all property assumptions")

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
            if not any(run.outcome is FormalOutcome.COUNTEREXAMPLE_FOUND for run in self.backend_runs):
                raise ValueError("Formal trace summary requires a counterexample backend result")
        if self.finding_fingerprint is not None:
            _require_sha256(self.finding_fingerprint, "Formal finding fingerprint")
            if self.finding_fingerprint != self.binding.candidate_fingerprint:
                raise ValueError("Formal finding fingerprint does not match the candidate binding")
        _require_string_tuple(self.limitations, "Formal artifact limitations")
        ordered = tuple(
            sorted(
                self.backend_runs,
                key=lambda run: (run.backend, run.solver_id or "", run.method, run.backend_version),
            )
        )
        object.__setattr__(self, "backend_runs", ordered)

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
