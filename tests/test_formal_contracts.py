import copy
import hashlib
from dataclasses import FrozenInstanceError, replace
import json
from pathlib import Path

import pytest

from vigil_fuse.formal_contracts import (
    FormalBackendRun,
    FormalOutcome,
    FormalTraceSample,
    FormalTraceSummary,
    FormalValidationArtifact,
    PropertyBinding,
    StructuralEvidence,
    get_property_definition,
    list_property_definitions,
    normalize_formal_outcome,
)


PROPERTY_ID = "FUSE-PROP-RTL-DEBUG-AUTH@1"
SOURCE_PATH = "rtl/debug_control.sv"
SOURCE_SHA256 = "a" * 64


def _candidate_fingerprint(
    source_sha256: str = SOURCE_SHA256,
    module: str = "debug_control",
    target: str = "debug_enable",
    guard: str = "auth_ok",
    clock: str = "clk",
    reset: str = "rst_n",
    request: str = "debug_req",
) -> str:
    material = "\0".join((source_sha256, module, target, guard, clock, reset, request))
    return hashlib.sha256(
        b"VIGIL-FUSE-FORMAL-CANDIDATE-v1\0" + material.encode("utf-8")
    ).hexdigest()


CANDIDATE_FINGERPRINT = _candidate_fingerprint()
MODEL_FINGERPRINT = "c" * 64


def _structural_evidence() -> tuple[StructuralEvidence, ...]:
    common = {
        "source_path": SOURCE_PATH,
        "source_sha256": SOURCE_SHA256,
        "candidate_fingerprint": CANDIDATE_FINGERPRINT,
        "module_name": "debug_control",
    }
    return (
        StructuralEvidence(
            **common,
            kind="debug-control-path",
            source_signal="debug_req",
            target_signal="debug_enable",
        ),
        StructuralEvidence(
            **common,
            kind="authorization-guard",
            source_signal="auth_ok",
            target_signal="debug_enable",
        ),
        StructuralEvidence(
            **common,
            kind="clocked-target",
            source_signal="clk",
            target_signal="debug_enable",
        ),
        StructuralEvidence(
            **common,
            kind="synchronous-reset",
            source_signal="rst_n",
            target_signal="debug_enable",
        ),
    )


def _binding(**overrides: object) -> PropertyBinding:
    values: dict[str, object] = {
        "property_id": PROPERTY_ID,
        "candidate_id": "FUSE-RTL-002:rtl/debug_control.sv:8",
        "candidate_fingerprint": CANDIDATE_FINGERPRINT,
        "source_path": SOURCE_PATH,
        "source_sha256": SOURCE_SHA256,
        "module_name": "debug_control",
        "target_signal": "debug_enable",
        "guard_signal": "auth_ok",
        "clock_signal": "clk",
        "reset_signal": "rst_n",
        "reset_polarity": "active-low",
        "reset_style": "synchronous",
        "structural_evidence": _structural_evidence(),
        "assumptions": get_property_definition(PROPERTY_ID).assumptions,
    }
    values.update(overrides)
    return PropertyBinding(**values)  # type: ignore[arg-type]


def _run(
    *,
    method: str = "bounded-model-checking",
    native_status: str = "PASS",
    model_complete: bool = True,
    engine_depth: int | None = None,
    yosys_version: str | None = None,
) -> FormalBackendRun:
    return FormalBackendRun(
        backend="symbiyosys",
        backend_version="0.61",
        solver_id="z3",
        solver_version="5.5.0",
        method=method,
        native_status=native_status,
        bound=4 if method == "bounded-model-checking" else None,
        model_fingerprint=MODEL_FINGERPRINT,
        assumptions=get_property_definition(PROPERTY_ID).assumptions,
        runtime_ms=12,
        timeout_ms=5000,
        model_complete=model_complete,
        engine_depth=(
            engine_depth
            if engine_depth is not None
            else 5
            if method == "bounded-model-checking"
            else None
        ),
        yosys_version=yosys_version,
    )


def test_property_catalog_is_versioned_sorted_and_has_falsifiable_metadata() -> None:
    definitions = list_property_definitions()
    identifiers = tuple(definition.property_id for definition in definitions)

    assert identifiers == tuple(sorted(identifiers))
    assert identifiers == (PROPERTY_ID,)
    definition = get_property_definition(PROPERTY_ID)
    assert definition.property_version == 1
    assert definition.required_signals == ("target", "guard", "clock", "reset")
    assert definition.required_evidence == (
        "debug-control-path",
        "authorization-guard",
        "clocked-target",
        "synchronous-reset",
    )
    assert definition.supported_methods == ("bounded-model-checking",)
    assert definition.bounded_only is True
    assert definition.assumptions
    assert definition.limitations


def test_binding_keeps_exact_signal_and_candidate_evidence_bindings() -> None:
    binding = _binding()

    assert binding.property_id == PROPERTY_ID
    assert binding.target_signal == "debug_enable"
    assert binding.guard_signal == "auth_ok"
    assert binding.clock_signal == "clk"
    assert binding.reset_signal == "rst_n"
    assert {evidence.kind for evidence in binding.structural_evidence} == set(
        get_property_definition(PROPERTY_ID).required_evidence
    )
    assert all(
        evidence.candidate_fingerprint == CANDIDATE_FINGERPRINT
        for evidence in binding.structural_evidence
    )


def test_binding_rejects_candidate_hash_not_derived_from_its_bound_source_and_signals() -> None:
    wrong_hash = _candidate_fingerprint(guard="other_auth")
    evidence = tuple(
        replace(item, candidate_fingerprint=wrong_hash) for item in _structural_evidence()
    )

    with pytest.raises(ValueError, match="candidate fingerprint does not match"):
        _binding(candidate_fingerprint=wrong_hash, structural_evidence=evidence)


def test_binding_rejects_name_only_candidates_without_structural_evidence() -> None:
    with pytest.raises(ValueError, match="structural evidence"):
        _binding(structural_evidence=())


def test_binding_rejects_mismatched_candidate_or_source_evidence() -> None:
    evidence = list(_structural_evidence())
    evidence[1] = replace(evidence[1], source_signal="other_auth")

    with pytest.raises(ValueError, match="authorization-guard"):
        _binding(structural_evidence=tuple(evidence))

    evidence = list(_structural_evidence())
    evidence[0] = replace(evidence[0], candidate_fingerprint="d" * 64)
    with pytest.raises(ValueError, match="candidate fingerprint"):
        _binding(structural_evidence=tuple(evidence))

    evidence = list(_structural_evidence())
    evidence[0] = replace(evidence[0], source_path="rtl/other_design.sv")
    with pytest.raises(ValueError, match="does not match binding"):
        _binding(structural_evidence=tuple(evidence))


def test_binding_requires_property_assumptions_to_be_explicit() -> None:
    with pytest.raises(ValueError, match="property assumptions"):
        _binding(assumptions=("One positive-edge clock domain is modeled.",))


def test_debug_authorization_property_rejects_unmodeled_reset_semantics() -> None:
    with pytest.raises(ValueError, match="synchronous active-low reset"):
        _binding(reset_style="asynchronous")


@pytest.mark.parametrize(
    ("method", "native_status", "expected"),
    [
        ("bounded-model-checking", "PASS", FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE),
        ("bounded-model-checking", "UNSAT", FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE),
        ("bounded-model-checking", "FAIL", FormalOutcome.COUNTEREXAMPLE_FOUND),
        ("bounded-model-checking", "SAT", FormalOutcome.COUNTEREXAMPLE_FOUND),
        ("unbounded-proof", "PASS", FormalOutcome.PROPERTY_PROVEN),
        ("unbounded-proof", "FAIL", FormalOutcome.COUNTEREXAMPLE_FOUND),
        ("bounded-model-checking", "UNKNOWN", FormalOutcome.UNKNOWN),
        ("bounded-model-checking", "TIMEOUT", FormalOutcome.TIMEOUT),
        ("bounded-model-checking", "UNSUPPORTED", FormalOutcome.UNSUPPORTED),
        ("bounded-model-checking", "ERROR", FormalOutcome.TOOL_ERROR),
        (
            "bounded-model-checking",
            "SOLVER_DISAGREEMENT",
            FormalOutcome.VALIDATION_CONFLICT,
        ),
    ],
)
def test_native_status_normalization_preserves_bounded_vs_proof_semantics(
    method: str, native_status: str, expected: FormalOutcome
) -> None:
    assert normalize_formal_outcome(method, native_status) is expected


def test_incomplete_model_cannot_normalize_to_a_favorable_result() -> None:
    assert (
        normalize_formal_outcome("bounded-model-checking", "PASS", model_complete=False)
        is FormalOutcome.MODEL_INCOMPLETE
    )
    assert _run(model_complete=False).outcome is FormalOutcome.MODEL_INCOMPLETE


def test_formal_backend_run_rejects_missing_bound_and_invalid_fingerprints() -> None:
    with pytest.raises(ValueError, match="bound"):
        replace(_run(), bound=None)
    with pytest.raises(ValueError, match="fingerprint"):
        replace(_run(), model_fingerprint="not-a-hash")


def test_artifact_serialization_is_deterministic_and_keeps_relative_source_only() -> None:
    artifact = FormalValidationArtifact(
        validation_id="fva-001",
        binding=_binding(),
        model_fingerprint=MODEL_FINGERPRINT,
        backend_runs=(_run(),),
        limitations=("A bounded result is not an unbounded proof.",),
    )

    assert artifact.to_dict() == artifact.to_dict()
    assert artifact.outcome is FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE
    serialized = artifact.to_dict()
    assert serialized["schema_version"] == "fuse-formal-validation-2"
    assert serialized["source"]["path"] == SOURCE_PATH  # type: ignore[index]
    assert "C:\\" not in str(serialized)
    with pytest.raises(FrozenInstanceError):
        artifact.model_fingerprint = "d" * 64  # type: ignore[misc]


def test_finding_fingerprint_is_independent_of_formal_candidate_fingerprint() -> None:
    finding_fingerprint = "f" * 64
    artifact = FormalValidationArtifact(
        validation_id="fva-finding-binding",
        binding=_binding(),
        model_fingerprint=MODEL_FINGERPRINT,
        backend_runs=(_run(),),
        finding_fingerprint=finding_fingerprint,
    )

    assert finding_fingerprint != artifact.binding.candidate_fingerprint
    assert artifact.to_dict()["finding_fingerprint"] == finding_fingerprint


def test_formal_artifact_decoder_roundtrips_and_rejects_unknown_fields() -> None:
    artifact = FormalValidationArtifact(
        validation_id="fva-decode",
        binding=_binding(),
        model_fingerprint=MODEL_FINGERPRINT,
        backend_runs=(_run(),),
    )
    decoder = getattr(FormalValidationArtifact, "from_dict", None)
    assert callable(decoder), "FormalValidationArtifact.from_dict must validate serialized input"
    if not callable(decoder):
        return

    document = artifact.to_dict()
    assert decoder(document).to_dict() == document

    with_unknown = copy.deepcopy(document)
    with_unknown["unexpected"] = True
    with pytest.raises(ValueError, match="unknown|fields"):
        decoder(with_unknown)

    nested_unknown = copy.deepcopy(document)
    nested_unknown["binding"]["unexpected"] = True  # type: ignore[index]
    with pytest.raises(ValueError, match="unknown|fields"):
        decoder(nested_unknown)


def test_artifact_detects_conflicting_definitive_backend_results() -> None:
    artifact = FormalValidationArtifact(
        validation_id="fva-conflict",
        binding=_binding(),
        model_fingerprint=MODEL_FINGERPRINT,
        backend_runs=(
            _run(native_status="PASS"),
            replace(
                _run(native_status="FAIL"),
                backend="z3",
                backend_version="5.5.0",
                engine_depth=None,
            ),
        ),
    )

    assert artifact.outcome is FormalOutcome.VALIDATION_CONFLICT


def test_artifact_rejects_method_or_assumption_drift_from_property_contract() -> None:
    unbounded = _run(method="unbounded-proof", native_status="PASS")
    with pytest.raises(ValueError, match="not supported by property"):
        FormalValidationArtifact(
            validation_id="fva-invalid-method",
            binding=_binding(),
            model_fingerprint=MODEL_FINGERPRINT,
            backend_runs=(unbounded,),
        )

    incomplete_assumptions = replace(
        _run(), assumptions=(get_property_definition(PROPERTY_ID).assumptions[0],)
    )
    with pytest.raises(ValueError, match="must preserve property assumptions"):
        FormalValidationArtifact(
            validation_id="fva-missing-assumption",
            binding=_binding(),
            model_fingerprint=MODEL_FINGERPRINT,
            backend_runs=(incomplete_assumptions,),
        )


def test_sby_artifact_schema_preserves_versions_depth_assumptions_and_trace_digest() -> None:
    trace = FormalTraceSummary(
        trace_sha256="e" * 64,
        samples=(
            FormalTraceSample(step=0, target="0", guard="0", reset="0"),
            FormalTraceSample(step=1, target="1", guard="0", reset="1"),
        ),
        violation_step=1,
    )
    artifact = FormalValidationArtifact(
        validation_id="fva-schema-sby",
        binding=_binding(),
        model_fingerprint=MODEL_FINGERPRINT,
        backend_runs=(
            _run(
                native_status="FAIL",
                engine_depth=5,
                yosys_version="Yosys 0.71",
            ),
        ),
        limitations=("A bounded counterexample applies only to the encoded model.",),
        trace=trace,
    )
    document = artifact.to_dict()
    schema_path = (
        Path(__file__).parent.parent
        / "src"
        / "vigil_fuse"
        / "schemas"
        / "formal-validation-v2.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    from jsonschema import Draft202012Validator, ValidationError

    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(document)
    assert document["outcome"] == FormalOutcome.COUNTEREXAMPLE_FOUND.value
    assert document["backend_runs"][0]["method"] == "bounded-model-checking"  # type: ignore[index]
    assert document["backend_runs"][0]["bound"] == 4  # type: ignore[index]
    assert document["backend_runs"][0]["engine_depth"] == 5  # type: ignore[index]
    assert document["backend_runs"][0]["backend_version"] == "0.61"  # type: ignore[index]
    assert document["backend_runs"][0]["yosys_version"] == "Yosys 0.71"  # type: ignore[index]
    assert document["backend_runs"][0]["solver"]["version"] == "5.5.0"  # type: ignore[index]
    assert document["backend_runs"][0]["assumptions"] == list(_binding().assumptions)  # type: ignore[index]
    assert document["source"]["sha256"] == _binding().source_sha256  # type: ignore[index]
    assert document["model_fingerprint"] == MODEL_FINGERPRINT
    assert document["trace"]["sha256"] == "e" * 64  # type: ignore[index]
    assert (
        "A bounded counterexample applies only to the encoded model." in document["limitations"]  # type: ignore[operator]
    )
    assert "design.sv" not in str(document)

    for unsafe_path in (
        r"C:\private\rtl.sv",
        r"\\server\share\rtl.sv",
        r"rtl\..\private.sv",
    ):
        invalid_document = json.loads(json.dumps(document))
        invalid_document["source"]["path"] = unsafe_path
        with pytest.raises(ValidationError):
            Draft202012Validator(schema).validate(invalid_document)
