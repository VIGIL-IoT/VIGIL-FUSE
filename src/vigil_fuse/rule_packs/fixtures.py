from __future__ import annotations

import hashlib
import json
import tomllib
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path, PurePosixPath
from typing import Literal

from ..model import SourceFile
from .engine import RulePackEngine, RulePackEvaluation
from .loader import PackLoadError
from .model import FactRule, RulePack

FixtureKind = Literal["positive", "negative", "contextual", "malformed"]
MAX_FIXTURE_MANIFEST_BYTES = 128 * 1024
MAX_FIXTURE_INPUT_BYTES = 2 * 1024 * 1024
MAX_FIXTURE_TOTAL_INPUT_BYTES = 8 * 1024 * 1024
MAX_FIXTURE_CASES = 256
_BUNDLED_FIXTURES = {"vigil.esp-idf": "esp-idf-core"}


@dataclass(frozen=True)
class RulePackTestSummary:
    pack_id: str
    rules_loaded: int
    valid_rules: int
    invalid_rules: int
    tested_rules: int
    untested_rules: tuple[str, ...]
    positive_passes: int
    positive_failures: int
    negative_passes: int
    negative_failures: int
    contextual_cases: int
    contextual_passes: int
    contextual_failures: int
    malformed_cases: int
    malformed_passes: int
    malformed_failures: int
    coverage: float
    cases: tuple[dict[str, object], ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "pack_id": self.pack_id,
            "rules_loaded": self.rules_loaded,
            "valid_rules": self.valid_rules,
            "invalid_rules": self.invalid_rules,
            "tested_rules": self.tested_rules,
            "untested_rules": list(self.untested_rules),
            "positive_passes": self.positive_passes,
            "positive_failures": self.positive_failures,
            "negative_passes": self.negative_passes,
            "negative_failures": self.negative_failures,
            "contextual_cases": self.contextual_cases,
            "contextual_passes": self.contextual_passes,
            "contextual_failures": self.contextual_failures,
            "malformed_cases": self.malformed_cases,
            "malformed_passes": self.malformed_passes,
            "malformed_failures": self.malformed_failures,
            "coverage": self.coverage,
            "cases": list(self.cases),
        }


def run_rule_pack_fixtures(
    pack: RulePack,
    fixture_dir: Path | None = None,
) -> RulePackTestSummary:
    """Run strict local fixture cases for a validated rule pack."""
    manifest_bytes, read_input = _fixture_source(pack, fixture_dir)
    if len(manifest_bytes) > MAX_FIXTURE_MANIFEST_BYTES:
        raise PackLoadError(f"fixture manifest exceeds the {MAX_FIXTURE_MANIFEST_BYTES}-byte limit")
    try:
        manifest = tomllib.loads(manifest_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as error:
        raise PackLoadError(
            f"invalid UTF-8 TOML fixture manifest ({type(error).__name__})"
        ) from error
    _check_fields(manifest, {"schema_version", "cases"}, "fixture manifest")
    if manifest.get("schema_version") != "1.0":
        raise PackLoadError("unsupported fixture manifest schema version")
    raw_cases = manifest.get("cases")
    if not isinstance(raw_cases, list) or not 1 <= len(raw_cases) <= MAX_FIXTURE_CASES:
        raise PackLoadError(f"fixture manifest must contain 1 to {MAX_FIXTURE_CASES} cases")

    fact_rules = {rule.fact_type: rule for rule in pack.facts}
    composite_ids = {f"{pack.pack_id}/{rule.rule_id}" for rule in pack.composites}
    all_rule_ids = set(pack.rule_ids)
    tested_ids: set[str] = set()
    case_results: list[dict[str, object]] = []
    positive_passes = 0
    positive_failures = 0
    negative_passes = 0
    negative_failures = 0
    contextual_cases = 0
    contextual_passes = 0
    contextual_failures = 0
    malformed_cases = 0
    malformed_passes = 0
    malformed_failures = 0
    case_names: set[str] = set()
    total_input_bytes = 0

    for index, raw_case in enumerate(raw_cases):
        label = f"cases[{index}]"
        case = _validate_case(raw_case, label, fact_rules, composite_ids)
        case_name = case["name"]
        assert isinstance(case_name, str)
        if case_name in case_names:
            raise PackLoadError(f"duplicate fixture case name: {case_name}")
        case_names.add(case_name)
        source_path = case["input"]
        assert isinstance(source_path, str)
        payload = read_input(source_path)
        if len(payload) > MAX_FIXTURE_INPUT_BYTES:
            raise PackLoadError(f"{label}.input exceeds the {MAX_FIXTURE_INPUT_BYTES}-byte limit")
        total_input_bytes += len(payload)
        if total_input_bytes > MAX_FIXTURE_TOTAL_INPUT_BYTES:
            raise PackLoadError(
                f"fixture inputs exceed the {MAX_FIXTURE_TOTAL_INPUT_BYTES}-byte total limit"
            )
        try:
            content = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as error:
            raise PackLoadError(f"{label}.input is not valid UTF-8") from error
        source = SourceFile(
            source_path,
            content,
            sha256=hashlib.sha256(payload).hexdigest(),
            byte_size=len(payload),
            generated_config=case["generated_config"],  # type: ignore[arg-type]
        )
        engine = RulePackEngine((pack,))
        first = engine.evaluate_source(source)
        second = RulePackEngine((pack,)).evaluate_source(source)
        failures: list[str] = []
        expected_facts = case["expected_facts"]
        assert isinstance(expected_facts, dict)
        actual_facts = {fact.fact_type: fact.state for fact in first.facts}
        unexpected_facts = sorted(set(actual_facts) - set(expected_facts))
        missing_facts = sorted(set(expected_facts) - set(actual_facts))
        if unexpected_facts:
            failures.append(f"unexpected facts: {unexpected_facts}")
        if missing_facts:
            failures.append(f"expected facts were absent: {missing_facts}")
        for fact_type, expected_state in expected_facts.items():
            if actual_facts.get(fact_type) != expected_state:
                failures.append(
                    f"fact {fact_type}: expected {expected_state}, got {actual_facts.get(fact_type, 'absent')}"
                )
            tested_ids.add(fact_rules[fact_type].rule_id)

        expected_applicability = case["expected_applicability"]
        assert isinstance(expected_applicability, dict)
        actual_applicability = {fact.fact_type: fact.applicability for fact in first.facts}
        for fact_type, expected_value in expected_applicability.items():
            if actual_applicability.get(fact_type) != expected_value:
                failures.append(
                    f"fact {fact_type}: expected applicability {expected_value}, "
                    f"got {actual_applicability.get(fact_type, 'absent')}"
                )
            tested_ids.add(fact_rules[fact_type].rule_id)

        expected_findings = case["expected_findings"]
        assert isinstance(expected_findings, list)
        actual_findings = sorted(finding.rule_id for finding in first.findings)
        if actual_findings != expected_findings:
            failures.append(f"findings: expected {expected_findings}, got {actual_findings}")
        tested_ids.update(rule_id.rsplit("/", maxsplit=1)[1] for rule_id in expected_findings)

        first_output = _canonical_evaluation(first)
        second_output = _canonical_evaluation(second)
        if first_output != second_output:
            failures.append("repeated evaluation was not deterministic")

        kind = case["kind"]
        assert isinstance(kind, str)
        passed = not failures
        if kind == "positive":
            positive_passes += int(passed)
            positive_failures += int(not passed)
        elif kind == "negative":
            negative_passes += int(passed)
            negative_failures += int(not passed)
        elif kind == "contextual":
            contextual_cases += 1
            contextual_passes += int(passed)
            contextual_failures += int(not passed)
        else:
            malformed_cases += 1
            malformed_passes += int(passed)
            malformed_failures += int(not passed)
        case_results.append(
            {
                "name": case["name"],
                "kind": kind,
                "passed": passed,
                "failures": failures,
            }
        )

    untested = tuple(sorted(all_rule_ids - tested_ids))
    loaded = len(all_rule_ids)
    tested = loaded - len(untested)
    return RulePackTestSummary(
        pack_id=pack.pack_id,
        rules_loaded=loaded,
        valid_rules=loaded,
        invalid_rules=0,
        tested_rules=tested,
        untested_rules=untested,
        positive_passes=positive_passes,
        positive_failures=positive_failures,
        negative_passes=negative_passes,
        negative_failures=negative_failures,
        contextual_cases=contextual_cases,
        contextual_passes=contextual_passes,
        contextual_failures=contextual_failures,
        malformed_cases=malformed_cases,
        malformed_passes=malformed_passes,
        malformed_failures=malformed_failures,
        coverage=(100.0 * tested / loaded) if loaded else 0.0,
        cases=tuple(case_results),
    )


def _validate_case(
    raw_case: object,
    label: str,
    fact_rules: Mapping[str, FactRule],
    composite_ids: set[str],
) -> dict[str, object]:
    if not isinstance(raw_case, dict):
        raise PackLoadError(f"{label} must be a TOML table")
    allowed = {
        "name",
        "kind",
        "input",
        "generated_config",
        "expected_facts",
        "expected_applicability",
        "expected_findings",
    }
    _check_fields(raw_case, allowed, label)
    required = {"name", "kind", "input", "expected_facts", "expected_findings"}
    missing = required - set(raw_case)
    if missing:
        raise PackLoadError(f"{label} is missing field(s): {', '.join(sorted(missing))}")
    name = _bounded_text(raw_case["name"], f"{label}.name", 128)
    kind = raw_case["kind"]
    if not isinstance(kind, str) or kind not in {
        "positive",
        "negative",
        "contextual",
        "malformed",
    }:
        raise PackLoadError(f"{label}.kind is unsupported")
    input_path = _safe_relative_path(raw_case["input"], f"{label}.input")
    generated = raw_case.get("generated_config", False)
    if not isinstance(generated, bool):
        raise PackLoadError(f"{label}.generated_config must be a boolean")
    facts = raw_case["expected_facts"]
    if not isinstance(facts, dict):
        raise PackLoadError(f"{label}.expected_facts must be a TOML table")
    normalized_facts: dict[str, str] = {}
    for fact_type, state in facts.items():
        if fact_type not in fact_rules:
            raise PackLoadError(f"{label} refers to unknown fact type {fact_type!r}")
        if not isinstance(state, str) or state not in {"true", "false", "unknown"}:
            raise PackLoadError(f"{label}.expected_facts values must be true, false, or unknown")
        normalized_facts[fact_type] = state
    applicability = raw_case.get("expected_applicability", {})
    if not isinstance(applicability, dict):
        raise PackLoadError(f"{label}.expected_applicability must be a TOML table")
    normalized_applicability: dict[str, str] = {}
    for fact_type, state in applicability.items():
        if fact_type not in fact_rules:
            raise PackLoadError(f"{label} refers to unknown fact type {fact_type!r}")
        if not isinstance(state, str) or state not in {"candidate", "unknown"}:
            raise PackLoadError(f"{label}.expected_applicability has an unsupported state")
        normalized_applicability[fact_type] = state
    findings = raw_case["expected_findings"]
    if not isinstance(findings, list) or any(not isinstance(value, str) for value in findings):
        raise PackLoadError(f"{label}.expected_findings must be a list of namespaced rule IDs")
    if len(set(findings)) != len(findings) or set(findings) - composite_ids:
        raise PackLoadError(f"{label}.expected_findings contains duplicate or unknown rule IDs")
    if kind == "positive" and not findings:
        raise PackLoadError(f"{label} positive cases must expect at least one finding")
    if kind == "negative" and findings:
        raise PackLoadError(f"{label} negative cases must expect no findings")
    if kind == "malformed" and (findings or "unknown" not in normalized_facts.values()):
        raise PackLoadError(f"{label} malformed cases must expect UNKNOWN evidence and no findings")
    return {
        "name": name,
        "kind": kind,
        "input": input_path,
        "generated_config": generated,
        "expected_facts": normalized_facts,
        "expected_applicability": normalized_applicability,
        "expected_findings": sorted(findings),
    }


def _fixture_source(
    pack: RulePack,
    fixture_dir: Path | None,
) -> tuple[bytes, Callable[[str], bytes]]:
    if fixture_dir is not None:
        root = fixture_dir.expanduser()
        if root.is_symlink():
            raise PackLoadError("fixture directory must not be a symbolic link")
        try:
            resolved_root = root.resolve(strict=True)
        except OSError as error:
            raise PackLoadError("fixture directory does not exist") from error
        if not resolved_root.is_dir():
            raise PackLoadError("fixture path must name a directory")
        manifest = resolved_root / "manifest.toml"
        manifest_bytes = _read_external_file(resolved_root, manifest, MAX_FIXTURE_MANIFEST_BYTES)
        return manifest_bytes, lambda value: _read_external_input(resolved_root, value)

    fixture_name = (
        _BUNDLED_FIXTURES.get(pack.pack_id) if pack.source_kind == "fuse-bundled" else None
    )
    if fixture_name is None:
        raise PackLoadError("external rule packs require an explicit --fixtures directory")
    resource_root = files("vigil_fuse.rule_packs").joinpath("fixtures", fixture_name)
    manifest_bytes = _read_resource(
        resource_root.joinpath("manifest.toml"), MAX_FIXTURE_MANIFEST_BYTES
    )
    return manifest_bytes, lambda value: _read_resource(
        _resource_child(resource_root, value), MAX_FIXTURE_INPUT_BYTES
    )


def _read_external_input(root: Path, relative: str) -> bytes:
    path = root.joinpath(*PurePosixPath(relative).parts)
    return _read_external_file(root, path, MAX_FIXTURE_INPUT_BYTES)


def _read_external_file(root: Path, path: Path, maximum: int) -> bytes:
    try:
        relative = path.relative_to(root)
    except ValueError as error:
        raise PackLoadError("fixture path escapes the selected fixture directory") from error
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise PackLoadError("fixture paths must not traverse symbolic links")
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root):
            raise PackLoadError("fixture path escapes the selected fixture directory")
        if not resolved.is_file():
            raise PackLoadError("fixture path must name a regular file")
        with resolved.open("rb") as stream:
            data = stream.read(maximum + 1)
    except OSError as error:
        raise PackLoadError("fixture file cannot be read") from error
    return data


def _resource_child(root: Traversable, relative: str) -> Traversable:
    child = root
    for part in PurePosixPath(relative).parts:
        child = child.joinpath(part)
    return child


def _read_resource(resource: Traversable, maximum: int) -> bytes:
    try:
        with resource.open("rb") as stream:
            return stream.read(maximum + 1)
    except OSError as error:
        raise PackLoadError("bundled fixture resource is missing or unreadable") from error


def _safe_relative_path(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise PackLoadError(f"{label} must be a bounded relative path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or ".." in path.parts
        or "\\" in value
        or ":" in value
        or any(part in {"", "."} for part in path.parts)
        or any(unicodedata.category(char).startswith("C") for char in value)
    ):
        raise PackLoadError(f"{label} contains an unsafe relative path")
    return path.as_posix()


def _bounded_text(value: object, label: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(unicodedata.category(char).startswith("C") for char in value)
    ):
        raise PackLoadError(f"{label} must be a non-empty string of at most {maximum} characters")
    return value


def _check_fields(value: Mapping[str, object], allowed: set[str], label: str) -> None:
    unknown = set(value) - allowed
    if unknown:
        raise PackLoadError(
            f"{label} has unknown field(s): {', '.join(ascii(key) for key in sorted(unknown))}"
        )


def _canonical_evaluation(result: RulePackEvaluation) -> str:
    facts = [fact.to_dict() for fact in result.facts]
    findings = [finding.to_dict() for finding in result.findings]
    return json.dumps({"facts": facts, "findings": findings}, sort_keys=True, separators=(",", ":"))
