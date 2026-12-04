from __future__ import annotations

import fnmatch
import hashlib
import io
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import PurePosixPath
from typing import Literal, Mapping

from ..model import Finding, RuleFact, RuleProvenance, SourceFile
from .model import CompositeRule, FactRule, Maturity, RulePack

MAX_PACKS_PER_SCAN = 8
MAX_SOURCE_BYTES_PER_FILE = 2 * 1024 * 1024
MAX_CONFIG_LINE_LENGTH = 4096
MAX_CONFIG_LINES_PER_FILE = 100_000
MAX_RULE_FILE_CHECKS_PER_SCAN = 1_000_000
MAX_RULE_PATH_SELECTION_CHECKS_PER_SCAN = 100_000
MAX_FACTS_PER_SCAN = 10_000
MAX_COMPOSITE_EVALUATIONS_PER_SCAN = 20_000
MAX_FINDINGS_PER_SCAN = 1_000


class TruthValue(str, Enum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ExpressionEvaluation:
    state: TruthValue
    fact_types: tuple[str, ...]
    unknown_fact_types: tuple[str, ...]


@dataclass(frozen=True)
class RulePackEvaluation:
    facts: tuple[RuleFact, ...] = ()
    findings: tuple[Finding, ...] = ()
    limitations: tuple[str, ...] = ()
    evaluated_fact_rules: int = 0
    evaluated_composites: int = 0


def _invert(value: TruthValue) -> TruthValue:
    if value is TruthValue.TRUE:
        return TruthValue.FALSE
    if value is TruthValue.FALSE:
        return TruthValue.TRUE
    return TruthValue.UNKNOWN


def _evaluate_expression(
    expression: object,
    facts: Mapping[str, TruthValue],
    *,
    depth: int,
    counter: list[int],
) -> ExpressionEvaluation:
    counter[0] += 1
    if depth > 8 or counter[0] > 64:
        raise ValueError("composite expression exceeds its depth or node limit")
    if not isinstance(expression, dict):
        raise ValueError("composite expression must contain exactly one operator or fact")
    if set(expression) == {"fact_type", "state"}:
        fact_type = expression["fact_type"]
        expected = expression["state"]
        if not isinstance(fact_type, str) or expected not in {"true", "false"}:
            raise ValueError("fact predicate needs a fact_type and true/false state")
        actual = facts.get(fact_type, TruthValue.UNKNOWN)
        result = (
            TruthValue.UNKNOWN
            if actual is TruthValue.UNKNOWN
            else (TruthValue.TRUE if actual.value == expected else TruthValue.FALSE)
        )
        return ExpressionEvaluation(
            state=result,
            fact_types=(fact_type,),
            unknown_fact_types=(fact_type,) if result is TruthValue.UNKNOWN else (),
        )
    if len(expression) != 1:
        raise ValueError("composite expression must contain exactly one operator or fact")
    operator, operand = next(iter(expression.items()))

    if operator == "not":
        child = _evaluate_expression(operand, facts, depth=depth + 1, counter=counter)
        return ExpressionEvaluation(
            state=_invert(child.state),
            fact_types=child.fact_types,
            unknown_fact_types=child.unknown_fact_types,
        )

    children_raw: object
    required_count: int | None = None
    if operator in {"all_of", "any_of", "none_of"}:
        children_raw = operand
    elif operator == "count_at_least":
        if not isinstance(operand, dict) or set(operand) != {"count", "of"}:
            raise ValueError("count_at_least must contain count and of")
        children_raw = operand["of"]
        required_count = operand["count"]
    else:
        raise ValueError("composite expression uses an unsupported operator")
    if not isinstance(children_raw, list) or not 1 <= len(children_raw) <= 16:
        raise ValueError("composite expression must contain 1 to 16 child expressions")
    children = [
        _evaluate_expression(child, facts, depth=depth + 1, counter=counter)
        for child in children_raw
    ]
    child_states = [child.state for child in children]
    if operator == "all_of":
        state = (
            TruthValue.FALSE
            if TruthValue.FALSE in child_states
            else TruthValue.UNKNOWN
            if TruthValue.UNKNOWN in child_states
            else TruthValue.TRUE
        )
    elif operator == "any_of":
        state = (
            TruthValue.TRUE
            if TruthValue.TRUE in child_states
            else TruthValue.UNKNOWN
            if TruthValue.UNKNOWN in child_states
            else TruthValue.FALSE
        )
    elif operator == "none_of":
        any_state = (
            TruthValue.TRUE
            if TruthValue.TRUE in child_states
            else TruthValue.UNKNOWN
            if TruthValue.UNKNOWN in child_states
            else TruthValue.FALSE
        )
        state = _invert(any_state)
    else:
        if (
            isinstance(required_count, bool)
            or not isinstance(required_count, int)
            or not 1 <= required_count <= len(children)
        ):
            raise ValueError("count_at_least count must be within the child count")
        true_count = child_states.count(TruthValue.TRUE)
        unknown_count = child_states.count(TruthValue.UNKNOWN)
        state = (
            TruthValue.TRUE
            if true_count >= required_count
            else TruthValue.FALSE
            if true_count + unknown_count < required_count
            else TruthValue.UNKNOWN
        )
    return ExpressionEvaluation(
        state=state,
        fact_types=tuple(
            sorted({fact_type for child in children for fact_type in child.fact_types})
        ),
        unknown_fact_types=tuple(
            sorted({fact_type for child in children for fact_type in child.unknown_fact_types})
        ),
    )


def evaluate_expression(
    expression: object,
    facts: Mapping[str, TruthValue],
) -> TruthValue:
    """Evaluate one validated expression using strong three-valued logic."""
    return _evaluate_expression(expression, facts, depth=1, counter=[0]).state


def _normalized_path(path: str) -> str:
    normalized = path.replace("\\", "/")
    return normalized[2:] if normalized.startswith("./") else normalized


def _path_matches(path: str, patterns: tuple[str, ...]) -> bool:
    normalized = _normalized_path(path)
    return any(fnmatch.fnmatchcase(normalized, pattern) for pattern in patterns)


def _kconfig_observation(line: str, wanted: frozenset[str]) -> tuple[str, TruthValue] | None:
    stripped = line.strip()
    if stripped.startswith("# CONFIG_") and stripped.endswith(" is not set"):
        key = stripped[2 : -len(" is not set")]
        return (key, TruthValue.FALSE) if key in wanted else None
    if stripped.startswith("CONFIG_"):
        key, separator, raw_value = stripped.partition("=")
        if key not in wanted:
            return None
        if not separator:
            return key, TruthValue.UNKNOWN
        value = raw_value.strip()
        if value == "y":
            return key, TruthValue.TRUE
        if value == "n":
            return key, TruthValue.FALSE
        return key, TruthValue.UNKNOWN
    return None


def _parse_requested_config_keys(
    source: SourceFile, wanted: frozenset[str]
) -> tuple[dict[str, tuple[TruthValue, int, str]], tuple[str, ...]]:
    observations: dict[str, list[tuple[TruthValue, int]]] = {}
    limitations: list[str] = []
    input_incomplete = False
    byte_size = source.byte_size or len(source.text.encode("utf-8", errors="replace"))
    if byte_size > MAX_SOURCE_BYTES_PER_FILE:
        return {}, (
            f"Rule-pack input exceeded the {MAX_SOURCE_BYTES_PER_FILE}-byte per-file limit.",
        )
    for line_number, line in enumerate(io.StringIO(source.text), start=1):
        if line_number > MAX_CONFIG_LINES_PER_FILE:
            limitations.append(
                f"Rule-pack input exceeded the {MAX_CONFIG_LINES_PER_FILE}-line per-file limit."
            )
            input_incomplete = True
            break
        if len(line) > MAX_CONFIG_LINE_LENGTH:
            limitations.append(
                f"Rule-pack input contained a line longer than {MAX_CONFIG_LINE_LENGTH} characters."
            )
            input_incomplete = True
            continue
        observation = _kconfig_observation(line, wanted)
        if observation is not None:
            key, state = observation
            observations.setdefault(key, []).append((state, line_number))
    result: dict[str, tuple[TruthValue, int, str]] = {}
    for key, entries in observations.items():
        first_line = min(entry[1] for entry in entries)
        if input_incomplete:
            result[key] = (
                TruthValue.UNKNOWN,
                first_line,
                f"The input was incomplete, so the state of {key} cannot be established.",
            )
        elif len(entries) != 1:
            result[key] = (
                TruthValue.UNKNOWN,
                first_line,
                f"Multiple configuration entries for {key} make its state ambiguous.",
            )
        elif entries[0][0] is TruthValue.UNKNOWN:
            result[key] = (
                TruthValue.UNKNOWN,
                first_line,
                f"Configuration entry {key} has an unsupported value.",
            )
        else:
            state, line_number = entries[0]
            result[key] = (
                state,
                line_number,
                f"Observed explicit {state.value} state for {key}.",
            )
    return result, tuple(dict.fromkeys(limitations))


def _fact_provenance(pack: RulePack, rule: FactRule) -> RuleProvenance:
    maturity, maturity_basis = _effective_maturity(pack, rule.maturity)
    return RuleProvenance(
        pack_id=pack.pack_id,
        pack_version=pack.pack_version,
        pack_sha256=pack.sha256,
        source_kind=pack.source_kind,
        publisher_category_claim=pack.publisher_category_claim,
        publisher_category_status=(
            "bundled" if pack.source_kind == "fuse-bundled" else "unverified"
        ),
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        detector="kconfig-key-state",
        maturity=maturity,
        claimed_maturity=rule.maturity,
        maturity_basis=maturity_basis,
        claimed_maintainer=pack.maintainer,
    )


def _effective_maturity(
    pack: RulePack,
    claimed_maturity: Maturity,
) -> tuple[Maturity, Literal["bundled-synthetic-fixtures", "unverified-pack-claim"]]:
    if pack.source_kind == "fuse-bundled" and claimed_maturity == "VALIDATED_SYNTHETIC":
        return "VALIDATED_SYNTHETIC", "bundled-synthetic-fixtures"
    return "EXPERIMENTAL", "unverified-pack-claim"


def _required_fact_types(expression: object) -> tuple[str, ...]:
    types: set[str] = set()

    def visit(node: object) -> None:
        if not isinstance(node, dict):
            return
        if set(node) == {"fact_type", "state"}:
            fact_type = node.get("fact_type")
            if isinstance(fact_type, str):
                types.add(fact_type)
            return
        if len(node) != 1:
            return
        operator, operand = next(iter(node.items()))
        if operator == "not":
            visit(operand)
        elif operator in {"all_of", "any_of", "none_of"} and isinstance(operand, list):
            for child in operand:
                visit(child)
        elif operator == "count_at_least" and isinstance(operand, dict):
            children = operand.get("of")
            if isinstance(children, list):
                for child in children:
                    visit(child)

    visit(expression)
    return tuple(sorted(types))


def _composite_finding(
    pack: RulePack,
    rule: CompositeRule,
    source: SourceFile,
    facts: tuple[RuleFact, ...],
    evaluation: ExpressionEvaluation,
) -> Finding:
    maturity, maturity_basis = _effective_maturity(pack, rule.maturity)
    namespace_id = f"{pack.pack_id}/{rule.rule_id}"
    selected_fact_ids = tuple(
        sorted(fact.id for fact in facts if fact.fact_type in evaluation.fact_types)
    )
    required = _required_fact_types(rule.expression)
    unknown = evaluation.unknown_fact_types
    observed_count = len(selected_fact_ids)
    anchor = min((fact.line for fact in facts if fact.id in selected_fact_ids), default=1)
    evidence = (
        f"The expression resolved TRUE within this one configuration file using "
        f"{observed_count} explicitly observed fact(s). Raw configuration values are omitted."
    )
    fingerprint = hashlib.sha256(
        f"{namespace_id}\0{source.path}\0{anchor}\0{evidence}".encode("utf-8")
    ).hexdigest()
    provenance = RuleProvenance(
        pack_id=pack.pack_id,
        pack_version=pack.pack_version,
        pack_sha256=pack.sha256,
        source_kind=pack.source_kind,
        publisher_category_claim=pack.publisher_category_claim,
        publisher_category_status=(
            "bundled" if pack.source_kind == "fuse-bundled" else "unverified"
        ),
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        detector="composite-expression",
        maturity=maturity,
        claimed_maturity=rule.maturity,
        maturity_basis=maturity_basis,
        claimed_maintainer=pack.maintainer,
        scope=rule.scope,
        required_facts=required,
        observed_fact_ids=selected_fact_ids,
        unknown_fact_types=unknown,
        evaluation_reason=(
            "Resolved TRUE under three-valued logic within the same file; "
            "unobserved operands, if any, remained UNKNOWN."
        ),
    )
    basename = PurePosixPath(_normalized_path(source.path)).name.casefold()
    applicability = (
        "candidate"
        if source.generated_config
        or basename == "sdkconfig.defaults"
        or basename.startswith("sdkconfig.defaults.")
        else "unknown"
    )
    return Finding(
        id=f"{namespace_id}:{source.path}:{anchor}",
        fingerprint=fingerprint,
        rule_id=namespace_id,
        rule_version=rule.rule_version,
        analyzer="fuse-rule-pack",
        title=rule.title,
        severity=rule.severity,  # type: ignore[arg-type]
        confidence=rule.confidence,  # type: ignore[arg-type]
        category=rule.category,
        file=source.path,
        start_line=anchor,
        end_line=anchor,
        evidence=evidence,
        explanation=rule.description,
        potential_impact=rule.potential_impact,
        remediation=rule.remediation,
        references=rule.references,
        applicability=applicability,  # type: ignore[arg-type]
        validation_method="generated-config" if source.generated_config else "static",
        cwe=rule.cwe,
        rule_provenance=provenance,
    )


class RulePackEngine:
    """Extract bounded configuration facts and evaluate same-file composites."""

    def __init__(
        self,
        packs: tuple[RulePack, ...],
        *,
        deadline: float | None = None,
        disabled_rule_ids: tuple[str, ...] = (),
    ) -> None:
        if len(packs) > MAX_PACKS_PER_SCAN:
            raise ValueError(f"at most {MAX_PACKS_PER_SCAN} rule packs may be loaded per scan")
        pack_ids = [pack.pack_id for pack in packs]
        if len(set(pack_ids)) != len(pack_ids):
            raise ValueError("duplicate rule-pack ID")
        self.packs = tuple(sorted(packs, key=lambda pack: pack.pack_id))
        self.deadline = deadline
        self.disabled_rule_ids = frozenset(disabled_rule_ids)
        self._enabled_fact_rules = tuple(
            rule
            for pack in self.packs
            for rule in pack.facts
            if f"{pack.pack_id}/{rule.rule_id}" not in self.disabled_rule_ids
        )
        self.fact_count = 0
        self.composite_evaluation_count = 0
        self.finding_count = 0
        self.rule_file_checks = 0
        self.rule_path_selection_checks = 0
        self.limitations: list[str] = []

    @property
    def limited(self) -> bool:
        return bool(self.limitations)

    def has_selected_fact_rule_for_path(self, source_path: str) -> bool | None:
        """Return selection, or None when bounded path-selection work is incomplete."""
        for rule in self._enabled_fact_rules:
            if self.deadline is not None and time.monotonic() >= self.deadline:
                self._limit("The scan deadline was reached during rule-pack path selection.")
                return None
            if self.rule_path_selection_checks >= MAX_RULE_PATH_SELECTION_CHECKS_PER_SCAN:
                self._limit(
                    "The scan reached the "
                    f"{MAX_RULE_PATH_SELECTION_CHECKS_PER_SCAN}-rule/path selection limit."
                )
                return None
            self.rule_path_selection_checks += 1
            if _path_matches(source_path, rule.paths):
                return True
        return False

    def evaluate_source(self, source: SourceFile) -> RulePackEvaluation:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self._limit("The scan deadline was reached during rule-pack evaluation.")
            return RulePackEvaluation(limitations=tuple(self.limitations))
        facts: list[RuleFact] = []
        findings: list[Finding] = []
        fact_rules_run = 0
        composites_run = 0
        limitations: list[str] = []
        checks_limited = False
        for pack in self.packs:
            selected: list[FactRule] = []
            for rule in pack.facts:
                if f"{pack.pack_id}/{rule.rule_id}" in self.disabled_rule_ids:
                    continue
                if self.rule_file_checks >= MAX_RULE_FILE_CHECKS_PER_SCAN:
                    self._limit(
                        f"The scan reached the {MAX_RULE_FILE_CHECKS_PER_SCAN}-rule/file evaluation limit."
                    )
                    checks_limited = True
                    break
                self.rule_file_checks += 1
                if _path_matches(source.path, rule.paths):
                    selected.append(rule)
            selected_rules = tuple(selected)
            if not selected_rules:
                if checks_limited:
                    break
                continue
            fact_rules_run += len(selected_rules)
            wanted = frozenset(rule.key for rule in selected_rules)
            observations, parse_limits = _parse_requested_config_keys(source, wanted)
            limitations.extend(parse_limits)
            if parse_limits:
                for limit in parse_limits:
                    self._limit(limit)
            pack_facts: list[RuleFact] = []
            for rule in selected_rules:
                observation = observations.get(rule.key)
                if observation is None:
                    continue
                if self.fact_count >= MAX_FACTS_PER_SCAN:
                    self._limit(f"The scan reached the {MAX_FACTS_PER_SCAN}-fact limit.")
                    break
                state, line_number, message = observation
                fact_id = hashlib.sha256(
                    (
                        f"{pack.pack_id}\0{rule.rule_id}\0{source.path}\0"
                        f"{line_number}\0{state.value}\0{source.sha256}"
                    ).encode("utf-8")
                ).hexdigest()
                basename = PurePosixPath(_normalized_path(source.path)).name.casefold()
                applicability = (
                    "candidate"
                    if source.generated_config
                    or basename == "sdkconfig.defaults"
                    or basename.startswith("sdkconfig.defaults.")
                    else "unknown"
                )
                fact = RuleFact(
                    id=fact_id,
                    fact_type=rule.fact_type,
                    state=state.value,
                    file=source.path,
                    line=line_number,
                    source_sha256=source.sha256,
                    parser="kconfig-key-state-v1",
                    configuration_source=(
                        "selected-build-config" if source.generated_config else "project-config"
                    ),
                    applicability=applicability,  # type: ignore[arg-type]
                    analyzer="fuse-rule-pack",
                    observation=message,
                    rule_provenance=_fact_provenance(pack, rule),
                )
                facts.append(fact)
                pack_facts.append(fact)
                self.fact_count += 1

            if self.fact_count >= MAX_FACTS_PER_SCAN:
                self._limit(f"The scan reached the {MAX_FACTS_PER_SCAN}-fact limit.")
            fact_states = {fact.fact_type: TruthValue(fact.state) for fact in pack_facts}
            for composite_rule in pack.composites:
                if f"{pack.pack_id}/{composite_rule.rule_id}" in self.disabled_rule_ids:
                    continue
                if self.deadline is not None and time.monotonic() >= self.deadline:
                    self._limit("The scan deadline was reached during rule-pack evaluation.")
                    break
                if self.composite_evaluation_count >= MAX_COMPOSITE_EVALUATIONS_PER_SCAN:
                    self._limit(
                        f"The scan reached the {MAX_COMPOSITE_EVALUATIONS_PER_SCAN}-evaluation limit."
                    )
                    break
                self.composite_evaluation_count += 1
                composites_run += 1
                evaluation = _evaluate_expression(
                    composite_rule.expression,
                    fact_states,
                    depth=1,
                    counter=[0],
                )
                if evaluation.state is not TruthValue.TRUE:
                    continue
                if self.finding_count >= MAX_FINDINGS_PER_SCAN:
                    self._limit(f"The scan reached the {MAX_FINDINGS_PER_SCAN}-finding limit.")
                    break
                findings.append(
                    _composite_finding(
                        pack,
                        composite_rule,
                        source,
                        tuple(pack_facts),
                        evaluation,
                    )
                )
                self.finding_count += 1
            if checks_limited or self.fact_count >= MAX_FACTS_PER_SCAN:
                break
        ordered_facts = tuple(
            sorted(
                facts, key=lambda fact: (fact.file.casefold(), fact.line, fact.fact_type, fact.id)
            )
        )
        ordered_findings = tuple(
            sorted(
                findings,
                key=lambda finding: (
                    finding.file.casefold(),
                    finding.start_line or 0,
                    finding.rule_id,
                ),
            )
        )
        return RulePackEvaluation(
            facts=ordered_facts,
            findings=ordered_findings,
            limitations=tuple(dict.fromkeys((*limitations, *self.limitations))),
            evaluated_fact_rules=fact_rules_run,
            evaluated_composites=composites_run,
        )

    def _limit(self, reason: str) -> None:
        if reason not in self.limitations:
            self.limitations.append(reason)
