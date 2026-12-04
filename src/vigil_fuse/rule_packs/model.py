from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..model import RulePackProvenance

Maturity = Literal[
    "EXPERIMENTAL",
    "VALIDATED_SYNTHETIC",
    "VALIDATED_HISTORICAL",
    "FIELD_REVIEWED",
    "STABLE",
]
PublisherCategory = Literal["fuse-official", "third-party", "local-user"]
TruthName = Literal["true", "false", "unknown"]


@dataclass(frozen=True)
class FactRule:
    rule_id: str
    rule_version: str
    fact_type: str
    key: str
    paths: tuple[str, ...]
    maturity: Maturity
    description: str
    references: tuple[str, ...]


@dataclass(frozen=True)
class CompositeRule:
    rule_id: str
    rule_version: str
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    potential_impact: str
    remediation: str
    references: tuple[str, ...]
    maturity: Maturity
    scope: Literal["same_file"]
    expression: object
    cwe: tuple[str, ...]


@dataclass(frozen=True)
class RulePack:
    schema_version: str
    pack_id: str
    pack_version: str
    name: str
    description: str
    domain: str
    license: str
    maintainer: str
    publisher_category_claim: PublisherCategory
    references: tuple[str, ...]
    facts: tuple[FactRule, ...]
    composites: tuple[CompositeRule, ...]
    sha256: str
    source_kind: Literal["fuse-bundled", "external-local"]

    @property
    def rule_ids(self) -> tuple[str, ...]:
        fact_ids = [rule.rule_id for rule in self.facts]
        composite_ids = [rule.rule_id for rule in self.composites]
        return tuple(sorted((*fact_ids, *composite_ids)))

    @property
    def provenance(self) -> RulePackProvenance:
        return RulePackProvenance(
            pack_id=self.pack_id,
            pack_version=self.pack_version,
            sha256=self.sha256,
            source_kind=self.source_kind,
            publisher_category_claim=self.publisher_category_claim,
            publisher_category_status=(
                "bundled" if self.source_kind == "fuse-bundled" else "unverified"
            ),
            claimed_maintainer=self.maintainer,
            fact_rule_count=len(self.facts),
            composite_rule_count=len(self.composites),
        )
