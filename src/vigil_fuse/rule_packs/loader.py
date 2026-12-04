from __future__ import annotations

import hashlib
import re
import tomllib
import unicodedata
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any, Literal, NoReturn
from urllib.parse import urlsplit

from ..path_safety import assert_no_path_aliases
from .model import CompositeRule, FactRule, Maturity, RulePack

MAX_PACK_BYTES = 256 * 1024
MAX_RULES_PER_PACK = 64
MAX_FACT_RULES_PER_PACK = 32
MAX_COMPOSITE_RULES_PER_PACK = 32
MAX_REFERENCES = 16
MAX_PATHS_PER_FACT = 32
MAX_TEXT_LENGTH = 4096
MAX_EXPRESSION_DEPTH = 8
MAX_EXPRESSION_NODES = 64
MAX_EXPRESSION_CHILDREN = 16

_PACK_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$", re.ASCII)
_RULE_ID = re.compile(r"^[A-Z][A-Z0-9-]{0,63}$", re.ASCII)
_FACT_TYPE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,127}$", re.ASCII)
_CONFIG_KEY = re.compile(r"^CONFIG_[A-Z0-9_]{1,120}$", re.ASCII)
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$", re.ASCII)
_MATURITY = frozenset(
    {
        "EXPERIMENTAL",
        "VALIDATED_SYNTHETIC",
        "VALIDATED_HISTORICAL",
        "FIELD_REVIEWED",
        "STABLE",
    }
)
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info", "unknown"})
_CONFIDENCE = frozenset({"high", "medium", "low"})
_CWE = re.compile(r"^CWE-[0-9]{1,5}$", re.ASCII)
_PATH_PATTERN = re.compile(r"^[A-Za-z0-9._*/-]{1,128}$", re.ASCII)
_SOURCE_KINDS = frozenset({"fuse-bundled", "external-local"})
_ROOT_FIELDS = frozenset(
    {
        "schema_version",
        "pack_id",
        "pack_version",
        "name",
        "description",
        "domain",
        "license",
        "maintainer",
        "publisher_category_claim",
        "references",
        "facts",
        "composites",
    }
)
_FACT_FIELDS = frozenset(
    {
        "rule_id",
        "rule_version",
        "fact_type",
        "key",
        "paths",
        "maturity",
        "description",
        "references",
    }
)
_COMPOSITE_FIELDS = frozenset(
    {
        "rule_id",
        "rule_version",
        "title",
        "description",
        "severity",
        "confidence",
        "category",
        "potential_impact",
        "remediation",
        "references",
        "maturity",
        "scope",
        "expression",
        "cwe",
    }
)


class PackLoadError(ValueError):
    """A rule pack is malformed, unsupported, or outside its resource limits."""


def _fail(message: str) -> NoReturn:
    raise PackLoadError(message)


def _object(
    value: object, allowed: frozenset[str], required: frozenset[str], label: str
) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{label} must be a TOML table")
    keys = set(value)
    unknown = keys - allowed
    missing = required - keys
    if unknown:
        _fail(f"{label} has unknown field(s): {', '.join(ascii(key) for key in sorted(unknown))}")
    if missing:
        _fail(f"{label} is missing required field(s): {', '.join(sorted(missing))}")
    return value


def _text(value: object, label: str, *, maximum: int = MAX_TEXT_LENGTH) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        _fail(f"{label} must be a non-empty string of at most {maximum} characters")
    if any(unicodedata.category(char).startswith("C") for char in value):
        _fail(f"{label} must not contain control or formatting characters")
    return value


def _references(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_REFERENCES:
        _fail(f"{label} must be a list of at most {MAX_REFERENCES} HTTPS references")
    references: list[str] = []
    for item in value:
        reference = _text(item, label, maximum=2048)
        try:
            parsed = urlsplit(reference)
            hostname = parsed.hostname
            parsed.port
        except ValueError:
            _fail(f"{label} entries must be valid HTTPS URLs")
        if (
            parsed.scheme != "https"
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or any(character.isspace() for character in reference)
        ):
            _fail(f"{label} entries must be valid HTTPS URLs")
        if reference in references:
            _fail(f"{label} must not contain duplicates")
        references.append(reference)
    return tuple(references)


def _id(value: object, label: str, pattern: re.Pattern[str]) -> str:
    text = _text(value, label, maximum=128)
    if not pattern.fullmatch(text):
        _fail(f"{label} has an invalid format")
    return text


def _version(value: object, label: str) -> str:
    text = _text(value, label, maximum=64)
    if not _VERSION.fullmatch(text):
        _fail(f"{label} must use MAJOR.MINOR.PATCH version syntax")
    return text


def _maturity(value: object, label: str) -> Maturity:
    text = _text(value, label, maximum=32)
    if text not in _MATURITY:
        _fail(f"{label} is not a supported maturity state")
    return text  # type: ignore[return-value]


def _paths(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_PATHS_PER_FACT:
        _fail(f"{label} must contain between 1 and {MAX_PATHS_PER_FACT} relative globs")
    result: list[str] = []
    for raw in value:
        pattern = _text(raw, label, maximum=128)
        path = PurePosixPath(pattern)
        segments = pattern.split("/")
        if (
            not _PATH_PATTERN.fullmatch(pattern)
            or path.is_absolute()
            or any(segment in {"", ".", ".."} for segment in segments)
            or "\\" in pattern
            or ":" in pattern
        ):
            _fail(f"{label} contains an unsafe or unsupported path glob")
        if pattern in result:
            _fail(f"{label} must not contain duplicate path globs")
        result.append(pattern)
    return tuple(sorted(result))


def _fact_reference(value: object, label: str, known: frozenset[str]) -> tuple[str, str]:
    item = _object(
        value, frozenset({"fact_type", "state"}), frozenset({"fact_type", "state"}), label
    )
    fact_type = _id(item["fact_type"], f"{label}.fact_type", _FACT_TYPE)
    if fact_type not in known:
        _fail(f"{label} refers to an unknown fact type: {fact_type}")
    state = _text(item["state"], f"{label}.state", maximum=8)
    if state not in {"true", "false"}:
        _fail(f"{label}.state must be 'true' or 'false'")
    return fact_type, state


def _validate_expression(
    value: object,
    known_facts: frozenset[str],
    *,
    depth: int = 1,
    counter: list[int] | None = None,
    label: str = "expression",
) -> object:
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > MAX_EXPRESSION_DEPTH or counter[0] > MAX_EXPRESSION_NODES:
        _fail("composite expression exceeds its depth or node limit")
    if not isinstance(value, dict):
        _fail(f"{label} must contain exactly one fact predicate or operator")
    if set(value) == {"fact_type", "state"}:
        fact_type, state = _fact_reference(value, label, known_facts)
        return {"fact_type": fact_type, "state": state}
    if len(value) != 1:
        _fail(f"{label} must contain exactly one fact predicate or operator")
    operator, operand = next(iter(value.items()))
    if operator in {"all_of", "any_of", "none_of"}:
        if not isinstance(operand, list) or not 1 <= len(operand) <= MAX_EXPRESSION_CHILDREN:
            _fail(f"{label}.{operator} must contain 1 to {MAX_EXPRESSION_CHILDREN} expressions")
        return {
            operator: [
                _validate_expression(
                    child,
                    known_facts,
                    depth=depth + 1,
                    counter=counter,
                    label=f"{label}.{operator}[{index}]",
                )
                for index, child in enumerate(operand)
            ]
        }
    if operator == "not":
        return {
            "not": _validate_expression(
                operand,
                known_facts,
                depth=depth + 1,
                counter=counter,
                label=f"{label}.not",
            )
        }
    if operator == "count_at_least":
        table = _object(
            operand,
            frozenset({"count", "of"}),
            frozenset({"count", "of"}),
            f"{label}.count_at_least",
        )
        children = table["of"]
        if not isinstance(children, list) or not 1 <= len(children) <= MAX_EXPRESSION_CHILDREN:
            _fail(
                f"{label}.count_at_least.of must contain 1 to {MAX_EXPRESSION_CHILDREN} expressions"
            )
        count = table["count"]
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= len(children):
            _fail(f"{label}.count_at_least.count must be within the child count")
        return {
            "count_at_least": {
                "count": count,
                "of": [
                    _validate_expression(
                        child,
                        known_facts,
                        depth=depth + 1,
                        counter=counter,
                        label=f"{label}.count_at_least.of[{index}]",
                    )
                    for index, child in enumerate(children)
                ],
            }
        }
    _fail(f"{label} uses an unsupported operator")


def load_rule_pack_bytes(data: bytes) -> RulePack:
    """Parse an explicitly supplied pack as unverified local data."""
    return _load_rule_pack_bytes(data, source_kind="external-local")


def _load_bundled_rule_pack_bytes(data: bytes) -> RulePack:
    """Parse bytes read by the fixed package catalog as bundled data."""
    return _load_rule_pack_bytes(data, source_kind="fuse-bundled")


def _load_rule_pack_bytes(
    data: bytes,
    *,
    source_kind: Literal["fuse-bundled", "external-local"],
) -> RulePack:
    """Parse and strictly validate one bounded TOML rule pack."""
    if not isinstance(data, bytes):
        _fail("rule pack content must be bytes")
    if not data or len(data) > MAX_PACK_BYTES:
        _fail(f"rule pack must be between 1 and {MAX_PACK_BYTES} bytes")
    if source_kind not in _SOURCE_KINDS:
        _fail("rule pack source kind is invalid")
    try:
        text = data.decode("utf-8", errors="strict")
        document = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as error:
        raise PackLoadError(f"invalid UTF-8 TOML rule pack ({type(error).__name__})") from error
    root = _object(document, _ROOT_FIELDS, _ROOT_FIELDS, "rule pack")
    schema_version = _text(root["schema_version"], "schema_version", maximum=16)
    if schema_version != "1.0":
        _fail(f"unsupported rule-pack schema version: {schema_version}")
    pack_id = _id(root["pack_id"], "pack_id", _PACK_ID)
    pack_version = _version(root["pack_version"], "pack_version")
    name = _text(root["name"], "name", maximum=256)
    description = _text(root["description"], "description")
    domain = _text(root["domain"], "domain", maximum=256)
    license_name = _text(root["license"], "license", maximum=128)
    maintainer = _text(root["maintainer"], "maintainer", maximum=256)
    publisher_category_claim = _text(
        root["publisher_category_claim"], "publisher_category_claim", maximum=32
    )
    if publisher_category_claim not in {"fuse-official", "third-party", "local-user"}:
        _fail("publisher_category_claim must be fuse-official, third-party, or local-user")
    references = _references(root["references"], "references")
    if not isinstance(root["facts"], list) or not isinstance(root["composites"], list):
        _fail("facts and composites must be arrays of tables")
    facts_raw = root["facts"]
    composites_raw = root["composites"]
    if len(facts_raw) > MAX_FACT_RULES_PER_PACK:
        _fail(f"a rule pack may contain at most {MAX_FACT_RULES_PER_PACK} fact rules")
    if len(composites_raw) > MAX_COMPOSITE_RULES_PER_PACK:
        _fail(f"a rule pack may contain at most {MAX_COMPOSITE_RULES_PER_PACK} composite rules")
    if len(facts_raw) + len(composites_raw) > MAX_RULES_PER_PACK:
        _fail(f"a rule pack may contain at most {MAX_RULES_PER_PACK} rules")
    if not facts_raw or not composites_raw:
        _fail("a rule pack must define at least one fact rule and one composite rule")

    facts: list[FactRule] = []
    rule_ids: set[str] = set()
    fact_types: set[str] = set()
    for index, raw in enumerate(facts_raw):
        item = _object(raw, _FACT_FIELDS, _FACT_FIELDS, f"facts[{index}]")
        rule_id = _id(item["rule_id"], f"facts[{index}].rule_id", _RULE_ID)
        fact_type = _id(item["fact_type"], f"facts[{index}].fact_type", _FACT_TYPE)
        if not fact_type.startswith(pack_id + "."):
            _fail(f"fact type must be namespaced by pack ID {pack_id}")
        if rule_id in rule_ids:
            _fail(f"duplicate rule ID: {rule_id}")
        if fact_type in fact_types:
            _fail(f"duplicate fact type: {fact_type}")
        rule_ids.add(rule_id)
        fact_types.add(fact_type)
        key = _id(item["key"], f"facts[{index}].key", _CONFIG_KEY)
        facts.append(
            FactRule(
                rule_id=rule_id,
                rule_version=_version(item["rule_version"], f"facts[{index}].rule_version"),
                fact_type=fact_type,
                key=key,
                paths=_paths(item["paths"], f"facts[{index}].paths"),
                maturity=_maturity(item["maturity"], f"facts[{index}].maturity"),
                description=_text(item["description"], f"facts[{index}].description"),
                references=_references(item["references"], f"facts[{index}].references"),
            )
        )

    composites: list[CompositeRule] = []
    known_facts = frozenset(fact_types)
    for index, raw in enumerate(composites_raw):
        item = _object(
            raw,
            _COMPOSITE_FIELDS,
            _COMPOSITE_FIELDS - {"cwe"},
            f"composites[{index}]",
        )
        rule_id = _id(item["rule_id"], f"composites[{index}].rule_id", _RULE_ID)
        if rule_id in rule_ids:
            _fail(f"duplicate rule ID: {rule_id}")
        rule_ids.add(rule_id)
        severity = _text(item["severity"], f"composites[{index}].severity", maximum=16)
        confidence = _text(item["confidence"], f"composites[{index}].confidence", maximum=16)
        if severity not in _SEVERITIES or confidence not in _CONFIDENCE:
            _fail(f"composites[{index}] has an unsupported severity or confidence")
        scope = _text(item["scope"], f"composites[{index}].scope", maximum=32)
        if scope != "same_file":
            _fail(f"composites[{index}].scope must be 'same_file' in schema 1.0")
        raw_cwe = item.get("cwe", [])
        if not isinstance(raw_cwe, list) or len(raw_cwe) > 16:
            _fail(f"composites[{index}].cwe must contain at most 16 CWE IDs")
        cwe: list[str] = []
        for item_cwe in raw_cwe:
            value = _text(item_cwe, f"composites[{index}].cwe", maximum=16)
            if not _CWE.fullmatch(value) or value in cwe:
                _fail(f"composites[{index}].cwe contains an invalid or duplicate CWE ID")
            cwe.append(value)
        composites.append(
            CompositeRule(
                rule_id=rule_id,
                rule_version=_version(item["rule_version"], f"composites[{index}].rule_version"),
                title=_text(item["title"], f"composites[{index}].title", maximum=256),
                description=_text(item["description"], f"composites[{index}].description"),
                severity=severity,
                confidence=confidence,
                category=_text(item["category"], f"composites[{index}].category", maximum=128),
                potential_impact=_text(
                    item["potential_impact"], f"composites[{index}].potential_impact"
                ),
                remediation=_text(item["remediation"], f"composites[{index}].remediation"),
                references=_references(item["references"], f"composites[{index}].references"),
                maturity=_maturity(item["maturity"], f"composites[{index}].maturity"),
                scope="same_file",
                expression=_validate_expression(
                    item["expression"], known_facts, label=f"composites[{index}].expression"
                ),
                cwe=tuple(cwe),
            )
        )
    if not references:
        _fail("rule pack must declare at least one HTTPS reference")
    return RulePack(
        schema_version=schema_version,
        pack_id=pack_id,
        pack_version=pack_version,
        name=name,
        description=description,
        domain=domain,
        license=license_name,
        maintainer=maintainer,
        publisher_category_claim=publisher_category_claim,  # type: ignore[arg-type]
        references=references,
        facts=tuple(sorted(facts, key=lambda rule: rule.rule_id)),
        composites=tuple(sorted(composites, key=lambda rule: rule.rule_id)),
        sha256=hashlib.sha256(data).hexdigest(),
        source_kind=source_kind,
    )


def load_rule_pack_file(path: str | Path) -> RulePack:
    """Read one explicitly selected pack without following a symbolic link."""
    pack_path = Path(path).expanduser()
    assert_no_path_aliases(pack_path)
    if not pack_path.is_file():
        raise PackLoadError("rule pack path must name a regular file")
    with pack_path.open("rb") as stream:
        data = stream.read(MAX_PACK_BYTES + 1)
    return load_rule_pack_bytes(data)
