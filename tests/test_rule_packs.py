from __future__ import annotations

import hashlib
import itertools
import json
import tomllib
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

from vigil_fuse.model import SourceFile
import vigil_fuse.rule_packs.engine as rule_pack_engine_module
from vigil_fuse.rule_packs.engine import RulePackEngine
from vigil_fuse.rule_packs.engine import TruthValue, evaluate_expression
from vigil_fuse.rule_packs.loader import PackLoadError, load_rule_pack_bytes


VALID_PACK = b"""schema_version = "1.0"
pack_id = "example.device"
pack_version = "1.0.0"
name = "Example device rules"
description = "A bounded fixture pack."
domain = "embedded"
license = "LicenseRef-Test"
maintainer = "Test team"
publisher_category_claim = "fuse-official"
references = ["https://example.invalid/rules"]

[[facts]]
rule_id = "FACT-001"
rule_version = "1.0.0"
fact_type = "example.device.secure_boot"
key = "CONFIG_SECURE_BOOT"
paths = ["sdkconfig", "sdkconfig.defaults"]
maturity = "VALIDATED_SYNTHETIC"
description = "Whether secure boot is explicitly configured."
references = ["https://example.invalid/secure-boot"]

[[facts]]
rule_id = "FACT-002"
rule_version = "1.0.0"
fact_type = "example.device.jtag_allowed"
key = "CONFIG_SECURE_BOOT_ALLOW_JTAG"
paths = ["sdkconfig", "sdkconfig.defaults"]
maturity = "VALIDATED_SYNTHETIC"
description = "Whether JTAG is explicitly allowed."
references = ["https://example.invalid/jtag"]

[[composites]]
rule_id = "RULE-001"
rule_version = "1.0.0"
title = "Example risky combination"
description = "Two explicitly configured facts occur in one configuration file."
severity = "medium"
confidence = "high"
category = "configuration"
potential_impact = "The configured combination may weaken a protection."
remediation = "Review the selected configuration."
references = ["https://example.invalid/risky-combination"]
maturity = "VALIDATED_SYNTHETIC"
scope = "same_file"
expression = { all_of = [
  { fact_type = "example.device.secure_boot", state = "true" },
  { fact_type = "example.device.jtag_allowed", state = "true" }
] }
"""


class RulePackLoaderTests(unittest.TestCase):
    def test_loads_a_strict_toml_pack_and_hashes_exact_bytes(self) -> None:
        pack = load_rule_pack_bytes(VALID_PACK)

        self.assertEqual("example.device", pack.pack_id)
        self.assertEqual("1.0.0", pack.pack_version)
        self.assertEqual(2, len(pack.facts))
        self.assertEqual(1, len(pack.composites))
        self.assertEqual("example.device.secure_boot", pack.facts[0].fact_type)
        self.assertEqual("same_file", pack.composites[0].scope)
        self.assertEqual("external-local", pack.source_kind)
        self.assertEqual("fuse-official", pack.publisher_category_claim)
        self.assertEqual("unverified", pack.provenance.publisher_category_status)
        self.assertEqual(64, len(pack.sha256))

    def test_bundled_pack_matches_the_versioned_json_schema(self) -> None:
        root = Path(__file__).parents[1] / "src/vigil_fuse"
        schema = json.loads(
            (root / "schemas/rule-pack-1.0.schema.json").read_text(encoding="utf-8")
        )
        document = tomllib.loads(
            (root / "rule_packs/packs/esp_idf_core.toml").read_text(encoding="utf-8")
        )

        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(document)

    def test_schema_and_loader_share_the_per_kind_rule_limit(self) -> None:
        root = Path(__file__).parents[1] / "src/vigil_fuse"
        schema = json.loads(
            (root / "schemas/rule-pack-1.0.schema.json").read_text(encoding="utf-8")
        )
        document = tomllib.loads(VALID_PACK.decode("utf-8"))
        facts = document["facts"]
        assert isinstance(facts, list)
        for index in range(3, 34):
            fact = dict(facts[0])
            fact["rule_id"] = f"FACT-{index:03d}"
            fact["fact_type"] = f"example.device.extra_{index:03d}"
            fact["key"] = f"CONFIG_EXTRA_{index:03d}"
            facts.append(fact)
        extra_facts = "\n".join(
            "\n".join(
                (
                    "[[facts]]",
                    f'rule_id = "FACT-{index:03d}"',
                    'rule_version = "1.0.0"',
                    f'fact_type = "example.device.extra_{index:03d}"',
                    f'key = "CONFIG_EXTRA_{index:03d}"',
                    'paths = ["sdkconfig"]',
                    'maturity = "VALIDATED_SYNTHETIC"',
                    'description = "An additional bounded fact."',
                    'references = ["https://example.invalid/extra"]',
                )
            )
            for index in range(3, 34)
        )
        oversized_pack = VALID_PACK.replace(
            b"[[composites]]", extra_facts.encode("utf-8") + b"\n[[composites]]"
        )

        self.assertFalse(Draft202012Validator(schema).is_valid(document))
        with self.assertRaisesRegex(PackLoadError, "32 fact"):
            load_rule_pack_bytes(oversized_pack)

    def test_schema_and_loader_reject_duplicate_path_selectors(self) -> None:
        root = Path(__file__).parents[1] / "src/vigil_fuse"
        schema = json.loads(
            (root / "schemas/rule-pack-1.0.schema.json").read_text(encoding="utf-8")
        )
        malformed = VALID_PACK.replace(
            b'paths = ["sdkconfig", "sdkconfig.defaults"]',
            b'paths = ["sdkconfig", "sdkconfig"]',
            1,
        )
        document = tomllib.loads(malformed.decode("utf-8"))

        self.assertFalse(Draft202012Validator(schema).is_valid(document))
        with self.assertRaisesRegex(PackLoadError, "duplicate"):
            load_rule_pack_bytes(malformed)

    def test_schema_and_loader_reject_parent_path_segments(self) -> None:
        root = Path(__file__).parents[1] / "src/vigil_fuse"
        schema = json.loads(
            (root / "schemas/rule-pack-1.0.schema.json").read_text(encoding="utf-8")
        )
        malformed = VALID_PACK.replace(
            b'paths = ["sdkconfig", "sdkconfig.defaults"]',
            b'paths = ["../sdkconfig"]',
            1,
        )
        document = tomllib.loads(malformed.decode("utf-8"))

        self.assertFalse(Draft202012Validator(schema).is_valid(document))
        with self.assertRaisesRegex(PackLoadError, "path glob"):
            load_rule_pack_bytes(malformed)

    def test_schema_and_loader_reject_https_references_without_a_host(self) -> None:
        root = Path(__file__).parents[1] / "src/vigil_fuse"
        schema = json.loads(
            (root / "schemas/rule-pack-1.0.schema.json").read_text(encoding="utf-8")
        )
        malformed = VALID_PACK.replace(
            b'references = ["https://example.invalid/rules"]',
            b'references = ["https://"]',
        )
        document = tomllib.loads(malformed.decode("utf-8"))

        self.assertFalse(Draft202012Validator(schema).is_valid(document))
        with self.assertRaisesRegex(PackLoadError, "HTTPS URL"):
            load_rule_pack_bytes(malformed)

    def test_rejects_duplicate_toml_keys(self) -> None:
        with self.assertRaises(PackLoadError):
            load_rule_pack_bytes(VALID_PACK + b'\npack_id = "duplicate"\n')

    def test_rejects_unknown_fields(self) -> None:
        malformed = VALID_PACK.replace(
            b'domain = "embedded"', b'domain = "embedded"\nexecute = "python file.py"'
        )
        with self.assertRaisesRegex(PackLoadError, "unknown"):
            load_rule_pack_bytes(malformed)

    def test_rejects_unsupported_schema_versions(self) -> None:
        malformed = VALID_PACK.replace(b'schema_version = "1.0"', b'schema_version = "2.0"')
        with self.assertRaisesRegex(PackLoadError, "schema"):
            load_rule_pack_bytes(malformed)

    def test_rejects_duplicate_rule_ids_and_fact_types(self) -> None:
        duplicate_id = VALID_PACK.replace(b'rule_id = "RULE-001"', b'rule_id = "FACT-001"')
        duplicate_fact = VALID_PACK.replace(
            b'fact_type = "example.device.jtag_allowed"',
            b'fact_type = "example.device.secure_boot"',
        )
        with self.assertRaisesRegex(PackLoadError, "duplicate"):
            load_rule_pack_bytes(duplicate_id)
        with self.assertRaises(PackLoadError):
            load_rule_pack_bytes(duplicate_fact)

    def test_rejects_path_traversal_and_unknown_fact_references(self) -> None:
        traversal = VALID_PACK.replace(
            b'paths = ["sdkconfig", "sdkconfig.defaults"]',
            b'paths = ["../sdkconfig"]',
        )
        unknown_fact = VALID_PACK.replace(
            b'example.device.secure_boot", state = "true"',
            b'example.device.missing", state = "true"',
            1,
        )
        with self.assertRaises(PackLoadError):
            load_rule_pack_bytes(traversal)
        with self.assertRaisesRegex(PackLoadError, "fact"):
            load_rule_pack_bytes(unknown_fact)

    def test_rejects_oversized_and_non_utf8_packs(self) -> None:
        with self.assertRaisesRegex(PackLoadError, "bytes"):
            load_rule_pack_bytes(b" " * (256 * 1024 + 1))
        with self.assertRaisesRegex(PackLoadError, "UTF-8"):
            load_rule_pack_bytes(VALID_PACK + b"\xff")


class ThreeValuedExpressionTests(unittest.TestCase):
    def test_all_of_and_any_of_follow_kleene_truth_tables(self) -> None:
        values = tuple(TruthValue)
        for left, right in itertools.product(values, repeat=2):
            with self.subTest(left=left, right=right):
                self.assertEqual(
                    _all_expected(left, right),
                    evaluate_expression(
                        {
                            "all_of": [
                                {"fact_type": "left", "state": "true"},
                                {"fact_type": "right", "state": "true"},
                            ]
                        },
                        {"left": left, "right": right},
                    ),
                )
                self.assertEqual(
                    _any_expected(left, right),
                    evaluate_expression(
                        {
                            "any_of": [
                                {"fact_type": "left", "state": "true"},
                                {"fact_type": "right", "state": "true"},
                            ]
                        },
                        {"left": left, "right": right},
                    ),
                )

    def test_missing_facts_and_not_remain_unknown(self) -> None:
        self.assertEqual(
            TruthValue.UNKNOWN,
            evaluate_expression({"fact_type": "missing", "state": "true"}, {}),
        )
        self.assertEqual(
            TruthValue.UNKNOWN,
            evaluate_expression({"not": {"fact_type": "missing", "state": "true"}}, {}),
        )

    def test_none_of_and_count_at_least_preserve_unknown(self) -> None:
        expressions = (
            {
                "none_of": [
                    {"fact_type": "a", "state": "true"},
                    {"fact_type": "b", "state": "true"},
                ]
            },
            {
                "count_at_least": {
                    "count": 1,
                    "of": [
                        {"fact_type": "a", "state": "true"},
                        {"fact_type": "b", "state": "true"},
                    ],
                }
            },
        )
        for expression in expressions:
            with self.subTest(expression=expression):
                self.assertEqual(
                    TruthValue.UNKNOWN,
                    evaluate_expression(expression, {"a": TruthValue.FALSE}),
                )

    def test_expression_limits_are_enforced_even_for_direct_callers(self) -> None:
        too_deep: object = {"fact_type": "a"}
        for _ in range(20):
            too_deep = {"not": too_deep}
        with self.assertRaises(ValueError):
            evaluate_expression(too_deep, {})

    def test_predicate_can_match_explicit_false_fact(self) -> None:
        self.assertEqual(
            TruthValue.TRUE,
            evaluate_expression(
                {"fact_type": "disabled", "state": "false"},
                {"disabled": TruthValue.FALSE},
            ),
        )


class RulePackEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pack = load_rule_pack_bytes(VALID_PACK)

    def test_emits_facts_and_composite_finding_from_one_file(self) -> None:
        engine = RulePackEngine((self.pack,))
        result = engine.evaluate_source(
            SourceFile(
                "sdkconfig",
                "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n",
                sha256="a" * 64,
                byte_size=53,
            )
        )

        self.assertEqual(
            ["example.device.secure_boot", "example.device.jtag_allowed"],
            [f.fact_type for f in result.facts],
        )
        self.assertTrue(all(f.state == "true" for f in result.facts))
        self.assertEqual(1, len(result.findings))
        finding = result.findings[0]
        self.assertEqual("example.device/RULE-001", finding.rule_id)
        assert finding.rule_provenance is not None
        self.assertEqual("same_file", finding.rule_provenance.scope)
        self.assertEqual(2, len(finding.rule_provenance.observed_fact_ids))
        self.assertNotIn("source_path", finding.rule_provenance.to_dict())

    def test_explicit_negative_fact_suppresses_composite_and_absence_stays_unknown(self) -> None:
        negative = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile(
                "sdkconfig",
                "CONFIG_SECURE_BOOT=y\n# CONFIG_SECURE_BOOT_ALLOW_JTAG is not set\n",
                sha256="b" * 64,
            )
        )
        missing = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile("sdkconfig", "CONFIG_SECURE_BOOT=y\n", sha256="c" * 64)
        )

        self.assertEqual((), negative.findings)
        self.assertIn("false", [fact.state for fact in negative.facts])
        self.assertEqual((), missing.findings)
        self.assertEqual(1, len(missing.facts))

    def test_duplicates_become_unknown_and_separate_files_do_not_join(self) -> None:
        engine = RulePackEngine((self.pack,))
        duplicate = engine.evaluate_source(
            SourceFile(
                "sdkconfig",
                "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n",
                sha256="d" * 64,
            )
        )
        first = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile("sdkconfig", "CONFIG_SECURE_BOOT=y\n", sha256="e" * 64)
        )
        second = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile("build/sdkconfig", "CONFIG_SECURE_BOOT_ALLOW_JTAG=y\n", sha256="f" * 64)
        )

        self.assertEqual((), duplicate.findings)
        self.assertIn("unknown", [fact.state for fact in duplicate.facts])
        self.assertEqual((), first.findings)
        self.assertEqual((), second.findings)

    def test_defaults_and_generated_config_are_marked_as_candidates(self) -> None:
        defaults = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile("sdkconfig.defaults", "CONFIG_SECURE_BOOT=y\n", sha256="1" * 64)
        )
        generated = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile(
                "sdkconfig",
                "CONFIG_SECURE_BOOT=y\n",
                sha256="2" * 64,
                generated_config=True,
            )
        )

        self.assertEqual("candidate", defaults.facts[0].applicability)
        self.assertEqual("candidate", generated.facts[0].applicability)
        self.assertEqual("selected-build-config", generated.facts[0].configuration_source)

    def test_line_limit_keeps_prior_settings_unknown_when_later_entries_are_unread(self) -> None:
        text = (
            "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n"
            + "\n" * 99_998
            + "# CONFIG_SECURE_BOOT is not set\n"
        )
        result = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile("sdkconfig", text, sha256=hashlib.sha256(text.encode()).hexdigest())
        )

        facts = {fact.fact_type: fact.state for fact in result.facts}
        self.assertEqual("unknown", facts["example.device.secure_boot"])
        self.assertEqual("unknown", facts["example.device.jtag_allowed"])
        self.assertEqual((), result.findings)
        self.assertTrue(any("line per-file limit" in item for item in result.limitations))

    def test_overlong_line_keeps_prior_setting_unknown_when_it_could_shadow_it(self) -> None:
        text = (
            "CONFIG_SECURE_BOOT=y\n"
            + "CONFIG_SECURE_BOOT=n"
            + "x" * 4096
            + "\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n"
        )
        result = RulePackEngine((self.pack,)).evaluate_source(
            SourceFile("sdkconfig", text, sha256=hashlib.sha256(text.encode()).hexdigest())
        )

        facts = {fact.fact_type: fact.state for fact in result.facts}
        self.assertEqual("unknown", facts["example.device.secure_boot"])
        self.assertEqual((), result.findings)
        self.assertTrue(any("line longer" in item for item in result.limitations))

    def test_exact_fact_limit_is_reported_as_partial_coverage(self) -> None:
        text = "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n"
        engine = RulePackEngine((self.pack,))
        with patch("vigil_fuse.rule_packs.engine.MAX_FACTS_PER_SCAN", 2):
            result = engine.evaluate_source(
                SourceFile("sdkconfig", text, sha256=hashlib.sha256(text.encode()).hexdigest())
            )

        self.assertTrue(engine.limited)
        self.assertTrue(any("2-fact limit" in item for item in engine.limitations))
        self.assertEqual(["example.device/RULE-001"], [item.rule_id for item in result.findings])

    def test_composites_use_facts_observed_before_rule_check_limit(self) -> None:
        pack = load_rule_pack_bytes(VALID_PACK.replace(b"all_of = [", b"any_of = [", 1))
        engine = RulePackEngine((pack,))
        text = "CONFIG_SECURE_BOOT=y\n"
        with patch("vigil_fuse.rule_packs.engine.MAX_RULE_FILE_CHECKS_PER_SCAN", 1):
            result = engine.evaluate_source(
                SourceFile("sdkconfig", text, sha256=hashlib.sha256(text.encode()).hexdigest())
            )

        self.assertTrue(engine.limited)
        self.assertEqual(["example.device/RULE-001"], [item.rule_id for item in result.findings])

    def test_skipped_path_selection_stops_at_its_check_budget(self) -> None:
        engine = RulePackEngine((self.pack,))
        path_matches = rule_pack_engine_module._path_matches
        with (
            patch.object(rule_pack_engine_module, "MAX_RULE_PATH_SELECTION_CHECKS_PER_SCAN", 1),
            patch.object(rule_pack_engine_module, "_path_matches", wraps=path_matches) as matcher,
        ):
            selected = engine.has_selected_fact_rule_for_path("src/main.c")

        self.assertIsNone(selected)
        self.assertEqual(1, matcher.call_count)
        self.assertTrue(engine.limited)
        self.assertTrue(any("rule/path selection limit" in item for item in engine.limitations))

    def test_skipped_path_selection_obeys_the_scan_deadline(self) -> None:
        engine = RulePackEngine((self.pack,), deadline=1.0)
        with patch("vigil_fuse.rule_packs.engine.time.monotonic", return_value=1.0):
            selected = engine.has_selected_fact_rule_for_path("sdkconfig")

        self.assertIsNone(selected)
        self.assertTrue(engine.limited)
        self.assertTrue(any("deadline" in item for item in engine.limitations))

    def test_skipped_path_selection_skips_all_disabled_rules_after_deadline(self) -> None:
        disabled = tuple(f"{self.pack.pack_id}/{rule.rule_id}" for rule in self.pack.facts)
        traversals = 0

        class CountingFacts(tuple):
            def __iter__(self):
                nonlocal traversals
                traversals += 1
                return super().__iter__()

        tracked_pack = replace(self.pack, facts=CountingFacts(self.pack.facts))
        engine = RulePackEngine((tracked_pack,), deadline=1.0, disabled_rule_ids=disabled)
        initial_traversals = traversals
        with (
            patch("vigil_fuse.rule_packs.engine.time.monotonic", return_value=1.0),
        ):
            selected = [engine.has_selected_fact_rule_for_path("sdkconfig") for _ in range(10)]

        self.assertEqual([False] * 10, selected)
        self.assertEqual(initial_traversals, traversals)
        self.assertFalse(engine.limited)


def _all_expected(left: TruthValue, right: TruthValue) -> TruthValue:
    if TruthValue.FALSE in {left, right}:
        return TruthValue.FALSE
    if left is TruthValue.UNKNOWN or right is TruthValue.UNKNOWN:
        return TruthValue.UNKNOWN
    return TruthValue.TRUE


def _any_expected(left: TruthValue, right: TruthValue) -> TruthValue:
    if TruthValue.TRUE in {left, right}:
        return TruthValue.TRUE
    if left is TruthValue.UNKNOWN or right is TruthValue.UNKNOWN:
        return TruthValue.UNKNOWN
    return TruthValue.FALSE


if __name__ == "__main__":
    unittest.main()
