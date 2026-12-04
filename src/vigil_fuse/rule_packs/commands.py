from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .catalog import bundled_rule_pack_ids, load_bundled_rule_pack, load_rule_pack_spec
from .fixtures import run_rule_pack_fixtures
from .model import RulePack


def run_rules_command(args: argparse.Namespace) -> int:
    if args.rules_action == "list":
        payload = {
            "publisher_metadata_is_a_claim": True,
            "packs": [
                _pack_summary(load_bundled_rule_pack(pack_id), catalog_id=pack_id)
                for pack_id in bundled_rule_pack_ids()
            ],
        }
        _write_payload(payload, args.format)
        return 0

    pack = load_rule_pack_spec(args.pack)
    if args.rules_action == "validate":
        payload = _validation_summary(pack)
        _write_payload(payload, args.format)
        return 0
    if args.rules_action == "test":
        summary = run_rule_pack_fixtures(pack, args.fixtures)
        payload = summary.to_dict()
        _write_payload(payload, args.format)
        return (
            1
            if summary.positive_failures
            or summary.negative_failures
            or summary.contextual_failures
            or summary.malformed_failures
            or summary.untested_rules
            else 0
        )
    raise ValueError(f"unsupported rules action: {args.rules_action}")


def _pack_summary(pack: RulePack, *, catalog_id: str | None = None) -> dict[str, object]:
    return {
        "id": catalog_id or pack.pack_id,
        "pack_id": pack.pack_id,
        "name": pack.name,
        "version": pack.pack_version,
        "source_kind": pack.source_kind,
        "publisher_category_claim": pack.publisher_category_claim,
        "publisher_category_status": (
            "bundled" if pack.source_kind == "fuse-bundled" else "unverified"
        ),
        "claimed_maintainer": pack.maintainer,
        "rules": len(pack.rule_ids),
    }


def _validation_summary(pack: RulePack) -> dict[str, object]:
    rules: list[dict[str, str]] = []
    for rule in pack.facts:
        rules.append(
            {
                "id": rule.rule_id,
                "version": rule.rule_version,
                "kind": "fact",
                "declared_maturity": rule.maturity,
                "maturity_source": "pack-claim",
            }
        )
    for composite_rule in pack.composites:
        rules.append(
            {
                "id": composite_rule.rule_id,
                "version": composite_rule.rule_version,
                "kind": "composite",
                "declared_maturity": composite_rule.maturity,
                "maturity_source": "pack-claim",
            }
        )
    return {
        "pack_id": pack.pack_id,
        "name": pack.name,
        "pack_version": pack.pack_version,
        "schema_version": pack.schema_version,
        "sha256": pack.sha256,
        "source_kind": pack.source_kind,
        "publisher_category_claim": pack.publisher_category_claim,
        "publisher_category_status": (
            "bundled" if pack.source_kind == "fuse-bundled" else "unverified"
        ),
        "claimed_maintainer": pack.maintainer,
        "publisher_metadata_is_a_claim": True,
        "rules_loaded": len(rules),
        "valid_rules": len(rules),
        "invalid_rules": 0,
        "rules": rules,
    }


def _write_payload(payload: dict[str, Any], output_format: str) -> None:
    if output_format == "json":
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
        return
    if "packs" in payload:
        sys.stdout.write("Publisher and maintainer metadata are pack claims, not endorsements.\n")
        for pack in payload["packs"]:
            sys.stdout.write(
                f"{pack['id']} ({pack['pack_id']} {pack['version']}): "
                f"{pack['name']} [{pack['rules']} rules, {pack['source_kind']}, "
                f"publisher {pack['publisher_category_claim']} ({pack['publisher_category_status']})]\n"
            )
        if not payload["packs"]:
            sys.stdout.write("No bundled rule packs are available.\n")
        return
    if "rules_loaded" in payload:
        for key in (
            "pack_id",
            "pack_version",
            "rules_loaded",
            "valid_rules",
            "invalid_rules",
            "tested_rules",
            "untested_rules",
            "positive_passes",
            "positive_failures",
            "negative_passes",
            "negative_failures",
            "contextual_cases",
            "contextual_passes",
            "contextual_failures",
            "malformed_cases",
            "malformed_passes",
            "malformed_failures",
            "coverage",
        ):
            if key in payload:
                sys.stdout.write(f"{key.replace('_', ' ').capitalize()}: {payload[key]}\n")
        for case in payload.get("cases", []):
            status = "PASS" if case["passed"] else "FAIL"
            sys.stdout.write(f"Case {case['name']} [{case['kind']}]: {status}\n")
            for failure in case["failures"]:
                sys.stdout.write(f"  {failure}\n")
        return
    if "rules" in payload:
        for key, value in payload.items():
            if key != "rules":
                sys.stdout.write(f"{key.replace('_', ' ').capitalize()}: {value}\n")
        for rule in payload["rules"]:
            sys.stdout.write(
                f"{rule['kind']} {rule['id']}@{rule['version']}: "
                f"{rule['declared_maturity']} ({rule['maturity_source']})\n"
            )
        return
    for key, value in payload.items():
        sys.stdout.write(f"{key.replace('_', ' ').capitalize()}: {value}\n")
