"""Measure bounded stages of the bundled declarative rule-pack engine."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import tomllib
import time
from collections.abc import Callable
from importlib.resources import files
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker  # type: ignore[import-untyped]

from vigil_fuse.model import SourceFile
from vigil_fuse.rule_packs.catalog import load_bundled_rule_pack
from vigil_fuse.rule_packs.engine import (
    RulePackEngine,
    TruthValue,
    _parse_requested_config_keys,
    evaluate_expression,
)
from vigil_fuse.rule_packs.loader import load_rule_pack_bytes


CONFIG_TEXT = """CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_ALLOW_JTAG=y
CONFIG_FLASH_ENCRYPTION_ENABLED=y
CONFIG_FLASH_ENCRYPTION_IN_DEVELOPMENT_MODE=y
CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY=n
CONFIG_ESP_TLS_INSECURE=y
CONFIG_OTHER_KCONFIG_VALUE=y
CONFIG_ANOTHER_KCONFIG_VALUE=n
"""
WARMUP_ITERATIONS = 5


def measure(
    operation: Callable[[], object], *, iterations: int, repetitions: int
) -> dict[str, Any]:
    for _ in range(WARMUP_ITERATIONS):
        operation()
    samples: list[float] = []
    for _ in range(repetitions):
        started = time.perf_counter_ns()
        for _ in range(iterations):
            operation()
        elapsed = time.perf_counter_ns() - started
        samples.append(elapsed / iterations / 1_000)
    return {
        "unit": "microseconds per operation",
        "median": statistics.median(samples),
        "minimum": min(samples),
        "samples": samples,
    }


def run(iterations: int, repetitions: int) -> dict[str, Any]:
    package = files("vigil_fuse")
    pack_resource = files("vigil_fuse.rule_packs").joinpath("packs", "esp_idf_core.toml")
    pack_bytes = pack_resource.read_bytes()
    pack = load_bundled_rule_pack("esp-idf-core")
    source = SourceFile("sdkconfig", CONFIG_TEXT)
    wanted = frozenset(rule.key for rule in pack.facts)
    fact_only_rule_ids = tuple(f"{pack.pack_id}/{rule.rule_id}" for rule in pack.composites)
    schema_document = json.loads(
        package.joinpath("schemas", "rule-pack-1.0.schema.json").read_text(encoding="utf-8")
    )
    pack_document = tomllib.loads(pack_bytes.decode("utf-8"))
    validator = Draft202012Validator(schema_document, format_checker=FormatChecker())
    expression = pack.composites[0].expression
    true_facts = {rule.fact_type: TruthValue.TRUE for rule in pack.facts}

    measurements = {
        "pack_load_and_semantic_validation": measure(
            lambda: load_rule_pack_bytes(pack_bytes),
            iterations=iterations,
            repetitions=repetitions,
        ),
        "json_schema_validation": measure(
            lambda: validator.validate(pack_document),
            iterations=iterations,
            repetitions=repetitions,
        ),
        "configuration_parse_and_fact_collection": measure(
            lambda: _parse_requested_config_keys(source, wanted),
            iterations=iterations,
            repetitions=repetitions,
        ),
        "fact_only_engine_evaluation": measure(
            lambda: RulePackEngine((pack,), disabled_rule_ids=fact_only_rule_ids).evaluate_source(
                source
            ),
            iterations=iterations,
            repetitions=repetitions,
        ),
        "full_fact_and_composite_engine_evaluation": measure(
            lambda: RulePackEngine((pack,)).evaluate_source(source),
            iterations=iterations,
            repetitions=repetitions,
        ),
        "direct_composite_expression_evaluation": measure(
            lambda: evaluate_expression(expression, true_facts),
            iterations=iterations,
            repetitions=repetitions,
        ),
    }
    full_evaluation = RulePackEngine((pack,)).evaluate_source(source)
    return {
        "schema_version": "1.0",
        "benchmark_kind": "synthetic-rule-pack-microbenchmark",
        "environment": {
            "python": platform.python_version(),
            "operating_system": platform.system(),
        },
        "pack": {
            "pack_id": pack.pack_id,
            "pack_version": pack.pack_version,
            "sha256": pack.sha256,
            "fact_rules": len(pack.facts),
            "composite_rules": len(pack.composites),
        },
        "input": {
            "kind": "fixed synthetic sdkconfig text",
            "bytes": len(CONFIG_TEXT.encode("utf-8")),
            "lines": len(CONFIG_TEXT.splitlines()),
            "facts_observed": len(full_evaluation.facts),
            "findings_emitted": len(full_evaluation.findings),
        },
        "method": {
            "iterations_per_sample": iterations,
            "repetitions": repetitions,
            "warmup_operations": WARMUP_ITERATIONS,
            "clock": "time.perf_counter_ns",
            "limitations": [
                "Synthetic microbenchmark only; not a repository-scale throughput result.",
                "The full engine stage combines file selector checks, config parsing, facts, and composites.",
                "Direct expression timing isolates one validated composite expression.",
                "No accuracy, memory ceiling, or field-performance claim is made.",
            ],
        },
        "measurements": measurements,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=200)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 5_000:
        parser.error("--iterations must be between 1 and 5000")
    if not 3 <= args.repetitions <= 15:
        parser.error("--repetitions must be between 3 and 15")
    report = run(args.iterations, args.repetitions)
    output = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is None:
        print(output, end="")
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
