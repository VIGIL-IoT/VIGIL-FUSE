from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "corpus-manifest-1.0.schema.json"
MANIFEST_PATH = ROOT / "CORPUS_MANIFEST.json"
ALLOWED_DISPOSITIONS = {
    "CORPUS_CASES",
    "NOT_RUN_ACTIVE",
    "NOT_APPLICABLE",
    "OPTIONAL_EXTERNAL_NOT_RUN",
    "SOLVER_FIXTURE_NOT_RUN",
    "EXPERIMENTAL_NO_CORPUS_YET",
}
ALLOWED_PROFILES = {"generic", "esp-idf", "zephyr", "embedded-linux", "rtl"}
ALLOWED_FLAGS = {
    "--no-network",
    "--no-sbom",
    "--no-vulnerabilities",
    "--vulnerabilities",
    "--no-firmware",
    "--firmware",
    "--no-ghidra",
    "--no-git-history",
}
PATH_OPTIONS = {
    "--build-dir": "directory",
    "--platformio-config": "file",
    "--compile-commands": "file",
    "--hardware-bom": "file",
    "--hardware-netlist": "file",
    "--vex": "file",
    "--provenance": "file",
    "--zephyr-hardening-report": "file",
}
VALUE_OPTIONS = {"--disable-rule", "--rtl-parser", "--platformio-env", "--product-purl", *PATH_OPTIONS}
MAX_FILE_BYTES = 262144
MAX_TOTAL_BYTES = 5 * 1024 * 1024


def fail(message: str) -> None:
    raise ValueError(message)


def check_keys(value: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail(f"{label} must be an object")
    if set(value) != expected:
        fail(f"{label} keys differ; missing={sorted(expected - set(value))}, unknown={sorted(set(value) - expected)}")
    return value


def check_local_schema_references(value: Any) -> None:
    if isinstance(value, dict):
        reference = value.get("$ref")
        if reference is not None and (
            not isinstance(reference, str) or not reference.startswith("#")
        ):
            fail("Manifest schema may only use local JSON references")
        for child in value.values():
            check_local_schema_references(child)
    elif isinstance(value, list):
        for child in value:
            check_local_schema_references(child)


def safe_path(value: str) -> Path:
    if not isinstance(value, str) or not value or "\\" in value:
        fail("Fixture paths must be non-empty POSIX relative paths")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(part in {".", ".."} for part in relative.parts):
        fail(f"Unsafe fixture path: {value}")
    target = ROOT.joinpath(*relative.parts)
    root = ROOT.resolve()
    if not target.resolve().is_relative_to(root):
        fail(f"Fixture path escapes the corpus: {value}")
    cursor = ROOT
    for part in relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            fail(f"Fixture path contains a symbolic link: {value}")
    return target


def safe_case_path(fixture_dir: Path, value: str, kind: str) -> Path:
    if not isinstance(value, str) or not value or "\\" in value:
        fail("Invocation file paths must be POSIX paths relative to their fixture")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(part in {".", ".."} for part in relative.parts):
        fail(f"Unsafe invocation path: {value}")
    target = fixture_dir.joinpath(*relative.parts)
    root = fixture_dir.resolve()
    if not target.resolve().is_relative_to(root):
        fail(f"Invocation path escapes its fixture: {value}")
    cursor = fixture_dir
    for part in relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            fail(f"Invocation path contains a symbolic link: {value}")
    if kind == "directory" and not target.is_dir():
        fail(f"Invocation directory is missing: {value}")
    if kind == "file" and not target.is_file():
        fail(f"Invocation file is missing: {value}")
    return target


def validate_invocation(
    invocation: dict[str, Any],
    fixture_dir: Path,
    rules: dict[str, Any],
    label: str,
    *,
    scan_target: Path | None = None,
) -> None:
    invocation = check_keys(invocation, {"command", "profile", "args"}, f"invocation in {label}")
    command = invocation["command"]
    profile = invocation["profile"]
    args = invocation["args"]
    if command not in {"scan", "physical-reachability", "flight-bus", "seu", "digital-twin"}:
        fail(f"Unsupported corpus command: {label}")
    if command == "scan":
        if profile not in ALLOWED_PROFILES:
            fail(f"Invalid scan profile: {label}")
        flags = ALLOWED_FLAGS
        value_options = VALUE_OPTIONS | {"--format"}
    else:
        if profile is not None:
            fail(f"Non-scan corpus command must not declare a profile: {label}")
        flags = set()
        value_options = {
            "physical-reachability": {"--dts", "--netlist", "--finding", "--resource", "--node", "--compatible", "--mmio", "--component", "--pin", "--mapping-evidence"},
            "flight-bus": {"--source", "--policy"},
            "seu": {"--source"},
            "digital-twin": {"--svd", "--peripheral", "--hardware-bom", "--format"},
        }[command]
    if not isinstance(args, list) or any(not isinstance(arg, str) or not arg for arg in args):
        fail(f"Command arguments must be non-empty strings: {label}")
    if command == "scan" and "--no-network" not in args:
        fail(f"Every scan corpus invocation must explicitly disable network access: {label}")
    index = 0
    seen: dict[str, list[str]] = {}
    while index < len(args):
        arg = args[index]
        if arg in flags:
            seen.setdefault(arg, []).append("")
            index += 1
            continue
        if arg not in value_options or index + 1 >= len(args):
            fail(f"Unsafe or unsupported command argument in {label}: {arg}")
        value = args[index + 1]
        if not value or value.startswith("--") or len(value) > 512 or any(ord(char) < 32 for char in value):
            fail(f"Missing or malformed value for {arg} in {label}")
        seen.setdefault(arg, []).append(value)
        if arg == "--disable-rule" and value not in rules:
            fail(f"Unknown disabled native rule in {label}: {value}")
        if arg == "--rtl-parser" and value not in {"native", "antlr", "auto"}:
            fail(f"Unsupported RTL parser in {label}: {value}")
        if arg == "--format" and value != "json":
            fail(f"Corpus commands must use JSON output: {label}")
        if arg == "--platformio-env" and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
            fail(f"Invalid PlatformIO environment name in {label}")
        if arg == "--product-purl" and not re.fullmatch(r"pkg:[A-Za-z0-9.+-]+/[A-Za-z0-9._+@/-]{1,400}", value):
            fail(f"Invalid product package URL in {label}")
        if arg in PATH_OPTIONS:
            if arg == "--provenance":
                target_path = scan_target or fixture_dir
                base = target_path.parent if target_path.is_file() else target_path
                try:
                    relative = base.joinpath(*PurePosixPath(value).parts).relative_to(fixture_dir.resolve())
                except ValueError:
                    fail(f"Provenance path escapes its fixture in {label}")
                safe_case_path(fixture_dir, relative.as_posix(), PATH_OPTIONS[arg])
            else:
                safe_case_path(fixture_dir, value, PATH_OPTIONS[arg])
        if arg in {"--dts", "--netlist", "--policy", "--svd", "--hardware-bom", "--source"}:
            path_value = value.partition("=")[2] if arg == "--source" and "=" in value else value
            safe_case_path(fixture_dir, path_value, "file")
        if arg == "--source" and command == "flight-bus":
            app, separator, source_path = value.partition("=")
            if not separator or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", app):
                fail(f"Invalid flight-bus source assignment in {label}")
            safe_case_path(fixture_dir, source_path, "file")
        if arg == "--mmio" and not re.fullmatch(r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)", value):
            fail(f"Invalid physical address in {label}")
        if arg in {"--pin", "--peripheral", "--component", "--resource"} and not re.fullmatch(r"[A-Za-z0-9_./:-]{1,160}", value):
            fail(f"Invalid selected identifier in {label}: {arg}")
        index += 2
    if command == "scan":
        for positive, negative in (("--firmware", "--no-firmware"), ("--vulnerabilities", "--no-vulnerabilities")):
            if positive in seen and negative in seen:
                fail(f"Conflicting scan arguments in {label}: {positive} and {negative}")
    else:
        required = {
            "physical-reachability": {"--dts", "--netlist", "--finding", "--resource", "--component", "--pin", "--mapping-evidence"},
            "flight-bus": {"--source"},
            "seu": {"--source"},
            "digital-twin": {"--svd"},
        }[command]
        if not required.issubset(seen):
            fail(f"Missing required {command} arguments in {label}: {sorted(required - set(seen))}")
        if command == "physical-reachability" and "--node" in seen and ("--compatible" in seen or "--mmio" in seen):
            fail(f"Conflicting physical resource selectors in {label}")


def is_json_value(value: Any) -> bool:
    if value is None or isinstance(value, (str, bool, int, float)):
        return not isinstance(value, float) or math.isfinite(value)
    if isinstance(value, list):
        return all(is_json_value(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and is_json_value(item) for key, item in value.items())
    return False


def validate() -> tuple[int, int, int]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema" or schema.get("additionalProperties") is not False:
        fail("Manifest schema is not strict JSON Schema Draft 2020-12")
    check_local_schema_references(schema)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    try:
        import jsonschema
    except ImportError:
        fail("Schema validation requires jsonschema; install jsonschema>=4.26.0,<5")
    try:
        validator = jsonschema.Draft202012Validator
        validator.check_schema(schema)
    except jsonschema.exceptions.SchemaError as exc:
        fail(f"Manifest schema is invalid: {exc.message}")
    errors = sorted(
        validator(schema).iter_errors(manifest),
        key=lambda error: tuple(str(part) for part in error.absolute_path),
    )
    if errors:
        details = "; ".join(
            f"{'/'.join(str(part) for part in error.absolute_path) or '<root>'}: {error.message}"
            for error in errors[:5]
        )
        fail(f"Manifest does not satisfy its JSON Schema: {details}")
    top_keys = {"schema_version", "corpus_version", "origin", "native_rules", "capabilities", "cases"}
    check_keys(manifest, top_keys, "manifest")
    if manifest["schema_version"] != "1.0" or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(manifest["corpus_version"])):
        fail("Unsupported schema version or invalid corpus version")
    origin_keys = {"fuse_version", "main_sha", "native_rule_count", "capability_count", "external_analyzers", "producer_capabilities", "support_matrix_sha256"}
    origin = check_keys(manifest["origin"], origin_keys, "origin")
    if not re.fullmatch(r"[0-9a-f]{40}", str(origin["main_sha"])) or not re.fullmatch(r"[0-9a-f]{64}", str(origin["support_matrix_sha256"])):
        fail("Origin commit or support-matrix digest is invalid")
    rules_raw = manifest["native_rules"]
    capabilities_raw = manifest["capabilities"]
    cases_raw = manifest["cases"]
    if not all(isinstance(items, list) and items for items in (rules_raw, capabilities_raw, cases_raw)):
        fail("Rules, capabilities, and cases must be non-empty arrays")
    if origin["native_rule_count"] != len(rules_raw) or origin["capability_count"] != len(capabilities_raw):
        fail("Origin inventory counts do not match the manifest")

    rule_keys = {"rule_id", "rule_version", "category", "scanner", "positive_case", "negative_case", "reviewed_against_rule_version"}
    rules: dict[str, dict[str, Any]] = {}
    for index, rule in enumerate(rules_raw):
        check_keys(rule, rule_keys, f"native_rules[{index}]")
        rule_id = rule["rule_id"]
        if not isinstance(rule_id, str) or not rule_id or rule_id in rules:
            fail(f"Invalid or duplicate native rule ID: {rule_id}")
        if not all(isinstance(rule[key], str) and rule[key] for key in ("rule_version", "category", "scanner", "positive_case", "negative_case", "reviewed_against_rule_version")):
            fail(f"Incomplete native rule metadata: {rule_id}")
        if rule["reviewed_against_rule_version"] != rule["rule_version"]:
            fail(f"Rule version requires explicit review: {rule_id}")
        rules[rule_id] = rule

    case_keys = {"case_id", "capability", "rule_id", "rule_version", "fixture", "target", "fixture_files", "case_type", "expected_signal", "security_interpretation", "notes", "invocation", "expected"}
    fixture_file_keys = {"path", "sha256"}
    expected_keys = {"findings_by_rule", "findings", "analyzer_statuses", "capability_id", "capability_status", "discovery_complete", "input_inventory_complete", "exit_code", "report_fields", "artifacts_present"}
    finding_keys = {"rule_id", "rule_version", "analyzer", "category", "file", "start_line", "applicability", "validation_method", "evidence_nonempty"}
    case_map: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    for index, case in enumerate(cases_raw):
        check_keys(case, case_keys, f"cases[{index}]")
        case_id = case["case_id"]
        if not isinstance(case_id, str) or not case_id or case_id in case_map:
            fail(f"Invalid or duplicate case ID: {case_id}")
        if case["case_type"] not in {"positive", "negative", "abstention", "partial", "optional", "capability"}:
            fail(f"Invalid case type: {case_id}")
        if case["expected_signal"] not in {"finding", "no_finding", "abstain", "partial", "unavailable", "capability_evidence"}:
            fail(f"Invalid expected signal: {case_id}")
        rule_id = case["rule_id"]
        if rule_id is None:
            if case["rule_version"] is not None:
                fail(f"Capability-only case cannot declare a native rule version: {case_id}")
        elif rule_id not in rules or case["rule_version"] != rules[rule_id]["rule_version"]:
            fail(f"Case rule is absent or version-mismatched: {case_id}")
        if not all(isinstance(case[key], str) and case[key].strip() for key in ("capability", "security_interpretation", "notes")):
            fail(f"Case metadata is incomplete: {case_id}")
        fixture_dir = safe_path(case["fixture"])
        if not fixture_dir.is_dir() or not isinstance(case["fixture_files"], list) or not case["fixture_files"]:
            fail(f"Fixture directory or file list is missing: {case_id}")
        listed_files: set[str] = set()
        for fixture in case["fixture_files"]:
            check_keys(fixture, fixture_file_keys, f"fixture file in {case_id}")
            if not isinstance(fixture["path"], str) or fixture["path"] in listed_files:
                fail(f"Duplicate or invalid fixture path: {case_id}")
            listed_files.add(fixture["path"])
            if not re.fullmatch(r"[0-9a-f]{64}", str(fixture["sha256"])):
                fail(f"Invalid fixture digest: {case_id}")
            path = safe_path(f"{case['fixture']}/{fixture['path']}")
            if not path.is_file():
                fail(f"Fixture file missing: {case_id}/{fixture['path']}")
            size = path.stat().st_size
            total_bytes += size
            if size > MAX_FILE_BYTES or total_bytes > MAX_TOTAL_BYTES:
                fail("Fixture size exceeds the corpus safety limit")
            if hashlib.sha256(path.read_bytes()).hexdigest() != fixture["sha256"]:
                fail(f"Fixture hash mismatch: {case_id}/{fixture['path']}")
        actual_files = {p.relative_to(fixture_dir).as_posix() for p in fixture_dir.rglob("*") if p.is_file()}
        if actual_files != listed_files:
            fail(f"Fixture file inventory differs from the manifest: {case_id}")
        target_value = case["target"]
        target = fixture_dir if target_value == "." else safe_case_path(fixture_dir, target_value, "file")
        if not target.is_file() and not target.is_dir():
            fail(f"Scan target is missing: {case_id}")
        validate_invocation(case["invocation"], fixture_dir, rules, case_id, scan_target=target)
        expected = case["expected"]
        if not isinstance(expected, dict):
            fail(f"Expected result must be an object: {case_id}")
        # Variants are optional; the base contract remains the default expectation.
        expected = check_keys(expected, expected_keys | ({"variants"} if "variants" in expected else set()), f"expected result in {case_id}")
        if expected["exit_code"] not in {0, 1, 2}:
            fail(f"Unexpected CLI exit code in {case_id}")
        if not isinstance(expected["findings_by_rule"], dict) or not isinstance(expected["findings"], list) or not isinstance(expected["analyzer_statuses"], dict) or not isinstance(expected["report_fields"], dict) or not isinstance(expected["artifacts_present"], list):
            fail(f"Malformed expected finding, analyzer, or report records: {case_id}")
        if any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name) for name in expected["artifacts_present"]):
            fail(f"Malformed required artifact names: {case_id}")
        if not all(isinstance(key, str) and re.fullmatch(r"[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*", key) and is_json_value(value) for key, value in expected["report_fields"].items()):
            fail(f"Malformed report field expectations: {case_id}")
        for variant in expected.get("variants", []):
            check_keys(variant, {"when_tools", "overrides"}, f"variant in {case_id}")
            conditions = variant["when_tools"]
            if not isinstance(conditions, dict) or not conditions:
                fail(f"Variant conditions must name optional tools: {case_id}")
            if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(tool)) or state not in {"available", "unavailable"} for tool, state in conditions.items()):
                fail(f"Invalid optional-tool condition: {case_id}")
            override_keys = {"exit_code", "capability_status", "analyzer_statuses", "report_fields", "artifacts_present"}
            overrides = variant["overrides"]
            if not isinstance(overrides, dict) or not overrides or not set(overrides).issubset(override_keys):
                fail(f"Invalid optional-tool expectation override: {case_id}")
            if "exit_code" in overrides and overrides["exit_code"] not in {0, 1, 2}:
                fail(f"Invalid variant exit code: {case_id}")
            if "report_fields" in overrides and (not isinstance(overrides["report_fields"], dict) or not all(re.fullmatch(r"[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*", key) and is_json_value(value) for key, value in overrides["report_fields"].items())):
                fail(f"Malformed optional-tool report fields: {case_id}")
            if "analyzer_statuses" in overrides and (not isinstance(overrides["analyzer_statuses"], dict) or any(not isinstance(name, str) or status not in {"completed", "partial", "unavailable", "incompatible", "timeout", "unsupported", "skipped", "failed"} for name, status in overrides["analyzer_statuses"].items())):
                fail(f"Malformed optional-tool analyzer statuses: {case_id}")
        observed_counts: dict[str, int] = {}
        for finding in expected["findings"]:
            check_keys(finding, finding_keys, f"expected finding in {case_id}")
            if not isinstance(finding["rule_id"], str) or not finding["rule_id"] or not isinstance(finding["analyzer"], str) or not finding["analyzer"]:
                fail(f"Expected finding is missing its rule or analyzer ID: {case_id}")
            if finding["rule_id"] in rules and finding["rule_version"] != rules[finding["rule_id"]]["rule_version"]:
                fail(f"Expected native finding has a rule-version mismatch: {case_id}")
            if finding["rule_id"] not in rules and finding["rule_version"] is not None and (not isinstance(finding["rule_version"], str) or not finding["rule_version"]):
                fail(f"Invalid component-finding version: {case_id}")
            if not isinstance(finding["file"], str) or not finding["file"]:
                fail(f"Expected finding has no source path: {case_id}")
            if finding["start_line"] is not None and (not isinstance(finding["start_line"], int) or finding["start_line"] < 1):
                fail(f"Invalid expected finding line: {case_id}")
            if not isinstance(finding["evidence_nonempty"], bool):
                fail(f"Invalid expected evidence state: {case_id}")
            observed_counts[finding["rule_id"]] = observed_counts.get(finding["rule_id"], 0) + 1
        if observed_counts != expected["findings_by_rule"]:
            fail(f"Expected finding list and count map disagree: {case_id}")
        case_map[case_id] = case

    capability_keys = {"capability_id", "classification", "support_label", "execution_classes", "disposition", "reason", "case_ids"}
    capabilities: dict[str, dict[str, Any]] = {}
    for index, capability in enumerate(capabilities_raw):
        check_keys(capability, capability_keys, f"capabilities[{index}]")
        capability_id = capability["capability_id"]
        if not isinstance(capability_id, str) or not capability_id or capability_id in capabilities:
            fail(f"Invalid or duplicate capability ID: {capability_id}")
        if capability["disposition"] not in ALLOWED_DISPOSITIONS or not isinstance(capability["reason"], str) or not capability["reason"].strip():
            fail(f"Capability has no explicit disposition or rationale: {capability_id}")
        if not isinstance(capability["case_ids"], list) or any(case_id not in case_map for case_id in capability["case_ids"]):
            fail(f"Capability references an unknown case: {capability_id}")
        if capability["disposition"] == "CORPUS_CASES" and not capability["case_ids"]:
            fail(f"Capability marked as covered has no corpus cases: {capability_id}")
        capabilities[capability_id] = capability

    # A single case may exercise multiple capabilities, so capability links are intentionally many-to-many.
    for rule_id, rule in rules.items():
        for field, kind in (("positive_case", "positive"), ("negative_case", "negative")):
            case_id = rule[field]
            case = case_map.get(case_id)
            if case is None or case["rule_id"] != rule_id or case["case_type"] != kind:
                fail(f"Rule lacks its required {kind} case: {rule_id}")
    for case in case_map.values():
        if case["capability"] not in capabilities or case["expected"]["capability_id"] not in capabilities:
            fail(f"Case references an unknown capability: {case['case_id']}")
        for capability_id in {case["capability"], case["expected"]["capability_id"]}:
            if case["case_id"] not in capabilities[capability_id]["case_ids"]:
                fail(f"Capability {capability_id} does not reference case {case['case_id']}")
    return len(rules), len(case_map), len(capabilities)


def main() -> int:
    try:
        rules, cases, capabilities = validate()
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        print(f"FUSE corpus integrity failed: {exc}", file=sys.stderr)
        return 1
    print(f"FUSE corpus integrity passed: {rules} native rules, {cases} cases, {capabilities} capabilities")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
