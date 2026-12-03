from __future__ import annotations

import io
import json
import shutil
from dataclasses import replace
from contextlib import redirect_stderr, redirect_stdout
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator
import pytest

import vigil_fuse.scanner as scanner_module
import vigil_fuse.rule_packs.engine as rule_pack_engine_module
from vigil_fuse.cli import main
from vigil_fuse.reporting import to_json
from vigil_fuse.rule_execution import RuleExecutionResult
from vigil_fuse.sarif import to_sarif
from vigil_fuse.scanner import scan
from vigil_fuse.rule_packs.catalog import load_bundled_rule_pack, load_rule_packs
from vigil_fuse.rule_packs.engine import RulePackEngine
from vigil_fuse.rule_packs.fixtures import run_rule_pack_fixtures
from vigil_fuse.rule_packs.loader import (
    PackLoadError,
    load_rule_pack_bytes,
    load_rule_pack_file,
)


BUILTIN_PACK = "builtin:esp-idf-core"


def _run_cli(arguments: list[str]) -> tuple[int, str]:
    output = io.StringIO()
    errors = io.StringIO()
    try:
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(arguments, _show_banner=False)
    except SystemExit as error:
        code = int(error.code or 0)
    return code, output.getvalue()


def test_scan_without_rule_packs_keeps_pack_outputs_empty(tmp_path: Path) -> None:
    (tmp_path / "sdkconfig").write_text("CONFIG_SECURE_BOOT=y\n", encoding="utf-8")

    result = scan(tmp_path, profile="esp-idf")
    report = json.loads(to_json(result))

    assert result.rule_packs == ()
    assert result.facts == ()
    assert report["schema_version"] == "1.17"
    assert report["scan"]["rule_packs"] == []
    assert report["facts"] == []
    assert "vigil.esp-idf/ESP-JTAG-WITH-SECURITY" not in result.rules_available


def test_scan_includes_selected_pack_facts_composites_and_provenance(tmp_path: Path) -> None:
    (tmp_path / "sdkconfig").write_text(
        "\n".join(
            (
                "CONFIG_SECURE_BOOT=y",
                "CONFIG_SECURE_BOOT_ALLOW_JTAG=y",
                "CONFIG_SECURE_FLASH_ENC_ENABLED=y",
                "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=y",
                "",
            )
        ),
        encoding="utf-8",
    )

    result = scan(tmp_path, profile="esp-idf", rule_packs=(BUILTIN_PACK,))
    report = json.loads(to_json(result))
    pack_findings = [item for item in result.findings if item.analyzer == "fuse-rule-pack"]

    assert {item.rule_id for item in pack_findings} == {
        "vigil.esp-idf/ESP-JTAG-WITH-SECURITY",
        "vigil.esp-idf/ESP-FLASH-ENCRYPTION-DEVELOPMENT-MODE",
    }
    assert len(pack_findings) == 2
    report_pack_findings = [
        item for item in report["findings"] if item["analyzer"] == "fuse-rule-pack"
    ]
    assert len(report_pack_findings) == 2
    pack_analyzer = next(
        item for item in report["coverage"]["analyzers"] if item["name"] == "fuse-rule-packs"
    )
    assert pack_analyzer["findings"] == len(report_pack_findings)
    assert report["summary"]["finding_count"] == len(report["findings"])
    assert len(result.facts) == 4
    assert result.rule_packs[0].source_kind == "fuse-bundled"
    assert result.rule_packs[0].publisher_category_status == "bundled"
    assert all(item.rule_provenance is not None for item in pack_findings)
    assert all(item.rule_provenance.scope == "same_file" for item in pack_findings)
    assert all(item.rule_provenance.maturity == "VALIDATED_SYNTHETIC" for item in pack_findings)
    assert all(
        item.rule_provenance.maturity_basis == "bundled-synthetic-fixtures"
        for item in pack_findings
    )
    assert report["scan"]["rule_packs"][0]["pack_id"] == "vigil.esp-idf"
    assert {item["state"] for item in report["facts"]} == {"true"}
    assert any(item["name"] == "fuse-rule-packs" for item in report["coverage"]["analyzers"])

    schema = json.loads(
        (
            Path(__file__).parents[1] / "src/vigil_fuse/schemas/fuse-report-1.17.schema.json"
        ).read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(report)


def test_rules_commands_list_validate_and_test_bundled_pack() -> None:
    list_code, list_output = _run_cli(["rules", "list", "--format", "json"])
    validate_code, validate_output = _run_cli(
        ["rules", "validate", BUILTIN_PACK, "--format", "json"]
    )
    test_code, test_output = _run_cli(["rules", "test", BUILTIN_PACK, "--format", "json"])

    assert list_code == validate_code == test_code == 0
    assert json.loads(list_output)["packs"][0]["id"] == "esp-idf-core"
    validation = json.loads(validate_output)
    assert validation["rules_loaded"] == validation["valid_rules"] == 8
    summary = json.loads(test_output)
    assert summary["tested_rules"] == 8
    assert summary["untested_rules"] == []
    assert summary["positive_failures"] == summary["negative_failures"] == 0
    assert summary["positive_passes"] > 0
    assert summary["negative_passes"] > 0
    assert summary["contextual_cases"] > 0
    assert summary["malformed_cases"] > 0


def test_composite_without_a_positive_fixture_is_reported_untested(tmp_path: Path) -> None:
    pack = load_bundled_rule_pack("esp-idf-core")
    fact_type = pack.facts[0].fact_type
    unexercised_composite = replace(
        pack.composites[0],
        rule_id="TEST-NEVER-FIRES",
        expression={
            "all_of": [
                {"fact_type": fact_type, "state": "true"},
                {"fact_type": fact_type, "state": "false"},
            ]
        },
    )
    pack_with_unexercised_rule = replace(
        pack,
        composites=(*pack.composites, unexercised_composite),
    )
    fixture_dir = tmp_path / "fixtures"
    shutil.copytree(
        Path(__file__).parents[1] / "src/vigil_fuse/rule_packs/fixtures/esp-idf-core",
        fixture_dir,
    )

    summary = run_rule_pack_fixtures(pack_with_unexercised_rule, fixture_dir=fixture_dir)

    assert summary.tested_rules == len(pack.rule_ids)
    assert summary.untested_rules == ("TEST-NEVER-FIRES",)
    assert summary.coverage == 100 * len(pack.rule_ids) / len(pack_with_unexercised_rule.rule_ids)


def test_rule_pack_unknown_field_cannot_forge_cli_error_lines(tmp_path: Path) -> None:
    pack_path = tmp_path / "malformed.toml"
    pack_bytes = (
        files("vigil_fuse.rule_packs").joinpath("packs", "esp_idf_core.toml").read_bytes()
        + b'\n"forged\\nfield" = "value"\n'
    )
    pack_path.write_bytes(pack_bytes)
    output = io.StringIO()
    errors = io.StringIO()

    with redirect_stdout(output), redirect_stderr(errors):
        exit_code = main(["rules", "validate", str(pack_path)], _show_banner=False)

    assert exit_code == 2
    assert output.getvalue() == ""
    assert "forged\\nfield" in errors.getvalue()
    assert "forged\nfield" not in errors.getvalue()


def test_fixture_manifest_unknown_field_cannot_forge_cli_error_lines(tmp_path: Path) -> None:
    source_fixtures = Path(__file__).parents[1] / "src/vigil_fuse/rule_packs/fixtures/esp-idf-core"
    copied_fixtures = tmp_path / "fixtures"
    shutil.copytree(source_fixtures, copied_fixtures)
    manifest_path = copied_fixtures / "manifest.toml"
    manifest_path.write_bytes(manifest_path.read_bytes() + b'\n"forged\\nfield" = true\n')
    output = io.StringIO()
    errors = io.StringIO()

    with redirect_stdout(output), redirect_stderr(errors):
        exit_code = main(
            ["rules", "test", BUILTIN_PACK, "--fixtures", str(copied_fixtures)],
            _show_banner=False,
        )

    assert exit_code == 2
    assert output.getvalue() == ""
    assert "forged\\nfield" in errors.getvalue()
    assert "forged\nfield" not in errors.getvalue()


@pytest.mark.parametrize(
    (
        "select_generated_config",
        "limit_rule_file_checks",
        "skip_unselected_source",
        "expected_status",
    ),
    [
        (False, False, False, "partial"),
        (True, False, False, "partial"),
        (True, True, False, "partial"),
        (False, False, True, "partial"),
    ],
)
def test_build_context_timeout_reports_rule_pack_coverage_accurately(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    select_generated_config: bool,
    limit_rule_file_checks: bool,
    skip_unselected_source: bool,
    expected_status: str,
) -> None:
    project = tmp_path / "project"
    source_dir = project / "src"
    generated_config = project / "build" / "config" / "sdkconfig.h"
    source_dir.mkdir(parents=True)
    generated_config.parent.mkdir(parents=True)
    (project / "CMakeLists.txt").write_text("project(fixture)\n", encoding="utf-8")
    (source_dir / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    generated_config.write_text('#define CONFIG_IDF_TARGET "esp32"\n', encoding="utf-8")
    if skip_unselected_source:
        (source_dir / "unselected.c").write_text(
            "int unrelated(void) { return 1; }\n", encoding="utf-8"
        )

    pack_path = tmp_path / "source-pack.toml"
    pack_bytes = files("vigil_fuse.rule_packs").joinpath("packs", "esp_idf_core.toml").read_bytes()
    path_prefix = b'paths = ["src/main.c", "sdkconfig"'
    if select_generated_config:
        path_prefix = b'paths = ["src/main.c", "**/sdkconfig.h", "sdkconfig"'
    pack_bytes = pack_bytes.replace(b'paths = ["sdkconfig"', path_prefix)
    pack_path.write_bytes(pack_bytes)
    clock = {"now": 0.0}
    monkeypatch.setattr(scanner_module.time, "monotonic", lambda: clock["now"])
    if limit_rule_file_checks:
        monkeypatch.setattr(rule_pack_engine_module, "MAX_RULE_FILE_CHECKS_PER_SCAN", 1)

    class DeadlineAfterSourceExecutor:
        def __init__(self, timeout_seconds: float) -> None:
            del timeout_seconds

        def execute(
            self, source: object, rule_ids: tuple[str, ...], *, scan_deadline: float
        ) -> RuleExecutionResult:
            del source
            clock["now"] = scan_deadline
            return RuleExecutionResult(completed_rule_ids=set(rule_ids))

        def close(self) -> None:
            pass

    monkeypatch.setattr(scanner_module, "IsolatedRuleExecutor", DeadlineAfterSourceExecutor)

    result = scan(
        project,
        profile="esp-idf",
        build_dir="build",
        exclude=("CMakeLists.txt",),
        rule_packs=(pack_path,),
        max_scan_seconds=1,
    )

    pack_analyzer = next(item for item in result.analyzers if item.name == "fuse-rule-packs")
    assert pack_analyzer.status == expected_status
    if skip_unselected_source:
        assert result.files_skipped_by_reason["scan_time_limit"] == 1
    assert "Build-context inputs may match selected pack rules" in pack_analyzer.detail
    if limit_rule_file_checks:
        assert "rule/file evaluation limit" in pack_analyzer.detail


def test_skipped_path_selection_budget_marks_pack_coverage_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "sdkconfig").write_text("x" * 256, encoding="utf-8")
    pack_path = tmp_path / "limited-path-pack.toml"
    pack_bytes = files("vigil_fuse.rule_packs").joinpath("packs", "esp_idf_core.toml").read_bytes()
    pack_lines = pack_bytes.splitlines(keepends=True)
    for index, line in enumerate(pack_lines):
        if line.startswith(b"paths = "):
            pack_lines[index] = b'paths = ["unmatched.config"]\n'
    pack_path.write_bytes(b"".join(pack_lines))
    monkeypatch.setattr(rule_pack_engine_module, "MAX_RULE_PATH_SELECTION_CHECKS_PER_SCAN", 1)
    path_matches = rule_pack_engine_module._path_matches
    calls = 0

    def count_path_matches(path: str, patterns: tuple[str, ...]) -> bool:
        nonlocal calls
        calls += 1
        return path_matches(path, patterns)

    monkeypatch.setattr(rule_pack_engine_module, "_path_matches", count_path_matches)

    result = scan(project, profile="esp-idf", max_file_bytes=1, rule_packs=(pack_path,))

    pack_analyzer = next(item for item in result.analyzers if item.name == "fuse-rule-packs")
    assert pack_analyzer.status == "partial"
    assert "rule/path selection limit" in pack_analyzer.detail
    assert calls == 1


def test_scan_cli_accepts_repeatable_rule_pack_argument(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "sdkconfig").write_text(
        "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n", encoding="utf-8"
    )
    second_pack = tmp_path / "second-pack.toml"
    second_pack.write_bytes(
        files("vigil_fuse.rule_packs")
        .joinpath("packs", "esp_idf_core.toml")
        .read_bytes()
        .replace(b"vigil.esp-idf", b"acme.esp-idf")
    )

    code, output = _run_cli(
        [
            "scan",
            str(project),
            "--profile",
            "esp-idf",
            "--rule-pack",
            BUILTIN_PACK,
            "--rule-pack",
            str(second_pack),
            "--format",
            "json",
        ]
    )

    assert code == 0
    report = json.loads(output)
    assert [item["pack_id"] for item in report["scan"]["rule_packs"]] == [
        "acme.esp-idf",
        "vigil.esp-idf",
    ]
    assert {
        "acme.esp-idf/ESP-JTAG-WITH-SECURITY",
        "vigil.esp-idf/ESP-JTAG-WITH-SECURITY",
    } <= {finding["rule_id"] for finding in report["findings"]}


def test_pack_budget_marks_only_the_pack_analyzer_partial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "sdkconfig").write_text(
        "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n", encoding="utf-8"
    )
    evaluate_source = RulePackEngine.evaluate_source

    def mark_limited(self: RulePackEngine, source: object) -> object:
        result = evaluate_source(self, source)
        self._limit("test fixture reached a rule-pack limit")
        return result

    monkeypatch.setattr(RulePackEngine, "evaluate_source", mark_limited)
    result = scan(tmp_path, profile="esp-idf", rule_packs=(BUILTIN_PACK,))
    statuses = {item.name: item.status for item in result.analyzers}

    assert statuses["fuse-native"] == "completed"
    assert statuses["fuse-rule-packs"] == "partial"
    assert "rule-pack-budget" in result.limits_reached


def test_pack_load_order_does_not_change_facts_findings_or_provenance(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "sdkconfig").write_text(
        "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n", encoding="utf-8"
    )
    second_pack = tmp_path / "second-pack.toml"
    second_pack.write_bytes(
        files("vigil_fuse.rule_packs")
        .joinpath("packs", "esp_idf_core.toml")
        .read_bytes()
        .replace(b"vigil.esp-idf", b"acme.esp-idf")
    )

    forward = json.loads(
        to_json(scan(project, profile="esp-idf", rule_packs=(BUILTIN_PACK, second_pack)))
    )
    reverse = json.loads(
        to_json(scan(project, profile="esp-idf", rule_packs=(second_pack, BUILTIN_PACK)))
    )

    assert forward["scan"]["rule_packs"] == reverse["scan"]["rule_packs"]
    assert forward["facts"] == reverse["facts"]
    assert forward["findings"] == reverse["findings"]
    forward_analyzer = next(
        item for item in forward["coverage"]["analyzers"] if item["name"] == "fuse-rule-packs"
    )
    reverse_analyzer = next(
        item for item in reverse["coverage"]["analyzers"] if item["name"] == "fuse-rule-packs"
    )
    assert forward_analyzer["configuration_sha256"] == reverse_analyzer["configuration_sha256"]


def test_repeated_scans_ignore_file_creation_order_for_json_and_sarif(tmp_path: Path) -> None:
    config_files = {
        "sdkconfig": "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n",
        "sdkconfig.defaults": (
            "CONFIG_SECURE_FLASH_ENC_ENABLED=y\nCONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=y\n"
        ),
    }
    observations: list[tuple[dict[str, object], str]] = []
    project = tmp_path / "project"
    project.mkdir()

    for names in (tuple(config_files), tuple(reversed(config_files))):
        for name in config_files:
            (project / name).unlink(missing_ok=True)
        for name in names:
            (project / name).write_text(config_files[name], encoding="utf-8")

        for _ in range(2):
            result = scan(project, profile="esp-idf", rule_packs=(BUILTIN_PACK,))
            report = json.loads(to_json(result))
            report["scan"]["started_at"] = None
            report["scan"]["completed_at"] = None
            observations.append(
                (
                    {
                        "rule_packs": report["scan"]["rule_packs"],
                        "facts": report["facts"],
                        "findings": report["findings"],
                        "analyzers": report["coverage"]["analyzers"],
                        "finding_count": report["summary"]["finding_count"],
                    },
                    to_sarif(result),
                )
            )

    assert observations[1:] == observations[:1] * 3


def test_sarif_preserves_rule_pack_provenance_deterministically(tmp_path: Path) -> None:
    (tmp_path / "sdkconfig").write_text(
        "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n", encoding="utf-8"
    )
    result = scan(tmp_path, profile="esp-idf", rule_packs=(BUILTIN_PACK,))

    first = to_sarif(result)
    second = to_sarif(result)
    report = json.loads(first)
    run = report["runs"][0]
    sarif_finding = next(
        item for item in run["results"] if item["ruleId"] == "vigil.esp-idf/ESP-JTAG-WITH-SECURITY"
    )

    assert first == second
    assert run["properties"]["rulePacks"][0]["source_kind"] == "fuse-bundled"
    assert sarif_finding["properties"]["ruleProvenance"]["maturity_basis"] == (
        "bundled-synthetic-fixtures"
    )
    descriptor = next(
        item for item in run["tool"]["driver"]["rules"] if item["id"] == sarif_finding["ruleId"]
    )
    assert (
        descriptor["properties"]["ruleProvenance"] == sarif_finding["properties"]["ruleProvenance"]
    )


def test_fixture_suite_fails_when_a_case_observes_an_unexpected_fact(tmp_path: Path) -> None:
    source_fixtures = Path(__file__).parents[1] / "src/vigil_fuse/rule_packs/fixtures/esp-idf-core"
    copied_fixtures = tmp_path / "fixtures"
    shutil.copytree(source_fixtures, copied_fixtures)
    positive = copied_fixtures / "positive-jtag/sdkconfig"
    positive.write_text(
        positive.read_text(encoding="utf-8") + "CONFIG_ESP_TLS_INSECURE=y\n",
        encoding="utf-8",
    )

    summary = run_rule_pack_fixtures(load_bundled_rule_pack("esp-idf-core"), copied_fixtures)

    case = next(item for item in summary.cases if item["name"] == "secure-boot-jtag-combination")
    assert case["passed"] is False
    assert any("unexpected" in str(value) for value in case["failures"])


@pytest.mark.parametrize(
    ("kind", "expected_fragment", "replacement_fragment", "failure_counter"),
    [
        (
            "contextual",
            'expected_applicability = { "vigil.esp-idf.secure_boot.config_enabled" = "candidate", "vigil.esp-idf.debug.jtag_allowed" = "candidate" }',
            'expected_applicability = { "vigil.esp-idf.secure_boot.config_enabled" = "unknown", "vigil.esp-idf.debug.jtag_allowed" = "candidate" }',
            "contextual_failures",
        ),
        (
            "malformed",
            'expected_facts = { "vigil.esp-idf.secure_boot.config_enabled" = "unknown", "vigil.esp-idf.debug.jtag_allowed" = "true" }',
            'expected_facts = { "vigil.esp-idf.secure_boot.config_enabled" = "unknown", "vigil.esp-idf.debug.jtag_allowed" = "false" }',
            "malformed_failures",
        ),
    ],
)
def test_rules_test_cli_fails_on_contextual_and_malformed_mismatches(
    tmp_path: Path,
    kind: str,
    expected_fragment: str,
    replacement_fragment: str,
    failure_counter: str,
) -> None:
    source_fixtures = Path(__file__).parents[1] / "src/vigil_fuse/rule_packs/fixtures/esp-idf-core"
    copied_fixtures = tmp_path / "fixtures"
    shutil.copytree(source_fixtures, copied_fixtures)
    manifest_path = copied_fixtures / "manifest.toml"
    manifest = manifest_path.read_text(encoding="utf-8")
    assert manifest.count(expected_fragment) == 1
    manifest_path.write_text(
        manifest.replace(expected_fragment, replacement_fragment), encoding="utf-8"
    )

    exit_code, output = _run_cli(
        [
            "rules",
            "test",
            BUILTIN_PACK,
            "--fixtures",
            str(copied_fixtures),
            "--format",
            "json",
        ]
    )
    summary = json.loads(output)

    assert exit_code == 1
    assert summary[failure_counter] == 1
    failed_case = next(case for case in summary["cases"] if case["kind"] == kind)
    assert failed_case["passed"] is False


def test_fixture_suite_rejects_path_traversal_before_reading(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.toml"
    manifest.write_text(
        """schema_version = "1.0"

[[cases]]
name = "escape"
kind = "positive"
input = "../outside.sdkconfig"
expected_facts = { "vigil.esp-idf.secure_boot.config_enabled" = "true" }
expected_findings = ["vigil.esp-idf/ESP-JTAG-WITH-SECURITY"]
""",
        encoding="utf-8",
    )

    with pytest.raises(PackLoadError, match="unsafe relative path"):
        run_rule_pack_fixtures(load_bundled_rule_pack("esp-idf-core"), tmp_path)


def test_external_pack_source_kind_is_reported_without_local_pack_path(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "sdkconfig").write_text(
        "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_ALLOW_JTAG=y\n", encoding="utf-8"
    )
    pack_path = tmp_path / "external-pack.toml"
    pack_path.write_bytes(
        files("vigil_fuse.rule_packs").joinpath("packs", "esp_idf_core.toml").read_bytes()
    )

    report_text = to_json(scan(project, profile="esp-idf", rule_packs=(pack_path,)))
    report = json.loads(report_text)

    assert report["scan"]["rule_packs"][0]["source_kind"] == "external-local"
    assert report["scan"]["rule_packs"][0]["publisher_category_claim"] == "fuse-official"
    assert report["scan"]["rule_packs"][0]["publisher_category_status"] == "unverified"
    assert all(
        finding["rule_provenance"]["source_kind"] == "external-local"
        and finding["rule_provenance"]["publisher_category_status"] == "unverified"
        for finding in report["findings"]
        if finding["analyzer"] == "fuse-rule-pack"
    )
    pack_findings = [
        finding for finding in report["findings"] if finding["analyzer"] == "fuse-rule-pack"
    ]
    assert all(
        finding["rule_provenance"]["maturity"] == "EXPERIMENTAL" for finding in pack_findings
    )
    assert all(
        finding["rule_provenance"]["claimed_maturity"] == "VALIDATED_SYNTHETIC"
        for finding in pack_findings
    )
    assert all(
        finding["rule_provenance"]["maturity_basis"] == "unverified-pack-claim"
        for finding in pack_findings
    )
    assert str(pack_path) not in report_text
    assert str(pack_path.parent) not in report_text


def test_public_pack_loaders_cannot_claim_bundled_provenance(tmp_path: Path) -> None:
    pack_bytes = files("vigil_fuse.rule_packs").joinpath("packs", "esp_idf_core.toml").read_bytes()
    pack_path = tmp_path / "pack.toml"
    pack_path.write_bytes(pack_bytes)

    with pytest.raises(TypeError, match="source_kind"):
        load_rule_pack_bytes(pack_bytes, source_kind="fuse-bundled")  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="source_kind"):
        load_rule_pack_file(pack_path, source_kind="fuse-bundled")  # type: ignore[call-arg]

    assert load_bundled_rule_pack("esp-idf-core").source_kind == "fuse-bundled"


def test_rule_pack_limit_rejects_before_loading_pack_paths(tmp_path: Path) -> None:
    paths = tuple(tmp_path / f"missing-{index}.toml" for index in range(9))

    with pytest.raises(PackLoadError, match="at most 8 rule packs"):
        load_rule_packs(paths)


def test_external_pack_cannot_borrow_bundled_fixtures_by_pack_id(tmp_path: Path) -> None:
    pack_path = tmp_path / "same-id.toml"
    pack_path.write_bytes(
        files("vigil_fuse.rule_packs").joinpath("packs", "esp_idf_core.toml").read_bytes()
    )
    external_pack = load_rule_pack_file(pack_path)

    assert external_pack.pack_id == "vigil.esp-idf"
    assert external_pack.source_kind == "external-local"
    with pytest.raises(PackLoadError, match="external rule packs require an explicit --fixtures"):
        run_rule_pack_fixtures(external_pack)
