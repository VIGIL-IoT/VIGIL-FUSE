from __future__ import annotations

import hashlib
import io
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import validate_vulnerable_corpus as corpus_runner  # noqa: E402
from validate_vulnerable_corpus import compare_case_result  # noqa: E402
from vulnerable_corpus_support import (  # noqa: E402
    _extract_archive,
    _local_schema_references,
    _stable_text_sha256,
    _text_sha256_line_ending_variants,
    _validate_invocation,
    compare_inventory,
)


def test_case_comparison_checks_full_normalized_finding_and_report_fields() -> None:
    expected_finding = {
        "rule_id": "FUSE-TEST-001",
        "rule_version": "1.0.0",
        "analyzer": "fuse-native",
        "category": "test-category",
        "file": "src/main.c",
        "start_line": 4,
        "applicability": "unknown",
        "validation_method": "static",
        "evidence_nonempty": True,
    }
    case = {
        "case_id": "sample-positive",
        "case_type": "positive",
        "invocation": {"command": "scan"},
        "expected": {
            "exit_code": 0,
            "findings_by_rule": {"FUSE-TEST-001": 1},
            "findings": [expected_finding],
            "capability_id": "source.generic",
            "capability_status": "completed",
            "discovery_complete": True,
            "input_inventory_complete": True,
            "analyzer_statuses": {"fuse-native": "completed"},
            "report_fields": {"project_context.component_lock.status": "target-matches"},
            "artifacts_present": ["hardware-bom.cdx.json"],
        },
    }
    report = {
        "findings": [
            {
                **{
                    key: value
                    for key, value in expected_finding.items()
                    if key not in {"file", "start_line", "evidence_nonempty"}
                },
                "location": {"file": "src/main.c", "start_line": 4, "end_line": 4},
                "evidence": "synthetic evidence",
            }
        ],
        "coverage": {
            "support": {"capability_id": "source.generic", "status": "completed"},
            "discovery_complete": True,
            "input_inventory": {"complete": True},
            "analyzers": [{"name": "fuse-native", "status": "completed"}],
        },
        "project_context": {"component_lock": {"status": "target-matches"}},
    }

    failures, observed = compare_case_result(
        case,
        report,
        exit_code=0,
        output_files={"findings.json", "hardware-bom.cdx.json"},
    )

    assert failures == []
    assert observed["findings_by_rule"] == {"FUSE-TEST-001": 1}


def test_report_field_paths_support_array_indices() -> None:
    found, value = corpus_runner._read_dot_path(
        {"hardware": {"connections": [{"endpoint": {"pin": 2}}]}},
        "hardware.connections.0.endpoint.pin",
    )

    assert found is True
    assert value == 2
    assert corpus_runner._read_dot_path({"items": []}, "items.0") == (False, None)


def test_frontier_command_uses_declared_fixture_target(tmp_path: Path) -> None:
    case = {
        "target": "build/input.bin",
        "invocation": {"command": "seu", "profile": None, "args": ["--source", "src/state.c"]},
    }

    command = corpus_runner._command_for_case(case, tmp_path, tmp_path / "output")

    assert command[3] == "seu"
    assert command[4] == str(tmp_path / "build" / "input.bin")


def test_provenance_path_is_resolved_from_firmware_target_directory(tmp_path: Path) -> None:
    build_dir = tmp_path / "build"
    build_dir.mkdir()
    target = build_dir / "synthetic-firmware.bin"
    target.write_bytes(b"synthetic firmware")
    (build_dir / "provenance.intoto.json").write_text("{}", encoding="utf-8")
    case = {
        "case_id": "firmware-provenance-subject-match",
        "target": "build/synthetic-firmware.bin",
        "invocation": {
            "command": "scan",
            "profile": "generic",
            "args": ["--no-network", "--provenance", "provenance.intoto.json"],
        },
    }

    _validate_invocation(case, tmp_path, set(), scan_target=target)


def test_runner_subprocess_imports_current_source_checkout() -> None:
    environment = corpus_runner._subprocess_environment()

    assert environment["PYTHONPATH"].split(corpus_runner.os.pathsep)[0] == str(
        corpus_runner.ROOT / "src"
    )


def test_runner_installed_package_mode_removes_source_checkout_from_pythonpath(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = str(corpus_runner.ROOT / "src")
    extra = str(corpus_runner.ROOT / "tests")
    monkeypatch.setenv("PYTHONPATH", corpus_runner.os.pathsep.join([source, extra]))

    environment = corpus_runner._subprocess_environment(installed_package=True)

    assert environment["PYTHONPATH"].split(corpus_runner.os.pathsep) == [extra]


def test_runner_installed_package_mode_removes_source_from_import_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = str(corpus_runner.ROOT / "src")
    extra = str(corpus_runner.ROOT / "tests")
    monkeypatch.setattr(corpus_runner.sys, "path", [source, extra, ""])

    corpus_runner._remove_source_from_import_path()

    assert corpus_runner.sys.path == [extra, ""]


def test_runner_loads_package_version_after_selecting_inventory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def select_source_inventory(*, prefer_installed: bool) -> dict[str, str]:
        assert prefer_installed is False
        monkeypatch.setitem(
            corpus_runner.sys.modules,
            "vigil_fuse",
            SimpleNamespace(__version__="selected-source-version"),
        )
        return {"selected": "source"}

    monkeypatch.setattr(corpus_runner, "current_inventory", select_source_inventory)

    inventory, version = corpus_runner._load_fuse_inventory(installed_package=False)

    assert inventory == {"selected": "source"}
    assert version == "selected-source-version"


def test_optional_tool_variant_applies_only_when_condition_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(corpus_runner, "optional_tool_availability", lambda tool: "available")
    case = {
        "expected": {
            "exit_code": 2,
            "analyzer_statuses": {"fuse-native": "completed"},
            "report_fields": {},
            "variants": [
                {
                    "when_tools": {"binwalk": "available"},
                    "overrides": {"exit_code": 0, "analyzer_statuses": {"binwalk": "completed"}},
                }
            ],
        }
    }

    expected, tool_states = corpus_runner._select_expected(case)

    assert expected["exit_code"] == 0
    assert expected["analyzer_statuses"] == {"fuse-native": "completed", "binwalk": "completed"}
    assert tool_states == {"binwalk": "available"}


def test_case_comparison_detects_an_exact_finding_regression() -> None:
    case = {
        "case_id": "sample-negative",
        "case_type": "negative",
        "invocation": {"command": "scan"},
        "expected": {
            "exit_code": 0,
            "findings_by_rule": {},
            "findings": [],
            "capability_id": "source.generic",
            "capability_status": "completed",
            "discovery_complete": True,
            "input_inventory_complete": True,
            "analyzer_statuses": {},
            "report_fields": {},
            "artifacts_present": [],
        },
    }
    report = {
        "findings": [{"rule_id": "FUSE-TEST-001", "evidence": "unexpected"}],
        "coverage": {
            "support": {"capability_id": "source.generic", "status": "completed"},
            "discovery_complete": True,
            "input_inventory": {"complete": True},
            "analyzers": [],
        },
    }

    failures, _ = compare_case_result(case, report, exit_code=0)

    assert any("finding counts" in item for item in failures)
    assert any("normalized finding" in item for item in failures)


def test_inventory_drift_requires_an_explicit_update_for_new_entries() -> None:
    manifest = {
        "native_rules": [
            {
                "rule_id": "RULE-1",
                "rule_version": "1.0.0",
                "reviewed_against_rule_version": "1.0.0",
                "category": "test",
            }
        ],
        "capabilities": [
            {
                "capability_id": "source.generic",
                "support_label": "basic",
                "execution_classes": ["NATIVE"],
            }
        ],
        "origin": {
            "external_analyzers": ["syft"],
            "producer_capabilities": ["source.pattern"],
            "support_matrix_sha256": "a" * 64,
        },
    }
    inventory = {
        "rules": {
            "RULE-1": {"rule_version": "1.0.0", "category": "test"},
            "RULE-2": {"rule_version": "1.0.0", "category": "test"},
        },
        "capabilities": {
            "source.generic": {"support_label": "basic", "execution_classes": ["NATIVE"]},
            "source.new": {"support_label": "basic", "execution_classes": ["NATIVE"]},
        },
        "external_analyzers": ["syft", "trivy"],
        "producer_capabilities": ["source.pattern", "container.image"],
        "support_matrix_sha256": "b" * 64,
    }

    result = compare_inventory(manifest, inventory)

    assert result["status"] == "CORPUS_UPDATE_REQUIRED"
    assert any("RULE-2" in item for item in result["updates"])
    assert any("source.new" in item for item in result["updates"])
    assert any("trivy" in item for item in result["updates"])
    assert any("container.image" in item for item in result["updates"])


def test_json_text_hashes_are_stable_across_line_endings() -> None:
    lf_content = b'{"capabilities": []}\n'
    crlf_content = lf_content.replace(b"\n", b"\r\n")

    assert _stable_text_sha256(lf_content) == _stable_text_sha256(crlf_content)
    assert hashlib.sha256(crlf_content).hexdigest() in _text_sha256_line_ending_variants(lf_content)


def test_inventory_drift_accepts_recorded_crlf_support_matrix_hash() -> None:
    lf_content = b'{"capabilities": []}\n'
    lf_hash = _stable_text_sha256(lf_content)
    crlf_hash = hashlib.sha256(lf_content.replace(b"\n", b"\r\n")).hexdigest()
    manifest = {
        "native_rules": [],
        "capabilities": [],
        "origin": {
            "external_analyzers": [],
            "producer_capabilities": [],
            "support_matrix_sha256": crlf_hash,
        },
    }
    inventory = {
        "rules": {},
        "capabilities": {},
        "external_analyzers": [],
        "producer_capabilities": [],
        "support_matrix_sha256": lf_hash,
        "support_matrix_sha256_variants": _text_sha256_line_ending_variants(lf_content),
    }

    result = compare_inventory(manifest, inventory)

    assert result["status"] == "CORPUS_CURRENT"
    assert result["reviews"] == []


def test_rule_version_change_requires_review_without_overwriting_the_baseline() -> None:
    manifest = {
        "native_rules": [
            {
                "rule_id": "RULE-1",
                "rule_version": "1.0.0",
                "reviewed_against_rule_version": "1.0.0",
                "category": "test",
            }
        ],
        "capabilities": [
            {
                "capability_id": "source.generic",
                "support_label": "basic",
                "execution_classes": ["NATIVE"],
            }
        ],
        "origin": {
            "external_analyzers": [],
            "producer_capabilities": [],
            "support_matrix_sha256": "a" * 64,
        },
    }
    inventory = {
        "rules": {"RULE-1": {"rule_version": "1.1.0", "category": "test"}},
        "capabilities": {
            "source.generic": {"support_label": "basic", "execution_classes": ["NATIVE"]}
        },
        "external_analyzers": [],
        "producer_capabilities": [],
        "support_matrix_sha256": "a" * 64,
    }

    result = compare_inventory(manifest, inventory)

    assert result["status"] == "CORPUS_REVIEW_REQUIRED"
    assert result["updates"] == []
    assert any("RULE-1 is 1.1.0" in item for item in result["reviews"])
    assert manifest["native_rules"][0]["reviewed_against_rule_version"] == "1.0.0"


def test_external_schema_references_are_rejected() -> None:
    with pytest.raises(ValueError, match="local JSON references"):
        _local_schema_references({"$ref": "https://example.invalid/schema.json"})


def test_manifest_invocation_rejects_unlisted_command_options(tmp_path: Path) -> None:
    case = {
        "case_id": "unsafe-invocation",
        "invocation": {
            "command": "scan",
            "profile": "generic",
            "args": ["--no-network", "--output", "report.json"],
        },
    }

    with pytest.raises(ValueError, match="Unsafe or unsupported option"):
        _validate_invocation(case, tmp_path, {"RULE-1"})


def test_archive_extraction_rejects_path_traversal(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        member = tarfile.TarInfo("../outside.txt")
        member.size = 1
        archive.addfile(member, io.BytesIO(b"x"))

    with pytest.raises(ValueError, match="Unsafe path"):
        _extract_archive(buffer.getvalue(), tmp_path / "corpus")
