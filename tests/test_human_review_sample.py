from __future__ import annotations

import json

import pytest

from scripts.evaluation.generate_human_review_sample import (
    load_canonical_findings,
    make_packet,
    path_role,
    safe_relative_path,
)


def test_safe_relative_path_rejects_absolute_paths_and_traversal() -> None:
    assert safe_relative_path("src/module.py") == "src/module.py"
    assert safe_relative_path("src\\module.py") == "src/module.py"

    separator = chr(92)
    slash = chr(47)
    windows_absolute_path = f"C:{separator}Users{separator}person{separator}module.py"
    home_absolute_path = f"{slash}home{slash}person{slash}module.py"
    for unsafe in (windows_absolute_path, home_absolute_path, "../secret.py"):
        with pytest.raises(ValueError):
            safe_relative_path(unsafe)


def test_path_role_is_an_explicit_heuristic() -> None:
    assert path_role("tests/fixtures/rules/example.py") == "test_example_or_documentation"
    assert path_role("vendor/generated/client.py") == "generated_or_vendor"
    assert path_role("src/service.py") == "repository_source_or_other"


def test_packet_does_not_copy_free_text_or_credential_values() -> None:
    finding = {
        "fingerprint": "a" * 64,
        "rule_id": "FUSE001",
        "severity": "medium",
        "confidence": "high",
        "title": "token=SHOULD_NOT_APPEAR",
        "explanation": "raw secret SHOULD_NOT_APPEAR",
        "evidence": "source excerpt SHOULD_NOT_APPEAR",
        "location": {"file": "src/config.py", "start_line": 12},
    }
    repository = {
        "repository": "example/project",
        "commit_sha": "b" * 40,
        "primary_category": "Python",
        "coverage_support": "complete",
    }

    packet = make_packet(finding, repository, "stage-b/reports/example-attempt-01/findings.json")
    serialized = json.dumps(packet)

    assert "SHOULD_NOT_APPEAR" not in serialized
    assert packet["adjudication"] == {"status": "PENDING", "label": None, "rationale": None}
    assert packet["build_inclusion_evidence"] == "unknown"


@pytest.mark.parametrize(
    "field",
    [
        "repository",
        "commit_sha",
        "primary_category",
        "coverage_support",
        "source_bundle_reference",
    ],
)
def test_packet_rejects_absolute_paths_in_copied_metadata(field: str) -> None:
    separator = chr(92)
    value = f"C:{separator}Users{separator}reviewer{separator}private-project"
    if field == "source_bundle_reference":
        value = f"{value}{separator}findings.json"

    finding = {
        "fingerprint": "a" * 64,
        "rule_id": "FUSE001",
        "severity": "medium",
        "location": {"file": "src/config.py", "start_line": 12},
    }
    repository = {
        "repository": "example/project",
        "commit_sha": "b" * 40,
        "primary_category": "JavaScript/TypeScript",
        "coverage_support": "completed",
    }
    bundle_reference = "stage-b/reports/example-attempt-01/findings.json"
    if field == "source_bundle_reference":
        bundle_reference = value
    else:
        repository[field] = value

    with pytest.raises(ValueError, match="metadata"):
        make_packet(finding, repository, bundle_reference)


def test_field_sample_rejects_conflicting_report_subject(tmp_path) -> None:
    repositories = [
        {
            "repository": f"example/project-{index}",
            "id": f"project-{index}",
            "commit_sha": "a" * 40,
            "primary_category": "Python",
            "coverage_support": "completed",
            "finding_count": 0,
        }
        for index in range(100)
    ]
    (tmp_path / "aggregate-100-repository-results.json").write_text(
        json.dumps({"repositories": repositories}), encoding="utf-8"
    )
    report_directory = tmp_path / "project-0-attempt-01"
    report_directory.mkdir()
    (report_directory / "findings.json").write_text(
        json.dumps(
            {
                "scan": {"target_label": "example/project-0"},
                "target": "example/project-0",
                "provenance": {"status": "present", "subject_name": "different-project"},
                "findings": [],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="provenance subject"):
        load_canonical_findings(tmp_path)
