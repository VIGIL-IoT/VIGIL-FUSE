from __future__ import annotations

import json

import pytest

from scripts.evaluation.generate_human_review_sample import (
    make_packet,
    path_role,
    safe_relative_path,
)


def test_safe_relative_path_rejects_absolute_paths_and_traversal() -> None:
    assert safe_relative_path("src/module.py") == "src/module.py"
    assert safe_relative_path("src\\module.py") == "src/module.py"

    for unsafe in ("C:\\Users\\person\\module.py", "/home/person/module.py", "../secret.py"):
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
