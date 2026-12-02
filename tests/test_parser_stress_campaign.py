from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess

import pytest

from scripts.evaluation import run_parser_stress
from scripts.evaluation.run_parser_stress import _detail_summary


ROOT = Path(__file__).resolve().parents[1]


def test_parser_stress_manifest_has_twenty_unique_pinned_repositories() -> None:
    manifest = json.loads(
        (
            ROOT / "reports/evaluation-program/0.7-ground-truth/parser-stress-manifest-v1.json"
        ).read_text(encoding="utf-8")
    )
    repositories = manifest["repositories"]

    assert len(repositories) == 20
    assert len({item["repository"] for item in repositories}) == 20
    assert all(re.fullmatch(r"[0-9a-f]{40}", item["commit_sha"]) for item in repositories)
    assert manifest["source_policy"]["target_code_executed"] is False
    assert manifest["source_policy"]["public_builds_run"] is False


def test_parser_report_binds_manifest_and_states_raw_snapshot_limit() -> None:
    manifest_path = (
        ROOT / "reports/evaluation-program/0.7-ground-truth/parser-stress-manifest-v1.json"
    )
    report = json.loads(
        (ROOT / "reports/evaluation-program/0.7-ground-truth/parser-torture.json").read_text(
            encoding="utf-8"
        )
    )
    reproducibility = report["real_repository_validation"]["reproducibility"]

    assert (
        reproducibility.get("manifest_sha256")
        == hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    )
    assert reproducibility.get("run_snapshots_retained") is False
    assert "raw per-run JSON inputs are not retained" in reproducibility.get(
        "run_snapshot_limitations", ""
    )
    assert reproducibility.get("git_command_timeout_seconds") == 30
    assert reproducibility.get("network_isolation_enforced_by_runner") is False


def test_partial_analyzer_detail_is_reduced_to_safe_counts() -> None:
    details = _detail_summary(
        "Evaluated 95 selected input(s). The conservative prefilter excluded 2473 inputs "
        "without required markers. Other selected inputs were skipped or limited."
    )

    assert details == {
        "category": "prefiltered_with_other_inputs_skipped_or_limited",
        "evaluated_inputs": 95,
        "prefilter_excluded_inputs": 2473,
    }
    assert _detail_summary("secret-looking value=do-not-copy") == {
        "category": "other_detail",
        "detail_length": len("secret-looking value=do-not-copy"),
    }


def test_repository_repeat_check_detects_an_intermediate_mismatch(monkeypatch, tmp_path) -> None:
    snapshots = iter(
        [
            {"stable_component_sha256": {"coverage": "same", "findings": "same"}},
            {"stable_component_sha256": {"coverage": "different", "findings": "same"}},
            {"stable_component_sha256": {"coverage": "same", "findings": "same"}},
        ]
    )
    monkeypatch.setattr(run_parser_stress, "verify_checkout", lambda *_args: None)
    monkeypatch.setattr(run_parser_stress, "scan", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(run_parser_stress, "_snapshot", lambda _result: next(snapshots))

    result = run_parser_stress.run_repository(
        {"repository": "example/project", "commit_sha": "a" * 40, "group": "test"},
        tmp_path,
        passes=3,
        max_scan_seconds=1,
    )

    assert result["repeat_semantic_match"] is False
    assert result["mismatched_components"] == ["coverage"]


def test_checkout_verification_bounds_git_commands(monkeypatch, tmp_path) -> None:
    expected_sha = "a" * 40

    def fake_run(command, **kwargs):
        assert kwargs.get("timeout") == 30
        output = expected_sha if "rev-parse" in command else ""
        return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

    monkeypatch.setattr(run_parser_stress.subprocess, "run", fake_run)

    run_parser_stress.verify_checkout(tmp_path, expected_sha)


def test_checkout_verification_sanitizes_git_timeouts(monkeypatch, tmp_path) -> None:
    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, timeout=kwargs.get("timeout"))

    monkeypatch.setattr(run_parser_stress.subprocess, "run", fake_run)

    with pytest.raises(ValueError, match="Git metadata verification timed out") as error:
        run_parser_stress._git(tmp_path, "status", "--porcelain")
    assert str(tmp_path) not in str(error.value)


def test_checkout_verification_disables_configured_git_fsmonitor(tmp_path: Path) -> None:
    checkout = tmp_path / "repo"
    checkout.mkdir()
    subprocess.run(["git", "init", str(checkout)], check=True, capture_output=True, text=True)
    subprocess.run(
        ["git", "-C", str(checkout), "config", "user.name", "Parser Test"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(checkout), "config", "user.email", "parser@example.invalid"],
        check=True,
        capture_output=True,
        text=True,
    )
    (checkout / "sample.py").write_text("value = 1\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(checkout), "add", "sample.py"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(checkout), "commit", "-m", "Add sample"],
        check=True,
        capture_output=True,
        text=True,
    )
    commit_sha = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    def git_shell_path(path: Path) -> str:
        value = path.resolve().as_posix()
        if os.name == "nt":
            value = f"/{value[0].lower()}{value[2:]}"
        return value

    marker = tmp_path / "fsmonitor-ran.txt"
    helper = tmp_path / "fsmonitor.sh"
    helper.write_text(
        f"#!/bin/sh\nprintf 'ran\\n' >> {shlex.quote(git_shell_path(marker))}\nprintf 'token\\n'\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(checkout),
            "config",
            "core.fsmonitor",
            f"sh {shlex.quote(git_shell_path(helper))}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    run_parser_stress.verify_checkout(checkout, commit_sha)

    assert not marker.exists()


@pytest.mark.parametrize("repository", ("..", "../outside", r"..\outside"))
def test_parser_stress_rejects_manifest_paths_outside_checkout_root(
    monkeypatch, tmp_path: Path, repository: str
) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "dataset_version": "test",
                "repositories": [
                    {"repository": repository, "commit_sha": "a" * 40, "group": "test"}
                ],
            }
        ),
        encoding="utf-8",
    )
    checkout_root = tmp_path / "checkouts"
    checkout_root.mkdir()
    output_path = tmp_path / "runs.json"
    monkeypatch.setattr(run_parser_stress, "MANIFEST_PATH", manifest_path)
    monkeypatch.setattr(
        "sys.argv",
        [
            "run_parser_stress.py",
            "--checkout-root",
            str(checkout_root),
            "--output",
            str(output_path),
        ],
    )
    monkeypatch.setattr(
        run_parser_stress,
        "run_repository",
        lambda *_args, **_kwargs: {
            "repository": repository,
            "status": "completed",
            "repeat_semantic_match": True,
        },
    )

    with pytest.raises(ValueError, match="repository identifier"):
        run_parser_stress.main()

    assert not output_path.exists()


def test_parser_stress_resolves_valid_repository_to_direct_checkout_child(
    tmp_path: Path,
) -> None:
    checkout_root = tmp_path / "checkouts"

    assert run_parser_stress._checkout_path(checkout_root, "owner/repository") == (
        checkout_root.resolve() / "repository"
    )
