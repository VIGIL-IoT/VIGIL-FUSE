from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.evaluation import run_matlab_precision_sample as runner


def test_manifest_checkout_must_stay_inside_checkout_root(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    checkout_root = tmp_path / "checkouts"
    checkout_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "candidate.m").write_text("function x = f()\nx = 1;\nend\n", encoding="utf-8")
    subprocess.run(["git", "init", str(outside)], check=True, capture_output=True, text=True)
    subprocess.run(
        ["git", "-C", str(outside), "config", "user.name", "Precision Test"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(outside), "config", "user.email", "precision@example.invalid"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(outside), "add", "candidate.m"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(outside), "commit", "-m", "Add candidate"],
        check=True,
        capture_output=True,
        text=True,
    )
    commit_sha = subprocess.run(
        ["git", "-C", str(outside), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "fuse_matlab_precision_source_corpus_v1",
                "repositories": [
                    {
                        "repository": "example/repo",
                        "commit_sha": commit_sha,
                        "checkout_directory": "../outside",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "result.json"
    monkeypatch.setattr(runner, "MANIFEST", manifest_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_matlab_precision_sample",
            "--checkout-root",
            str(checkout_root),
            "--output",
            str(output),
        ],
    )

    with pytest.raises(SystemExit) as error:
        runner.main()

    assert error.value.code == 2
    assert "checkout directory must remain inside checkout root" in capsys.readouterr().err
    assert not output.exists()


def test_oversized_matlab_file_is_read_with_a_fixed_upper_bound(
    monkeypatch, tmp_path: Path
) -> None:
    checkout = tmp_path / "repo"
    checkout.mkdir()
    source_path = checkout / "large.m"
    source_path.write_bytes(b"%" * (runner.MAX_FILE_BYTES + 1))
    commit_sha = "a" * 40
    git_outputs = {
        ("rev-parse", "HEAD"): commit_sha,
        ("status", "--porcelain", "--untracked-files=all"): "",
        ("ls-files", "--", "*.m"): "large.m",
    }
    monkeypatch.setattr(runner, "_git", lambda _checkout, *args: git_outputs[args])

    real_open = Path.open
    read_sizes: list[int] = []

    class ReadRecorder:
        def __init__(self, stream) -> None:
            self.stream = stream

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return self.stream.read(size)

    def guarded_open(path: Path, *args, **kwargs):
        stream = real_open(path, *args, **kwargs)
        return ReadRecorder(stream) if path == source_path else stream

    monkeypatch.setattr(Path, "open", guarded_open)

    result = runner._scan_repository(checkout, commit_sha)

    assert result["unreadable_or_oversized_m_files"] == 1
    assert read_sizes == [runner.MAX_FILE_BYTES + 1]


def test_checkout_verification_disables_configured_git_fsmonitor(tmp_path: Path) -> None:
    checkout = tmp_path / "repo"
    checkout.mkdir()
    subprocess.run(["git", "init", str(checkout)], check=True, capture_output=True, text=True)
    subprocess.run(
        ["git", "-C", str(checkout), "config", "user.name", "Precision Test"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(checkout), "config", "user.email", "precision@example.invalid"],
        check=True,
        capture_output=True,
        text=True,
    )
    (checkout / "sample.m").write_text("function sample\nend\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(checkout), "add", "sample.m"],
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

    runner._verify_checkout(checkout, commit_sha)

    assert not marker.exists()
