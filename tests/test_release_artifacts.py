from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_release_artifacts.py"


def _run(tag: str, dist: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--tag", tag, "--dist", str(dist)],
        check=False,
        capture_output=True,
        text=True,
    )


def _write_distributions(dist: Path, version: str) -> None:
    dist.mkdir()
    (dist / f"vigil_fuse-{version}-py3-none-any.whl").write_bytes(b"wheel")
    (dist / f"vigil_fuse-{version}.tar.gz").write_bytes(b"sdist")


def test_stable_release_tag_matches_distribution_names(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    _write_distributions(dist, "0.5.0")

    result = _run("v0.5.0", dist)

    assert result.returncode == 0
    assert result.stdout.strip() == "0.5.0"


def test_release_candidate_tag_uses_pep440_distribution_names(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    _write_distributions(dist, "0.6.0rc1")

    result = _run("v0.6.0-rc1", dist)

    assert result.returncode == 0
    assert result.stdout.strip() == "0.6.0rc1"


def test_release_tag_and_artifacts_must_match(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    _write_distributions(dist, "0.6.0-rc1")

    result = _run("v0.6.0-rc1", dist)

    assert result.returncode != 0
    assert "unexpected release distributions" in result.stderr


def test_unsupported_release_tag_is_rejected(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()

    result = _run("v0.6.0-beta1", dist)

    assert result.returncode != 0
    assert "vX.Y.Z or vX.Y.Z-rcN" in result.stderr
