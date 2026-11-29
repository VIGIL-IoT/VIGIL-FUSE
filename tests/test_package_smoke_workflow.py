from __future__ import annotations

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_clean_wheel_smoke_covers_supported_python_and_platform_matrix() -> None:
    workflow = yaml.load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )
    job = workflow["jobs"]["package-smoke"]
    matrix = job["strategy"]["matrix"]["include"]

    linux_versions = {row["python-version"] for row in matrix if row["os"] == "ubuntu-latest"}
    windows_versions = {row["python-version"] for row in matrix if row["os"] == "windows-latest"}
    macos_versions = {row["python-version"] for row in matrix if row["os"] == "macos-latest"}

    assert linux_versions == {"3.11", "3.12", "3.13", "3.14"}
    assert windows_versions == {"3.12"}
    assert macos_versions == {"3.12"}
    setup = next(step for step in job["steps"] if step.get("name") == "Set up Python")
    assert setup["with"]["python-version"] == "${{ matrix.python-version }}"
    assert any("scripts/verify_installed_wheel.py" in step.get("run", "") for step in job["steps"])
