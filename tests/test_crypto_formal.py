from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from vigil_fuse.crypto_expansion import classify_algorithm


@pytest.mark.skipif(
    os.environ.get("FUSE_CRYPTO_FORMAL_TESTS") != "1" or shutil.which("lake") is None,
    reason="run from the pinned Lean CI job",
)
def test_lean_policy_output_matches_runtime_classifier() -> None:
    project = Path(__file__).resolve().parents[1] / "formal" / "crypto-policy"
    completed = subprocess.run(
        ["lake", "exe", "cryptoPolicy"],
        cwd=project,
        check=True,
        capture_output=True,
        text=True,
        timeout=180,
    )
    document = json.loads(completed.stdout)
    assert document["policy_version"] == "vigil-crypto-policy-1.0.0"
    entries = document["entries"]
    assert isinstance(entries, list) and len(entries) >= 20

    for entry in entries:
        runtime = classify_algorithm(entry["name"])
        assert runtime["algorithm_family"] == entry["algorithm_family"]
        assert runtime["quantum_assessment"] == entry["quantum_assessment"]
        assert runtime["primitive"] == entry["primitive"]
        assert (
            runtime.get("parameter_set_status", "not-applicable") == entry["parameter_set_status"]
        )
        assert (
            runtime.get("nist_quantum_security_category", "")
            == entry["nist_quantum_security_category"]
        )
