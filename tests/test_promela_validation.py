from __future__ import annotations

import json

from vigil_fuse import cli
from vigil_fuse.promela_validation import (
    build_promela_artifact,
    run_synthetic_spin_check,
    synthetic_authorization_model,
)


def test_synthetic_promela_model_is_deterministic_and_asserts_authorization() -> None:
    first = synthetic_authorization_model()
    second = synthetic_authorization_model()

    assert first == second
    assert "LOCKED" in first
    assert "AUTHENTICATED" in first
    assert "DEBUG_ALLOWED" in first
    assert "assert(authentication_succeeded)" in first
    assert "mtype = { LOCKED, AUTHENTICATED, DEBUG_ALLOWED };" in first
    assert "#define" not in first
    assert "not generated from RTL" in first


def test_missing_spin_is_unsupported_not_a_successful_check(monkeypatch) -> None:
    monkeypatch.setattr(
        "vigil_fuse.analyzer_runtime.resolve_host_executable", lambda *_args, **_kwargs: None
    )

    result = run_synthetic_spin_check()
    artifact = build_promela_artifact(result)

    assert result.status == "UNSUPPORTED"
    assert result.diagnostic_code == "spin-not-found"
    assert artifact["status"] == "UNSUPPORTED"
    assert "not derived from RTL" in artifact["assumptions"][0]


def test_spin_demo_cli_writes_model_and_unsupported_sidecar(tmp_path, monkeypatch) -> None:
    model_path = tmp_path / "authorization.pml"
    output_path = tmp_path / "spin.json"
    monkeypatch.setattr(
        "vigil_fuse.analyzer_runtime.resolve_host_executable", lambda *_args, **_kwargs: None
    )

    code = cli.main(
        [
            "formal-spin-demo",
            "--model-output",
            str(model_path),
            "--output",
            str(output_path),
        ],
        _show_banner=False,
    )

    assert code == 2
    assert model_path.is_file()
    assert json.loads(output_path.read_text(encoding="utf-8"))["status"] == "UNSUPPORTED"
