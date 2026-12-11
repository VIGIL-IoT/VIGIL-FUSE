from pathlib import Path
import os

import pytest

from vigil_fuse.analyzer_runtime import AdapterResult
from vigil_fuse.config import AdapterRuntimeConfig, ScanConfig
from vigil_fuse.model import AnalyzerStatus
from vigil_fuse.producer_federation import PRODUCERS
from vigil_fuse.scanner_contracts import (
    AdapterExecutionStatus,
    AdapterInvocation,
    default_scanner_registry,
    execute_legacy_adapter,
)


def test_federation_metadata_comes_from_canonical_adapter_manifests() -> None:
    manifests = default_scanner_registry(include_active=True).list_adapters()
    projected = {item.producer.producer_id: item.producer for item in manifests if item.producer}
    assert PRODUCERS == projected
    assert projected["gitleaks"].active_capabilities == ("secret.git-history",)
    assert projected["joern"].import_capabilities == ("source.semantic-flow",)


def test_registry_disabled_setting_blocks_legacy_handler(tmp_path: Path) -> None:
    called = []

    def handler() -> AdapterResult:
        called.append(True)
        return AdapterResult(AnalyzerStatus("syft", "completed"))

    result = execute_legacy_adapter(
        "syft",
        target=tmp_path,
        output_dir=tmp_path / "reports",
        handler=handler,
        adapter_settings={"syft": AdapterRuntimeConfig(enabled=False)},
    )
    assert result.status.status == "skipped"
    assert not called


def test_registry_bridge_preserves_complete_normalized_result(tmp_path: Path) -> None:
    expected = AdapterResult(
        AnalyzerStatus("syft", "partial"),
        component_inventory_complete=False,
        capability_statuses=(AnalyzerStatus("syft-inventory", "partial"),),
    )
    result = execute_legacy_adapter(
        "syft",
        target=tmp_path,
        output_dir=tmp_path / "reports",
        handler=lambda: expected,
    )
    assert result is expected


def test_trivy_route_honors_canonical_adapter_disable(tmp_path: Path) -> None:
    result = execute_legacy_adapter(
        "trivy-config",
        target=tmp_path,
        output_dir=tmp_path / "reports",
        handler=lambda: (_ for _ in ()).throw(AssertionError("disabled handler executed")),
        adapter_settings={"trivy": {"enabled": False}},
    )
    assert result.status.status == "skipped"


def test_registry_never_probes_tools_from_target_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    tools = target / "tools"
    tools.mkdir(parents=True)
    executable = tools / ("syft.exe" if os.name == "nt" else "syft")
    executable.write_text("#!/bin/sh\nexit 77\n", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", str(tools))
    registry = default_scanner_registry()
    result = registry.execute(
        "syft", AdapterInvocation(target, tmp_path / "reports", "source_tree", "fixture")
    )
    assert result.status is AdapterExecutionStatus.UNAVAILABLE
    assert not result.command_metadata


def test_scanner_network_deny_reaches_legacy_handler(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vigil_fuse import cli
    from vigil_fuse.scanner import scan

    observed = []

    def semgrep(target: Path, config: Path, *, no_network: bool, output_dir: Path) -> AdapterResult:
        observed.append(no_network)
        return AdapterResult(AnalyzerStatus("semgrep", "skipped"))

    monkeypatch.setattr(cli, "run_semgrep", semgrep)
    cli._analyze_with_optional_tools(
        scan(tmp_path),
        tmp_path,
        tmp_path / "reports",
        sbom=False,
        vulnerabilities=False,
        firmware=False,
        firmware_image=False,
        ghidra=False,
        ghidra_install_dir=None,
        ghidra_timeout_seconds=300,
        ghidra_language=None,
        ghidra_base_address=None,
        ghidra_compiler_spec=None,
        offline_vulnerabilities=False,
        semgrep_config=tmp_path / "rules.yaml",
        scanner_config=ScanConfig(),
        no_network=False,
    )
    assert observed == [True]


@pytest.mark.parametrize("adapter_id", ["binwalk", "ghidra"])
def test_file_analyzers_retain_binary_and_firmware_targets(tmp_path: Path, adapter_id: str) -> None:
    target = tmp_path / "firmware.bin"
    target.write_bytes(b"synthetic")
    expected = AdapterResult(AnalyzerStatus(adapter_id, "partial"))
    result = execute_legacy_adapter(
        adapter_id,
        target=target,
        output_dir=tmp_path / "reports",
        handler=lambda: expected,
    )
    assert result is expected
