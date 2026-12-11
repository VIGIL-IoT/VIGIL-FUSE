from __future__ import annotations

from pathlib import Path

import pytest

from vigil_fuse.config import load_config
from vigil_fuse.scanner_contracts import execution_policy_from_settings


def _write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "fuse.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_scanner_defaults_preserve_existing_scan_configuration(tmp_path: Path) -> None:
    config = load_config(_write_config(tmp_path, "[scan]\nprofile = 'generic'\n"))

    assert config.profile == "generic"
    assert config.rtl_parser == "native"
    assert config.scanner.profile == "safe"
    assert config.scanner.network_access == "deny"
    assert config.scanner_policy_explicit is False
    assert config.scanner.concurrency == 1
    assert config.adapter("syft") is None
    assert config.adapter_settings == {}
    assert execution_policy_from_settings(config.scanner).profile == "safe"


@pytest.mark.parametrize("backend", ("native", "antlr", "auto"))
def test_scan_config_selects_an_rtl_parser_backend(tmp_path: Path, backend: str) -> None:
    config = load_config(
        _write_config(tmp_path, f"[scan]\nrtl_parser = '{backend}'\n")
    )

    assert config.rtl_parser == backend


def test_scan_config_rejects_unknown_rtl_parser_backend(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="scan.rtl_parser"):
        load_config(_write_config(tmp_path, "[scan]\nrtl_parser = 'unknown'\n"))


def test_scanner_config_parses_resource_policy_and_namespaced_adapter_options(
    tmp_path: Path,
) -> None:
    path = _write_config(
        tmp_path,
        """
[scanner]
profile = "offline"
network_access = "deny"
resource_class = "small"
concurrency = 3
timeout_seconds = 120
stdout_limit_bytes = 65536
stderr_limit_bytes = 4096

[adapters.syft]
enabled = true
timeout_seconds = 90
tool_path = "C:/Tools/syft.exe"
resource_class = "small"
stdout_limit_bytes = 32768

[adapters.syft.options]
cataloger = "generic"
""",
    )

    config = load_config(path)
    syft = config.adapter("syft")
    policy = execution_policy_from_settings(config.scanner, syft)

    assert config.scanner.concurrency == 3
    assert config.scanner_policy_explicit is True
    assert config.scanner.timeout_seconds == 120
    assert config.scanner.stdout_limit_bytes == 65536
    assert config.adapter_settings["syft"] == syft
    assert syft is not None and syft.enabled is True
    assert syft.tool_path == "C:/Tools/syft.exe"
    assert dict(syft.options) == {"cataloger": "generic"}
    assert policy.resource_limits.timeout_seconds == 90
    assert policy.resource_limits.stdout_limit_bytes == 32768


@pytest.mark.parametrize("resource_class", ("light", "normal", "heavy", "campaign"))
def test_scanner_config_accepts_requested_resource_classes(
    tmp_path: Path, resource_class: str
) -> None:
    config = load_config(
        _write_config(
            tmp_path,
            f'[scanner]\nresource_class = "{resource_class}"\n'
            f'[adapters.syft]\nresource_class = "{resource_class}"\n',
        )
    )

    assert config.scanner.resource_class == resource_class
    assert config.adapter("syft") is not None
    assert config.adapter("syft").resource_class == resource_class
    assert (
        execution_policy_from_settings(config.scanner, config.adapter("syft")).resource_class
        == resource_class
    )


@pytest.mark.parametrize(
    "section",
    (
        "[scanner]\nconcurrency = 0\n",
        "[scanner]\ntimeout_seconds = 3601\n",
        '[scanner]\nnetwork_access = "maybe"\n',
        "[scanner]\nnetwork_access = []\n",
        "[scanner]\nresource_class = []\n",
        "[scanner]\nstdout_limit_bytes = 0\n",
        '[adapters.syft]\nenabled = "yes"\n',
        "[adapters.syft]\ntimeout_seconds = -1\n",
        "[adapters.syft]\nresource_class = []\n",
    ),
)
def test_scanner_config_rejects_invalid_values(tmp_path: Path, section: str) -> None:
    with pytest.raises(ValueError, match="scanner|adapter"):
        load_config(_write_config(tmp_path, section))


def test_example_configuration_documents_shared_scanner_defaults() -> None:
    example_path = Path(__file__).resolve().parents[1] / "fuse.example.toml"
    config = load_config(example_path)
    assert config.scanner.profile == "safe"
    assert config.scanner.network_access == "deny"


def test_adapter_configuration_can_disable_an_adapter_without_removing_its_manifest(
    tmp_path: Path,
) -> None:
    config = load_config(_write_config(tmp_path, "[adapters.syft]\nenabled = false\n"))
    assert config.adapter("syft") is not None
    assert config.adapter("syft").enabled is False
