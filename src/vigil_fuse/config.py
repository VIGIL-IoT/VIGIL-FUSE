from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
import re
import math
from typing import Literal, cast

from .profiles import PROFILES
from .reasoning.config import ReasoningConfig, parse_config
from .limits import (
    DEFAULT_MAX_DISCOVERED_DIRECTORIES,
    DEFAULT_MAX_DISCOVERED_PATHS,
    DEFAULT_MAX_FIRMWARE_BYTES,
    DEFAULT_MAX_SCAN_SECONDS,
    DEFAULT_MAX_SOURCE_BYTES,
    MAX_CONFIGURABLE_DISCOVERED_DIRECTORIES,
    MAX_CONFIGURABLE_DISCOVERED_PATHS,
    MAX_CONFIGURABLE_FIRMWARE_BYTES,
    MAX_CONFIGURABLE_SCAN_SECONDS,
    MAX_CONFIGURABLE_SOURCE_BYTES,
)
from .target_labels import validate_target_label

DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_CONFIGURABLE_FILE_BYTES = 100 * 1024 * 1024
DEFAULT_GHIDRA_TIMEOUT_SECONDS = 300
MIN_GHIDRA_TIMEOUT_SECONDS = 15
MAX_GHIDRA_TIMEOUT_SECONDS = 3600
MAX_SCANNER_CONCURRENCY = 32
MAX_SCANNER_STDOUT_BYTES = 64 * 1024 * 1024
MAX_SCANNER_STDERR_BYTES = 16 * 1024 * 1024
_SCANNER_RESOURCE_CLASSES = frozenset(
    {"small", "standard", "large", "light", "normal", "heavy", "campaign"}
)


@dataclass(frozen=True)
class ScannerRuntimeConfig:
    profile: str = "safe"
    network_access: str = "deny"
    resource_class: str = "standard"
    concurrency: int = 1
    timeout_seconds: int = 180
    stdout_limit_bytes: int = 50 * 1024 * 1024
    stderr_limit_bytes: int = 2 * 1024 * 1024


@dataclass(frozen=True)
class AdapterRuntimeConfig:
    enabled: bool | None = None
    timeout_seconds: int | None = None
    tool_path: str | None = None
    resource_class: str | None = None
    stdout_limit_bytes: int | None = None
    stderr_limit_bytes: int | None = None
    options: tuple[tuple[str, str | int | float | bool], ...] = ()


@dataclass(frozen=True)
class ScanConfig:
    profile: str = "generic"
    rtl_parser: Literal["native", "antlr", "auto"] = "native"
    target_label: str | None = None
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    disabled_rules: tuple[str, ...] = ()
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_discovered_paths: int = DEFAULT_MAX_DISCOVERED_PATHS
    max_discovered_directories: int = DEFAULT_MAX_DISCOVERED_DIRECTORIES
    max_source_bytes: int = DEFAULT_MAX_SOURCE_BYTES
    max_scan_seconds: int = DEFAULT_MAX_SCAN_SECONDS
    max_firmware_bytes: int = DEFAULT_MAX_FIRMWARE_BYTES
    output_dir: str | None = None
    sbom: bool = False
    vulnerabilities: bool = False
    firmware: bool = False
    ghidra: bool = False
    ghidra_install_dir: str | None = None
    ghidra_timeout_seconds: int = DEFAULT_GHIDRA_TIMEOUT_SECONDS
    offline_vulnerabilities: bool = False
    git_history: bool = False
    reasoning: ReasoningConfig = ReasoningConfig()
    scanner: ScannerRuntimeConfig = ScannerRuntimeConfig()
    scanner_policy_explicit: bool = True
    adapters: tuple[tuple[str, AdapterRuntimeConfig], ...] = ()

    def adapter(self, adapter_id: str) -> AdapterRuntimeConfig | None:
        return dict(self.adapters).get(adapter_id)

    @property
    def adapter_settings(self) -> dict[str, AdapterRuntimeConfig]:
        """Return adapter settings in the mapping shape consumed by the registry."""
        return dict(self.adapters)


def _string_list(value: object, key: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"Config '{key}' must be an array of strings")
    return tuple(value)


def _bounded_int(
    section: dict[str, object], key: str, default: int, minimum: int, maximum: int, prefix: str
) -> int:
    value = section.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise ValueError(f"Config '{prefix}.{key}' must be between {minimum} and {maximum}")
    return value


def _scanner_runtime_config(data: object) -> ScannerRuntimeConfig:
    if not isinstance(data, dict):
        raise ValueError("Config section [scanner] must be a table")
    allowed = {
        "profile",
        "network_access",
        "resource_class",
        "concurrency",
        "timeout_seconds",
        "stdout_limit_bytes",
        "stderr_limit_bytes",
    }
    unknown = set(data) - allowed
    if unknown:
        raise ValueError(f"Unknown scanner config keys: {', '.join(sorted(unknown))}")
    profile = data.get("profile", "safe")
    if not isinstance(profile, str) or profile not in {
        "safe",
        "offline",
        "ci",
        "full-local",
        "authorized-active",
    }:
        raise ValueError("Config 'scanner.profile' is invalid")
    network_access = data.get("network_access", "deny")
    if not isinstance(network_access, str) or network_access not in {"deny", "allow"}:
        raise ValueError("Config 'scanner.network_access' must be deny or allow")
    resource_class = data.get("resource_class", "standard")
    if not isinstance(resource_class, str) or resource_class not in _SCANNER_RESOURCE_CLASSES:
        raise ValueError("Config 'scanner.resource_class' is invalid")
    return ScannerRuntimeConfig(
        profile=profile,
        network_access=network_access,
        resource_class=resource_class,
        concurrency=_bounded_int(data, "concurrency", 1, 1, MAX_SCANNER_CONCURRENCY, "scanner"),
        timeout_seconds=_bounded_int(data, "timeout_seconds", 180, 1, 3600, "scanner"),
        stdout_limit_bytes=_bounded_int(
            data, "stdout_limit_bytes", 50 * 1024 * 1024, 1, MAX_SCANNER_STDOUT_BYTES, "scanner"
        ),
        stderr_limit_bytes=_bounded_int(
            data, "stderr_limit_bytes", 2 * 1024 * 1024, 1, MAX_SCANNER_STDERR_BYTES, "scanner"
        ),
    )


def _simple_options(
    value: object, adapter_id: str
) -> tuple[tuple[str, str | int | float | bool], ...]:
    if not isinstance(value, dict) or len(value) > 64:
        raise ValueError(f"Config 'adapters.{adapter_id}.options' must be a small table")
    options: list[tuple[str, str | int | float | bool]] = []
    for name, option in value.items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", name):
            raise ValueError(f"Config 'adapters.{adapter_id}.options' has an invalid key")
        if isinstance(option, str) and len(option) <= 4096:
            options.append((name, option))
        elif type(option) in {int, bool}:
            options.append((name, option))
        elif isinstance(option, float) and math.isfinite(option):
            options.append((name, option))
        else:
            raise ValueError(f"Config 'adapters.{adapter_id}.options.{name}' must be a scalar")
    return tuple(sorted(options))


def _adapter_runtime_configs(data: object) -> tuple[tuple[str, AdapterRuntimeConfig], ...]:
    if not isinstance(data, dict):
        raise ValueError("Config section [adapters] must be a table")
    configs: list[tuple[str, AdapterRuntimeConfig]] = []
    allowed = {
        "enabled",
        "timeout_seconds",
        "tool_path",
        "resource_class",
        "stdout_limit_bytes",
        "stderr_limit_bytes",
        "options",
    }
    for adapter_id, raw in sorted(data.items()):
        if not isinstance(adapter_id, str) or not re.fullmatch(
            r"[a-z][a-z0-9_.-]{0,63}", adapter_id
        ):
            raise ValueError("Adapter config id is invalid")
        if not isinstance(raw, dict):
            raise ValueError(f"Config section [adapters.{adapter_id}] must be a table")
        unknown = set(raw) - allowed
        if unknown:
            raise ValueError(
                f"Unknown adapter config keys for {adapter_id}: {', '.join(sorted(unknown))}"
            )
        enabled = raw.get("enabled")
        if enabled is not None and type(enabled) is not bool:
            raise ValueError(f"Config 'adapters.{adapter_id}.enabled' must be true or false")
        tool_path = raw.get("tool_path")
        if tool_path is not None and (
            not isinstance(tool_path, str) or not tool_path or len(tool_path) > 4096
        ):
            raise ValueError(f"Config 'adapters.{adapter_id}.tool_path' is invalid")
        resource_class = raw.get("resource_class")
        if resource_class is not None and (
            not isinstance(resource_class, str) or resource_class not in _SCANNER_RESOURCE_CLASSES
        ):
            raise ValueError(f"Config 'adapters.{adapter_id}.resource_class' is invalid")
        options = _simple_options(raw.get("options", {}), adapter_id)
        configs.append(
            (
                adapter_id,
                AdapterRuntimeConfig(
                    enabled=enabled,
                    timeout_seconds=(
                        _bounded_int(raw, "timeout_seconds", 180, 1, 3600, f"adapters.{adapter_id}")
                        if "timeout_seconds" in raw
                        else None
                    ),
                    tool_path=tool_path,
                    resource_class=resource_class,
                    stdout_limit_bytes=(
                        _bounded_int(
                            raw,
                            "stdout_limit_bytes",
                            50 * 1024 * 1024,
                            1,
                            MAX_SCANNER_STDOUT_BYTES,
                            f"adapters.{adapter_id}",
                        )
                        if "stdout_limit_bytes" in raw
                        else None
                    ),
                    stderr_limit_bytes=(
                        _bounded_int(
                            raw,
                            "stderr_limit_bytes",
                            2 * 1024 * 1024,
                            1,
                            MAX_SCANNER_STDERR_BYTES,
                            f"adapters.{adapter_id}",
                        )
                        if "stderr_limit_bytes" in raw
                        else None
                    ),
                    options=options,
                ),
            )
        )
    return tuple(configs)


def load_config(path: str | Path) -> ScanConfig:
    config_path = Path(path).expanduser()
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"Config file does not exist: {config_path}") from None
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"Invalid TOML config '{config_path}': {error}") from error

    unknown_sections = set(data) - {
        "scan",
        "rules",
        "report",
        "analysis",
        "reasoning",
        "scanner",
        "adapters",
    }
    if unknown_sections:
        raise ValueError(f"Unknown config sections: {', '.join(sorted(unknown_sections))}")
    scan_data = data.get("scan", {})
    rules_data = data.get("rules", {})
    report_data = data.get("report", {})
    analysis_data = data.get("analysis", {})
    reasoning_data = data.get("reasoning", {})
    scanner_data = data.get("scanner", {})
    adapters_data = data.get("adapters", {})
    for section_name, section in (
        ("scan", scan_data),
        ("rules", rules_data),
        ("report", report_data),
        ("analysis", analysis_data),
        ("reasoning", reasoning_data),
        ("scanner", scanner_data),
        ("adapters", adapters_data),
    ):
        if not isinstance(section, dict):
            raise ValueError(f"Config section [{section_name}] must be a table")
    unknown_scan = set(scan_data) - {
        "profile",
        "target_label",
        "include",
        "exclude",
        "max_file_bytes",
        "max_discovered_paths",
        "max_discovered_directories",
        "max_source_bytes",
        "max_scan_seconds",
        "max_firmware_bytes",
        "rtl_parser",
    }
    unknown_rules = set(rules_data) - {"disabled"}
    unknown_report = set(report_data) - {"output_dir"}
    unknown_analysis = set(analysis_data) - {
        "sbom",
        "vulnerabilities",
        "firmware",
        "ghidra",
        "ghidra_install_dir",
        "ghidra_timeout_seconds",
        "offline_vulnerabilities",
        "git_history",
    }
    if unknown_scan or unknown_rules or unknown_report or unknown_analysis:
        unknown = sorted(unknown_scan | unknown_rules | unknown_report | unknown_analysis)
        raise ValueError(f"Unknown config keys: {', '.join(unknown)}")

    profile = scan_data.get("profile", "generic")
    if not isinstance(profile, str) or profile not in PROFILES:
        raise ValueError(f"Config profile must be one of: {', '.join(PROFILES)}")
    rtl_parser_value = scan_data.get("rtl_parser", "native")
    if not isinstance(rtl_parser_value, str) or rtl_parser_value not in {
        "native",
        "antlr",
        "auto",
    }:
        raise ValueError("Config 'scan.rtl_parser' must be native, antlr, or auto")
    rtl_parser = cast(Literal["native", "antlr", "auto"], rtl_parser_value)
    target_label = scan_data.get("target_label")
    if target_label is not None:
        target_label = validate_target_label(target_label)
    max_file_bytes = scan_data.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)
    if not isinstance(max_file_bytes, int) or isinstance(max_file_bytes, bool):
        raise ValueError("Config 'scan.max_file_bytes' must be an integer")
    if not 1 <= max_file_bytes <= MAX_CONFIGURABLE_FILE_BYTES:
        raise ValueError(
            f"Config 'scan.max_file_bytes' must be between 1 and {MAX_CONFIGURABLE_FILE_BYTES}"
        )
    source_limits = {
        "max_discovered_paths": (DEFAULT_MAX_DISCOVERED_PATHS, MAX_CONFIGURABLE_DISCOVERED_PATHS),
        "max_discovered_directories": (
            DEFAULT_MAX_DISCOVERED_DIRECTORIES,
            MAX_CONFIGURABLE_DISCOVERED_DIRECTORIES,
        ),
        "max_source_bytes": (DEFAULT_MAX_SOURCE_BYTES, MAX_CONFIGURABLE_SOURCE_BYTES),
        "max_scan_seconds": (DEFAULT_MAX_SCAN_SECONDS, MAX_CONFIGURABLE_SCAN_SECONDS),
    }
    configured_source_limits: dict[str, int] = {}
    for key, (default, maximum) in source_limits.items():
        value = scan_data.get(key, default)
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"Config 'scan.{key}' must be an integer")
        if not 1 <= value <= maximum:
            raise ValueError(f"Config 'scan.{key}' must be between 1 and {maximum}")
        configured_source_limits[key] = value
    max_firmware_bytes = scan_data.get("max_firmware_bytes", DEFAULT_MAX_FIRMWARE_BYTES)
    if not isinstance(max_firmware_bytes, int) or isinstance(max_firmware_bytes, bool):
        raise ValueError("Config 'scan.max_firmware_bytes' must be an integer")
    if not 1 <= max_firmware_bytes <= MAX_CONFIGURABLE_FIRMWARE_BYTES:
        raise ValueError(
            "Config 'scan.max_firmware_bytes' must be between 1 and "
            f"{MAX_CONFIGURABLE_FIRMWARE_BYTES}"
        )
    output_dir = report_data.get("output_dir")
    if output_dir is not None and not isinstance(output_dir, str):
        raise ValueError("Config 'report.output_dir' must be a string")

    analysis_options: dict[str, bool] = {}
    for key in (
        "sbom",
        "vulnerabilities",
        "firmware",
        "ghidra",
        "offline_vulnerabilities",
        "git_history",
    ):
        value = analysis_data.get(key, False)
        if not isinstance(value, bool):
            raise ValueError(f"Config 'analysis.{key}' must be true or false")
        analysis_options[key] = value
    ghidra_install_dir = analysis_data.get("ghidra_install_dir")
    if ghidra_install_dir is not None and not isinstance(ghidra_install_dir, str):
        raise ValueError("Config 'analysis.ghidra_install_dir' must be a string")
    ghidra_timeout_seconds = analysis_data.get(
        "ghidra_timeout_seconds", DEFAULT_GHIDRA_TIMEOUT_SECONDS
    )
    if not isinstance(ghidra_timeout_seconds, int) or isinstance(ghidra_timeout_seconds, bool):
        raise ValueError("Config 'analysis.ghidra_timeout_seconds' must be an integer")
    if not MIN_GHIDRA_TIMEOUT_SECONDS <= ghidra_timeout_seconds <= MAX_GHIDRA_TIMEOUT_SECONDS:
        raise ValueError(
            "Config 'analysis.ghidra_timeout_seconds' must be between "
            f"{MIN_GHIDRA_TIMEOUT_SECONDS} and {MAX_GHIDRA_TIMEOUT_SECONDS}"
        )
    if analysis_options["offline_vulnerabilities"] and not analysis_options["vulnerabilities"]:
        raise ValueError(
            "Config 'analysis.offline_vulnerabilities' requires analysis.vulnerabilities = true"
        )

    return ScanConfig(
        reasoning=parse_config(reasoning_data),
        scanner=_scanner_runtime_config(scanner_data),
        scanner_policy_explicit="scanner" in data,
        adapters=_adapter_runtime_configs(adapters_data),
        profile=profile,
        rtl_parser=rtl_parser,
        target_label=target_label,
        include=_string_list(scan_data.get("include", []), "scan.include"),
        exclude=_string_list(scan_data.get("exclude", []), "scan.exclude"),
        disabled_rules=_string_list(rules_data.get("disabled", []), "rules.disabled"),
        max_file_bytes=max_file_bytes,
        max_discovered_paths=configured_source_limits["max_discovered_paths"],
        max_discovered_directories=configured_source_limits["max_discovered_directories"],
        max_source_bytes=configured_source_limits["max_source_bytes"],
        max_scan_seconds=configured_source_limits["max_scan_seconds"],
        max_firmware_bytes=max_firmware_bytes,
        output_dir=output_dir,
        ghidra_install_dir=ghidra_install_dir,
        ghidra_timeout_seconds=ghidra_timeout_seconds,
        **analysis_options,
    )
