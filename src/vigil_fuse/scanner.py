from __future__ import annotations

import fnmatch
import hashlib
import os
import time
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Literal, Protocol, TypedDict

from . import __version__
from .build_context import inspect_compilation_database, inspect_platformio
from .firmware_inventory import inspect_firmware_candidates
from .github_actions import inspect_github_actions
from .hardware import classify_hardware_file
from .hardware_bom import inspect_hardware_bom
from .hardware_advisories import findings_from_matches, match_hardware_bom
from .bus_exposure import external_memory_findings
from .hardware_netlist import inspect_kicad_netlist
from .input_types import MAX_SBOM_DETECTION_BYTES
from .parse_resilience import ParseCoverageAccumulator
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
from .model import (
    AnalyzerStatus,
    Finding,
    HardwareArtifact,
    HardwareBOMInventory,
    HardwareInventory,
    NetlistInventory,
    RTLAnalysis,
    RuleFact,
    ScanResult,
    SourceFile,
)
from .scan_events import ScanEventTracker, StageStatus
from .path_safety import assert_no_path_aliases, is_path_alias
from .rtl_analysis import RTL_SUFFIXES, analyze_rtl
from .platform_context import inspect_project_context
from .project_identity import inspect_project_identity
from .profiles import ScanProfile, get_profile
from .rule_execution import (
    DEFAULT_RULE_TIMEOUT_SECONDS,
    IsolatedRuleExecutor,
    validate_rule_timeout,
)
from .rule_packs.catalog import load_rule_packs
from .rule_packs.engine import RulePackEngine
from .rules.base import is_kconfig_input_path
from .rules.registry import RULES
from .target_labels import report_target_label
from .zephyr_hardening import inspect_hardening_report

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_DISCOVERED_PATHS = DEFAULT_MAX_DISCOVERED_PATHS
MAX_DISCOVERED_DIRECTORIES = DEFAULT_MAX_DISCOVERED_DIRECTORIES
MAX_TOTAL_SOURCE_BYTES = DEFAULT_MAX_SOURCE_BYTES
MAX_FIRMWARE_IMAGE_BYTES = DEFAULT_MAX_FIRMWARE_BYTES
MAX_SCAN_SECONDS = DEFAULT_MAX_SCAN_SECONDS
SKIPPED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "build",
    "dist",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".fuse-results",
    "fuse-results",
}
_KCONFIG_RULE_IDS = frozenset({"FUSE006", "FUSE007"})
_AnalyzerStatusValue = Literal[
    "completed",
    "partial",
    "unavailable",
    "incompatible",
    "timeout",
    "unsupported",
    "skipped",
    "failed",
]


class DiscoveryPreview(TypedDict):
    files_discovered: int
    files_selected: int
    files_filtered: int
    selected_files_sample: list[str]
    selected_files_sample_limit: int
    selected_files_omitted: int
    unsupported_file_types: dict[str, int]
    unsupported_file_count: int
    unsupported_file_inventory_complete: bool
    hardware_artifact_count: int
    hardware_category_counts: dict[str, int]
    discovery_complete: bool


class _ManifestDigest(Protocol):
    def update(self, data: bytes, /) -> None: ...


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _display_path(path: Path, base: Path) -> str:
    return path.name if path == base else path.relative_to(base).as_posix()


def _selected(path: Path, base: Path, include: tuple[str, ...], exclude: tuple[str, ...]) -> bool:
    rel = _display_path(path, base)
    if include and not any(fnmatch.fnmatchcase(rel, pattern) for pattern in include):
        return False
    return not any(fnmatch.fnmatchcase(rel, pattern) for pattern in exclude)


def _file_type_label(path: Path) -> str:
    suffix = path.suffix.casefold()
    return suffix if suffix else "<no-extension>"


def _candidate_paths(
    target: Path,
    profile: ScanProfile,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
    *,
    deadline: float,
    specialized_input: bool = False,
    max_discovered_paths: int = MAX_DISCOVERED_PATHS,
    max_discovered_directories: int = MAX_DISCOVERED_DIRECTORIES,
    on_progress: Callable[[int, int], None] | None = None,
) -> tuple[list[Path], int, list[HardwareArtifact], bool, dict[str, int]]:
    unsupported_types: Counter[str] = Counter()
    if target.is_file():
        discovered = [target] if profile.supports(target) else []
        single_file_selected = [p for p in discovered if _selected(p, target, include, exclude)]
        if not discovered and not specialized_input and _selected(target, target, (), exclude):
            unsupported_types[_file_type_label(target)] += 1
        hardware = (
            classify_hardware_file(target, target.name)
            if _selected(target, target, (), exclude)
            else None
        )
        single_file_hardware_items = [hardware] if hardware is not None else []
        return (
            single_file_selected,
            len(discovered),
            single_file_hardware_items,
            True,
            dict(sorted(unsupported_types.items())),
        )

    selected: list[Path] = []
    hardware_items: list[HardwareArtifact] = []
    discovered_count = 0
    paths_seen = 0
    directories_seen = 0
    discovery_complete = True
    for directory, names, filenames in os.walk(target, topdown=True, followlinks=False):
        directories_seen += 1
        if directories_seen > max_discovered_directories or time.monotonic() >= deadline:
            discovery_complete = False
            break
        current = Path(directory)
        try:
            assert_no_path_aliases(current)
        except (OSError, ValueError):
            discovery_complete = False
            names[:] = []
            continue
        for name in names:
            library = current / name
            if (
                name.casefold().endswith(".pretty")
                and not is_path_alias(library)
                and _selected(library, target, (), exclude)
            ):
                hardware_items.append(
                    HardwareArtifact(
                        _display_path(library, target),
                        "hardware-library",
                        "KiCad footprint library",
                    )
                )
        kept_names: list[str] = []
        for name in names:
            child = current / name
            if name in SKIPPED_DIRECTORIES:
                continue
            if is_path_alias(child):
                discovery_complete = False
                continue
            kept_names.append(name)
        names[:] = sorted(kept_names)
        for filename in sorted(filenames):
            if paths_seen >= max_discovered_paths or time.monotonic() >= deadline:
                discovery_complete = False
                break
            paths_seen += 1
            if on_progress is not None and paths_seen % 100 == 0:
                on_progress(paths_seen, discovered_count)
            path = current / filename
            if is_path_alias(path):
                discovery_complete = False
                continue
            if not path.is_file():
                continue
            relative = _display_path(path, target)
            if _selected(path, target, (), exclude):
                hardware = classify_hardware_file(path, relative)
                if hardware is not None:
                    hardware_items.append(hardware)
                if not profile.supports(path):
                    unsupported_types[_file_type_label(path)] += 1
            if not profile.supports(path):
                continue
            discovered_count += 1
            if _selected(path, target, include, exclude):
                selected.append(path)
        if not discovery_complete:
            break
    hardware_items.sort(key=lambda item: (item.path.casefold(), item.category))
    return (
        selected,
        discovered_count,
        hardware_items,
        discovery_complete,
        dict(sorted(unsupported_types.items())),
    )


def preview_discovery(
    target: str | Path,
    profile: str,
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
    *,
    budget_seconds: float = 15,
    max_discovered_paths: int = MAX_DISCOVERED_PATHS,
    max_discovered_directories: int = MAX_DISCOVERED_DIRECTORIES,
) -> DiscoveryPreview:
    """Summarize path selection without opening source files or invoking analyzers."""
    root = Path(target).expanduser()
    assert_no_path_aliases(root)
    candidates, discovered, hardware, complete, unsupported = _candidate_paths(
        root,
        get_profile(profile),
        include,
        exclude,
        deadline=time.monotonic() + max(0.1, budget_seconds),
        max_discovered_paths=max_discovered_paths,
        max_discovered_directories=max_discovered_directories,
    )
    sample_limit = 100
    return {
        "files_discovered": discovered,
        "files_selected": len(candidates),
        "files_filtered": discovered - len(candidates),
        "selected_files_sample": [_display_path(path, root) for path in candidates[:sample_limit]],
        "selected_files_sample_limit": sample_limit,
        "selected_files_omitted": max(0, len(candidates) - sample_limit),
        "unsupported_file_types": unsupported,
        "unsupported_file_count": sum(unsupported.values()),
        "unsupported_file_inventory_complete": complete,
        "hardware_artifact_count": len(hardware),
        "hardware_category_counts": HardwareInventory(
            scope="directory" if root.is_dir() else "single-file",
            artifacts=tuple(hardware),
            complete=complete,
        ).category_counts,
        "discovery_complete": complete,
    }


def _report_target(target: Path, label: str | None = None) -> str:
    """Use a target label in shareable reports without exposing its absolute path."""
    return report_target_label(target, label)


def _load_source(
    path: Path, base: Path, max_file_bytes: int
) -> tuple[SourceFile | None, str | None, int]:
    try:
        with path.open("rb") as source:
            data = source.read(max_file_bytes + 1)
    except OSError:
        return None, "read_error", 0
    if len(data) > max_file_bytes:
        return None, "too_large", len(data)
    if b"\x00" in data:
        return None, "binary_or_nul", len(data)
    encoding = "utf-8"
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        # Keep ASCII security indicators scanable in legacy source files while
        # recording the fallback so the report never implies UTF-8 decoding.
        text = data.decode("iso-8859-1")
        encoding = "iso-8859-1"
    return (
        SourceFile(
            path=_display_path(path, base),
            text=text,
            sha256=hashlib.sha256(data).hexdigest(),
            byte_size=len(data),
            encoding=encoding,
        ),
        None,
        len(data),
    )


def _sha256_file(path: Path, *, max_bytes: int | None = None) -> str:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            total += len(block)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f"Input exceeds the {max_bytes}-byte limit")
            digest.update(block)
    return digest.hexdigest()


def _manifest_skipped_paths(
    manifest: _ManifestDigest, paths: list[Path], base: Path, reason: str
) -> None:
    for path in paths:
        display_path = _display_path(path, base)
        manifest.update(f"{display_path}\0skip:{reason}\n".encode("utf-8"))


def scan(
    target: str | Path = ".",
    *,
    profile: str = "generic",
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
    disabled_rules: tuple[str, ...] = (),
    max_file_bytes: int = MAX_FILE_BYTES,
    max_firmware_bytes: int = MAX_FIRMWARE_IMAGE_BYTES,
    rule_timeout_seconds: float = DEFAULT_RULE_TIMEOUT_SECONDS,
    firmware_image: bool = False,
    sbom_input: bool = False,
    build_dir: str | Path | None = None,
    zephyr_hardening_report: str | Path | None = None,
    platformio_config: str | Path | None = None,
    platformio_environments: tuple[str, ...] = (),
    compile_commands: str | Path | None = None,
    hardware_bom: str | Path | None = None,
    hardware_netlist: str | Path | None = None,
    rule_packs: tuple[str | Path, ...] = (),
    target_label: str | None = None,
    max_discovered_paths: int = MAX_DISCOVERED_PATHS,
    max_discovered_directories: int = MAX_DISCOVERED_DIRECTORIES,
    max_source_bytes: int = MAX_TOTAL_SOURCE_BYTES,
    max_scan_seconds: int = MAX_SCAN_SECONDS,
    rtl_parser: Literal["native", "antlr", "auto"] = "native",
    event_tracker: ScanEventTracker | None = None,
) -> ScanResult:
    if rtl_parser not in {"native", "antlr", "auto"}:
        raise ValueError("rtl_parser must be one of: native, antlr, auto")
    requested = Path(target).expanduser()
    try:
        assert_no_path_aliases(requested)
    except FileNotFoundError as error:
        raise FileNotFoundError(f"Target does not exist: {requested}") from error
    except ValueError as error:
        raise ValueError(
            "Symbolic-link targets are not followed; reparse-point targets are not followed either; pass the real path explicitly"
        ) from error
    if not requested.is_file() and not requested.is_dir():
        raise ValueError(f"Target is not a file or directory: {requested}")
    shareable_target = _report_target(requested, target_label)
    if firmware_image and not requested.is_file():
        raise ValueError("--firmware requires a single firmware image file")
    if sbom_input and not requested.is_file():
        raise ValueError("SBOM input must be a single file")
    if firmware_image and sbom_input:
        raise ValueError("A target cannot be both a firmware image and an SBOM")
    if rule_packs and (firmware_image or sbom_input):
        raise ValueError(
            "--rule-pack applies to source and configuration files, not firmware or SBOM input"
        )
    loaded_rule_packs = load_rule_packs(rule_packs)
    if (
        platformio_config is not None
        or platformio_environments
        or compile_commands is not None
        or hardware_bom is not None
        or hardware_netlist is not None
    ) and not requested.is_dir():
        raise ValueError(
            "PlatformIO, compilation database, and hardware BOM inputs require a project directory target"
        )
    if hardware_bom is not None and (firmware_image or sbom_input):
        raise ValueError("--hardware-bom can only be used with a source project directory")
    if hardware_netlist is not None and (firmware_image or sbom_input):
        raise ValueError("--hardware-netlist can only be used with a source project directory")
    if build_dir is not None and profile not in {"esp-idf", "zephyr"}:
        raise ValueError("--build-dir requires the esp-idf or zephyr profile")
    if build_dir is not None and not requested.is_dir():
        raise ValueError("--build-dir requires a project directory target")
    if build_dir is not None and (firmware_image or sbom_input):
        raise ValueError("--build-dir can only be used with a source project directory")
    if zephyr_hardening_report is not None:
        if profile != "zephyr":
            raise ValueError("--zephyr-hardening-report requires the zephyr profile")
        if build_dir is None:
            raise ValueError("--zephyr-hardening-report requires --build-dir")
        if not requested.is_dir() or firmware_image or sbom_input:
            raise ValueError("--zephyr-hardening-report requires a Zephyr source project directory")
    if not 1 <= max_file_bytes <= 100 * 1024 * 1024:
        raise ValueError("max_file_bytes must be between 1 and 104857600")
    if not 1 <= max_firmware_bytes <= MAX_CONFIGURABLE_FIRMWARE_BYTES:
        raise ValueError(
            f"max_firmware_bytes must be between 1 and {MAX_CONFIGURABLE_FIRMWARE_BYTES}"
        )
    for name, value, maximum in (
        ("max_discovered_paths", max_discovered_paths, MAX_CONFIGURABLE_DISCOVERED_PATHS),
        (
            "max_discovered_directories",
            max_discovered_directories,
            MAX_CONFIGURABLE_DISCOVERED_DIRECTORIES,
        ),
        ("max_source_bytes", max_source_bytes, MAX_CONFIGURABLE_SOURCE_BYTES),
        ("max_scan_seconds", max_scan_seconds, MAX_CONFIGURABLE_SCAN_SECONDS),
    ):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"{name} must be an integer")
        if not 1 <= value <= maximum:
            raise ValueError(f"{name} must be between 1 and {maximum}")
    validate_rule_timeout(rule_timeout_seconds)

    profile_info = get_profile(profile)
    if event_tracker is not None:
        event_tracker.start_stage("project-identity", "Project identity")
    project_identity = inspect_project_identity(
        requested,
        max_paths=max_discovered_paths,
        max_directories=max_discovered_directories,
    )
    if event_tracker is not None:
        event_tracker.finish_stage("project-identity", StageStatus.COMPLETE)
        event_tracker.start_stage("project-context", "Project and build context")
        if profile == "esp-idf":
            if "esp-idf-dependencies" not in event_tracker.stage_ids:
                event_tracker.plan_stage(
                    "esp-idf-dependencies",
                    "ESP-IDF dependency lock",
                    analyzer="esp-idf-dependencies",
                )
            event_tracker.start_stage(
                "esp-idf-dependencies",
                "ESP-IDF dependency lock",
                analyzer="esp-idf-dependencies",
            )
    project_context, generated_config_sources, context_warnings, dependency_status = (
        inspect_project_context(
            requested,
            profile,
            build_dir,
        )
    )
    platformio_inventory = inspect_platformio(
        requested,
        selected_environments=platformio_environments,
        config_path=platformio_config,
    )
    compilation_database = inspect_compilation_database(
        requested,
        database_path=compile_commands,
    )
    if event_tracker is not None and hardware_bom is not None:
        event_tracker.start_stage(
            "hardware-bom", "Hardware BOM review", analyzer="hardware-bom-advisory-static"
        )
    hardware_bom_inventory = (
        inspect_hardware_bom(requested, hardware_bom)
        if hardware_bom is not None
        else HardwareBOMInventory()
    )
    hardware_bom_findings = (
        *findings_from_matches(
            match_hardware_bom(hardware_bom_inventory),
            source_path=hardware_bom_inventory.source_path or "hardware-bom",
        ),
        *external_memory_findings(hardware_bom_inventory),
    )
    if event_tracker is not None and hardware_bom is not None:
        event_tracker.finish_stage(
            "hardware-bom",
            {
                "imported": StageStatus.COMPLETE,
                "partial": StageStatus.PARTIAL,
                "invalid": StageStatus.FAILED,
            }[hardware_bom_inventory.status],
            reason="; ".join(hardware_bom_inventory.limitations[:2]) or None,
            analyzer="hardware-bom-advisory-static",
            coverage_status=hardware_bom_inventory.status,
        )
    hardening_artifact = None
    hardening_findings: tuple[Finding, ...] = ()
    hardening_status = None
    if zephyr_hardening_report is not None:
        assert build_dir is not None
        hardening_artifact, hardening_findings, hardening_status = inspect_hardening_report(
            requested,
            build_dir,
            zephyr_hardening_report,
        )
        project_context = replace(
            project_context,
            configuration_files=(*project_context.configuration_files, hardening_artifact),
            evidence=(
                *project_context.evidence,
                hardening_status.detail or "Imported a Zephyr hardening report.",
            ),
            limitations=(
                *project_context.limitations,
                "Imported Zephyr hardening results apply to the selected build configuration and do not prove a released image uses it.",
            ),
        )
    if event_tracker is not None:
        event_tracker.finish_stage("project-context", StageStatus.COMPLETE)
        if profile == "esp-idf":
            if dependency_status is None:
                event_tracker.finish_stage(
                    "esp-idf-dependencies",
                    StageStatus.SKIPPED,
                    reason="No dependencies.lock file was found.",
                    analyzer="esp-idf-dependencies",
                )
            else:
                event_tracker.finish_from_analyzer(
                    "esp-idf-dependencies",
                    "ESP-IDF dependency lock",
                    dependency_status.status,
                    detail=dependency_status.detail,
                    analyzer=dependency_status.name,
                )
    external_rule_ids = tuple(
        f"{pack.pack_id}/{rule_id}" for pack in loaded_rule_packs for rule_id in pack.rule_ids
    )
    available = (*tuple(rule.id for rule in RULES), *external_rule_ids)
    unknown_rules = set(disabled_rules) - set(available)
    if unknown_rules:
        raise ValueError(f"Unknown rule IDs: {', '.join(sorted(unknown_rules))}")
    enabled_rules = tuple(rule for rule in RULES if rule.id not in disabled_rules)
    enabled_external_rule_ids = tuple(
        rule_id for rule_id in external_rule_ids if rule_id not in disabled_rules
    )
    started_at = _timestamp()
    scan_deadline = time.monotonic() + max_scan_seconds
    rule_pack_engine = (
        RulePackEngine(
            loaded_rule_packs,
            deadline=scan_deadline,
            disabled_rule_ids=disabled_rules,
        )
        if loaded_rule_packs
        else None
    )

    base = requested

    def rule_pack_selects_path(path: str) -> bool:
        if rule_pack_engine is None:
            return False
        selection = rule_pack_engine.has_selected_fact_rule_for_path(path)
        return selection is not False

    def rule_pack_selects_candidate(path: Path) -> bool:
        if rule_pack_engine is None:
            return False
        display_path = _display_path(path, base)
        replaces_project_esp_config = (
            profile == "esp-idf"
            and build_dir is not None
            and bool(generated_config_sources)
            and is_kconfig_input_path(display_path)
        )
        return not replaces_project_esp_config and rule_pack_selects_path(display_path)

    manifest = hashlib.sha256()
    sbom_too_large = sbom_input and requested.stat().st_size > MAX_SBOM_DETECTION_BYTES
    hardware_items: list[HardwareArtifact] = []
    unsupported_file_types: dict[str, int] = {}
    candidates: list[Path]
    files_discovered: int
    if event_tracker is not None:
        event_tracker.start_stage("discovery", "Discovery and source inventory")
    if sbom_input:
        candidates, files_discovered = [], 0
        if event_tracker is not None:
            event_tracker.finish_stage(
                "discovery",
                StageStatus.SKIPPED,
                reason="The target is an SBOM, so source-file discovery was not run.",
            )
        if sbom_too_large:
            manifest.update(f"{requested.name}\0skip:sbom_too_large\n".encode("utf-8"))
        else:
            manifest.update(
                f"{requested.name}\0{_sha256_file(requested, max_bytes=MAX_SBOM_DETECTION_BYTES)}\n".encode(
                    "utf-8"
                )
            )
    else:
        (
            candidates,
            files_discovered,
            hardware_items,
            discovery_complete,
            unsupported_file_types,
        ) = _candidate_paths(
            requested,
            profile_info,
            include,
            exclude,
            deadline=scan_deadline,
            specialized_input=firmware_image,
            max_discovered_paths=max_discovered_paths,
            max_discovered_directories=max_discovered_directories,
            on_progress=(
                (
                    lambda paths_seen, found: event_tracker.progress(
                        "discovery",
                        completed_units=paths_seen,
                        message=f"{found} supported files found",
                    )
                )
                if event_tracker is not None
                else None
            ),
        )
    if sbom_input:
        discovery_complete = True
    if event_tracker is not None and not sbom_input:
        event_tracker.finish_stage(
            "discovery",
            StageStatus.COMPLETE if discovery_complete else StageStatus.PARTIAL,
            completed_units=files_discovered,
            reason=(
                "Discovery limits or path safety checks left the inventory incomplete."
                if not discovery_complete
                else None
            ),
            coverage_status="complete" if discovery_complete else "partial",
        )
    if event_tracker is not None:
        event_tracker.start_stage("firmware-candidates", "Firmware candidate inventory")
    firmware_candidates = inspect_firmware_candidates(
        requested,
        exclude=exclude,
        deadline=scan_deadline,
        max_paths=max_discovered_paths,
        max_directories=max_discovered_directories,
    )
    if event_tracker is not None:
        event_tracker.finish_stage(
            "firmware-candidates",
            StageStatus.PARTIAL
            if firmware_candidates.status == "partial"
            else StageStatus.SKIPPED
            if firmware_candidates.status == "not-inspected"
            else StageStatus.COMPLETE,
            message=f"{firmware_candidates.candidate_count} candidates",
            reason=(
                "Firmware candidates are inventoried for project directories and firmware inputs."
                if firmware_candidates.status == "not-inspected"
                else "; ".join(firmware_candidates.limitations[:2]) or None
            ),
            coverage_status=firmware_candidates.status,
        )
        event_tracker.start_stage("github-actions", "GitHub Actions workflow checks")
    github_actions, workflow_findings = inspect_github_actions(requested, exclude=exclude)
    if event_tracker is not None:
        event_tracker.finish_stage(
            "github-actions",
            StageStatus.SKIPPED
            if github_actions.status == "not-detected"
            else StageStatus.PARTIAL
            if github_actions.status == "partial"
            else StageStatus.COMPLETE,
            reason=(
                "No GitHub Actions workflows were detected."
                if github_actions.status == "not-detected"
                else "; ".join(github_actions.limitations[:2]) or None
            ),
            coverage_status=github_actions.status,
        )
    netlist_inventory = NetlistInventory()
    netlist_findings: tuple[Finding, ...] = ()
    netlist_failed = False
    selected_netlist: str | Path | None = hardware_netlist
    auto_selected_netlist = False
    if selected_netlist is None and requested.is_dir():
        netlist_paths = [item.path for item in hardware_items if item.category == "netlist"]
        if len(netlist_paths) == 1:
            selected_netlist = netlist_paths[0]
            auto_selected_netlist = True
        elif len(netlist_paths) > 1:
            netlist_inventory = NetlistInventory(
                status="not-detected",
                limitations=(
                    "Multiple electronic netlists were detected; select one with --hardware-netlist to avoid mixing design variants.",
                ),
            )
            if event_tracker is not None:
                if "hardware-netlist" not in event_tracker.stage_ids:
                    event_tracker.plan_stage(
                        "hardware-netlist",
                        "KiCad netlist review",
                        analyzer="kicad-netlist-static",
                    )
                event_tracker.finish_stage(
                    "hardware-netlist",
                    StageStatus.SKIPPED,
                    reason=netlist_inventory.limitations[0],
                    analyzer="kicad-netlist-static",
                    coverage_status=netlist_inventory.status,
                )
    if selected_netlist is not None:
        if event_tracker is not None:
            if "hardware-netlist" not in event_tracker.stage_ids:
                event_tracker.plan_stage(
                    "hardware-netlist", "KiCad netlist review", analyzer="kicad-netlist-static"
                )
            event_tracker.start_stage(
                "hardware-netlist", "KiCad netlist review", analyzer="kicad-netlist-static"
            )
        try:
            netlist_inventory, netlist_findings = inspect_kicad_netlist(
                requested,
                selected_netlist,
                strict_format=not auto_selected_netlist,
                hardware_bom=hardware_bom_inventory,
            )
        except Exception:
            netlist_failed = True
            netlist_inventory = NetlistInventory(
                status="invalid",
                path=Path(selected_netlist).name,
                limitations=("FUSE netlist analyzer failed unexpectedly.",),
            )
        if event_tracker is not None:
            netlist_state = (
                StageStatus.FAILED
                if netlist_failed
                else {
                    "parsed": StageStatus.COMPLETE,
                    "partial": StageStatus.PARTIAL,
                    "invalid": StageStatus.PARTIAL,
                    "not-detected": StageStatus.SKIPPED,
                }[netlist_inventory.status]
            )
            event_tracker.finish_stage(
                "hardware-netlist",
                netlist_state,
                reason="; ".join(netlist_inventory.limitations[:2]) or None,
                analyzer="kicad-netlist-static",
                coverage_status=netlist_inventory.status,
            )
    findings: list[Finding] = []
    rule_pack_facts: list[RuleFact] = []
    rule_pack_findings: list[Finding] = []
    rule_pack_fact_rules_evaluated = 0
    rule_pack_composites_evaluated = 0
    rule_pack_context_incomplete = False
    rule_pack_skipped_selected_input = False
    skipped: Counter[str] = Counter()
    if sbom_too_large:
        skipped["sbom_too_large"] += 1
    files_scanned = 0
    files_scanned_bytes = 0
    encoding_fallback_count = 0
    encoding_fallback_files: list[str] = []
    limits_reached: set[str] = set()
    firmware_input_rejected = False
    rule_timeouts: dict[str, str] = {}
    rule_incomplete: dict[str, str] = {}
    rule_input_errors: Counter[str] = Counter()
    rule_errors: dict[str, str] = {}
    disabled_after_error: set[str] = set()
    rule_finding_counts: Counter[str] = Counter()
    rule_runs: Counter[str] = Counter()
    parse_selected_files: Counter[str] = Counter()
    parse_coverage_accumulators: dict[str, ParseCoverageAccumulator] = {}
    rule_prefilter_skips: Counter[str] = Counter()
    platform_findings = 0
    if not discovery_complete:
        limits_reached.add("discovery-budget")
    rtl_sources: list[SourceFile] = []

    if firmware_image:
        firmware_size = requested.stat().st_size
        if firmware_size > max_firmware_bytes:
            firmware_input_rejected = True
        else:
            try:
                image_hash = _sha256_file(requested, max_bytes=max_firmware_bytes)
            except ValueError:
                firmware_input_rejected = True
            else:
                manifest.update(f"{requested.name}\0{image_hash}\n".encode("utf-8"))
        if firmware_input_rejected:
            skipped["firmware_image_too_large"] += 1
            limits_reached.add("firmware-image-bytes")
            manifest.update(f"{requested.name}\0skip:firmware_image_too_large\n".encode("utf-8"))

    rule_executor = IsolatedRuleExecutor(rule_timeout_seconds)
    if event_tracker is not None:
        event_tracker.start_stage("native-rules", "Native security rules")
    try:
        for index, path in enumerate(candidates):
            remaining_files = len(candidates) - index
            if time.monotonic() >= scan_deadline:
                skipped["scan_time_limit"] += remaining_files
                rule_pack_skipped_selected_input = rule_pack_skipped_selected_input or any(
                    rule_pack_selects_candidate(candidate) for candidate in candidates[index:]
                )
                limits_reached.add("scan-time")
                _manifest_skipped_paths(manifest, candidates[index:], base, "scan_time_limit")
                break
            remaining_total_bytes = max_source_bytes - files_scanned_bytes
            try:
                file_size = path.stat().st_size
            except OSError:
                file_size = None
            display_path = _display_path(path, base)
            if file_size is not None and file_size > max_file_bytes:
                skipped["too_large"] += 1
                rule_pack_skipped_selected_input = (
                    rule_pack_skipped_selected_input or rule_pack_selects_candidate(path)
                )
                manifest.update(f"{display_path}\0skip:too_large\n".encode("utf-8"))
                continue
            if file_size is not None and file_size > remaining_total_bytes:
                skipped["total_source_bytes_limit"] += remaining_files
                rule_pack_skipped_selected_input = rule_pack_skipped_selected_input or any(
                    rule_pack_selects_candidate(candidate) for candidate in candidates[index:]
                )
                limits_reached.add("total-source-bytes")
                _manifest_skipped_paths(
                    manifest, candidates[index:], base, "total_source_bytes_limit"
                )
                break
            if remaining_total_bytes <= 0:
                skipped["total_source_bytes_limit"] += remaining_files
                rule_pack_skipped_selected_input = rule_pack_skipped_selected_input or any(
                    rule_pack_selects_candidate(candidate) for candidate in candidates[index:]
                )
                limits_reached.add("total-source-bytes")
                _manifest_skipped_paths(
                    manifest, candidates[index:], base, "total_source_bytes_limit"
                )
                break
            source, reason, bytes_read = _load_source(
                path,
                base,
                min(max_file_bytes, remaining_total_bytes),
            )
            files_scanned_bytes += bytes_read
            if files_scanned_bytes > max_source_bytes:
                skipped["total_source_bytes_limit"] += remaining_files
                rule_pack_skipped_selected_input = rule_pack_skipped_selected_input or any(
                    rule_pack_selects_candidate(candidate) for candidate in candidates[index:]
                )
                limits_reached.add("total-source-bytes")
                _manifest_skipped_paths(
                    manifest, candidates[index:], base, "total_source_bytes_limit"
                )
                break
            if source is None:
                skipped[reason or "read_error"] += 1
                rule_pack_skipped_selected_input = (
                    rule_pack_skipped_selected_input or rule_pack_selects_candidate(path)
                )
                manifest.update(f"{display_path}\0skip:{reason}\n".encode("utf-8"))
                continue
            if source.encoding != "utf-8":
                encoding_fallback_count += 1
                if len(encoding_fallback_files) < 100:
                    encoding_fallback_files.append(source.path)
            files_scanned += 1
            manifest.update(f"{source.path}\0{source.sha256}\n".encode("utf-8"))
            replaces_project_esp_config = (
                profile == "esp-idf"
                and build_dir is not None
                and bool(generated_config_sources)
                and is_kconfig_input_path(source.path)
            )
            if rule_pack_engine is not None and not replaces_project_esp_config:
                pack_result = rule_pack_engine.evaluate_source(source)
                rule_pack_facts.extend(pack_result.facts)
                rule_pack_findings.extend(pack_result.findings)
                rule_pack_fact_rules_evaluated += pack_result.evaluated_fact_rules
                rule_pack_composites_evaluated += pack_result.evaluated_composites
            if Path(source.path).suffix.casefold() in RTL_SUFFIXES | {".ys"}:
                rtl_sources.append(source)
            generated_esp_config_selected = profile == "esp-idf" and bool(generated_config_sources)
            source_rules_list = []
            parser_selected_rules: set[str] = set()
            for rule in enabled_rules:
                if (
                    generated_esp_config_selected
                    and rule.id in _KCONFIG_RULE_IDS
                    and is_kconfig_input_path(source.path)
                ):
                    rule_prefilter_skips[rule.id] += 1
                    continue
                if not rule.may_scan(source):
                    rule_prefilter_skips[rule.id] += 1
                    continue
                if rule.parser_name and rule.may_parse(source):
                    parser_selected_rules.add(rule.id)
                    parse_selected_files[rule.id] += 1
                    parse_coverage_accumulators.setdefault(
                        rule.id, ParseCoverageAccumulator(rule.parser_name)
                    )
                if rule.id in disabled_after_error:
                    continue
                source_rules_list.append(rule)
            source_rules = tuple(source_rules_list)
            execution = rule_executor.execute(
                source,
                tuple(rule.id for rule in source_rules),
                scan_deadline=scan_deadline,
            )
            findings.extend(execution.findings)
            rule_finding_counts.update(finding.rule_id for finding in execution.findings)
            rule_runs.update(execution.completed_rule_ids)
            rule_input_errors.update(execution.input_errors)
            for rule_id, parse_result in execution.parse_results.items():
                accumulator = parse_coverage_accumulators.get(rule_id)
                if accumulator is None:
                    candidate_rule = next(
                        (item for item in source_rules if item.id == rule_id), None
                    )
                    if candidate_rule is None or candidate_rule.parser_name is None:
                        rule_errors.setdefault(
                            rule_id,
                            "rule worker returned parse coverage for an unregistered parser",
                        )
                        disabled_after_error.add(rule_id)
                        continue
                    accumulator = ParseCoverageAccumulator(candidate_rule.parser_name)
                    parse_coverage_accumulators[rule_id] = accumulator
                if parse_result.parser != accumulator.parser:
                    rule_errors.setdefault(
                        rule_id, "rule worker returned a result for an unexpected parser"
                    )
                    accumulator.record_failure(source.path)
                    disabled_after_error.add(rule_id)
                    continue
                accumulator.record(parse_result)
                if parse_result.status in {"partial", "unparseable", "unsupported"}:
                    rule_incomplete.setdefault(
                        rule_id,
                        "One or more selected inputs were not fully parsed.",
                    )
            for rule_id, detail in execution.timed_out.items():
                rule_timeouts.setdefault(rule_id, detail)
                disabled_after_error.add(rule_id)
            for rule_id, detail in execution.failed.items():
                rule_errors.setdefault(rule_id, detail)
                if rule_id in parser_selected_rules and rule_id not in execution.parse_results:
                    accumulator = parse_coverage_accumulators.get(rule_id)
                    if accumulator is not None:
                        accumulator.record_failure(source.path)
                disabled_after_error.add(rule_id)
            if execution.scan_deadline_reached:
                limits_reached.add("scan-time")
                for rule_id in execution.unfinished_rule_ids:
                    rule_incomplete.setdefault(
                        rule_id, "Not completed before the scan-wide time limit."
                    )
                if index + 1 < len(candidates):
                    continue

        if build_dir is not None and event_tracker is not None:
            event_tracker.start_stage("build-context", "Build context rules")
        if build_dir is not None and time.monotonic() < scan_deadline:
            platform_rule_ids = {"FUSE006", "FUSE007"} if profile == "esp-idf" else set()
            enabled_platform_rules = tuple(
                rule
                for rule in enabled_rules
                if rule.id in platform_rule_ids and rule.id not in disabled_after_error
            )
            for index, source in enumerate(generated_config_sources):
                if time.monotonic() >= scan_deadline:
                    limits_reached.add("scan-time")
                    rule_pack_context_incomplete = bool(
                        rule_pack_engine
                        and any(
                            rule_pack_selects_path(pending.path)
                            for pending in generated_config_sources[index:]
                        )
                    )
                    for rule in enabled_platform_rules:
                        if rule.id in disabled_after_error:
                            continue
                        rule_incomplete.setdefault(
                            rule.id, "Not completed before the scan-wide time limit."
                        )
                    break
                manifest.update(f"build-context:{source.path}\0{source.sha256}\n".encode("utf-8"))
                if rule_pack_engine is not None:
                    pack_result = rule_pack_engine.evaluate_source(source)
                    rule_pack_facts.extend(pack_result.facts)
                    rule_pack_findings.extend(pack_result.findings)
                    rule_pack_fact_rules_evaluated += pack_result.evaluated_fact_rules
                    rule_pack_composites_evaluated += pack_result.evaluated_composites
                active_platform_rules = tuple(
                    rule for rule in enabled_platform_rules if rule.id not in disabled_after_error
                )
                execution = rule_executor.execute(
                    source,
                    tuple(rule.id for rule in active_platform_rules),
                    scan_deadline=scan_deadline,
                )
                findings.extend(
                    replace(
                        finding,
                        applicability="candidate",
                        validation_method="generated-config",
                    )
                    for finding in execution.findings
                )
                platform_findings += len(execution.findings)
                rule_finding_counts.update(finding.rule_id for finding in execution.findings)
                rule_runs.update(execution.completed_rule_ids)
                rule_input_errors.update(execution.input_errors)
                for rule_id, detail in execution.timed_out.items():
                    rule_timeouts.setdefault(rule_id, detail)
                    disabled_after_error.add(rule_id)
                for rule_id, detail in execution.failed.items():
                    rule_errors.setdefault(rule_id, detail)
                    disabled_after_error.add(rule_id)
                if execution.scan_deadline_reached:
                    limits_reached.add("scan-time")
                    rule_pack_context_incomplete = bool(
                        rule_pack_engine
                        and any(
                            rule_pack_selects_path(pending.path)
                            for pending in generated_config_sources[index + 1 :]
                        )
                    )
                    for rule_id in execution.unfinished_rule_ids:
                        rule_incomplete.setdefault(
                            rule_id, "Not completed before the scan-wide time limit."
                        )
                    break
        elif build_dir is not None:
            rule_pack_context_incomplete = bool(
                rule_pack_engine
                and any(rule_pack_selects_path(source.path) for source in generated_config_sources)
            )
            platform_rule_ids = {"FUSE006", "FUSE007"} if profile == "esp-idf" else set()
            for rule_id in platform_rule_ids:
                if rule_id in {rule.id for rule in enabled_rules}:
                    rule_incomplete.setdefault(
                        rule_id,
                        "Build-context rules were not reached before the scan-wide time limit.",
                    )
    finally:
        rule_executor.close()

    if rule_pack_engine is not None and rule_pack_engine.limited:
        limits_reached.add("rule-pack-budget")
    native_findings_count = len(findings)
    native_limits_reached = limits_reached - {"rule-pack-budget"}
    findings.extend(rule_pack_findings)
    for rule_id, count in rule_input_errors.items():
        rule_incomplete.setdefault(
            rule_id,
            f"{count} selected input(s) could not be parsed by this rule.",
        )
    if event_tracker is not None and rtl_sources:
        event_tracker.plan_stage("rtl-analysis", "RTL structural analysis", analyzer="rtl-static")
        event_tracker.start_stage("rtl-analysis", "RTL structural analysis", analyzer="rtl-static")
    try:
        rtl_analysis, rtl_findings, rtl_status = analyze_rtl(
            rtl_sources,
            hardware_items,
            requested if requested.is_dir() else requested.parent,
            deadline=scan_deadline,
            rtl_parser=rtl_parser,
        )
    except Exception:
        rtl_analysis = RTLAnalysis(
            status="partial",
            limitations=("FUSE RTL analyzer failed unexpectedly.",),
        )
        rtl_findings = ()
        rtl_status = AnalyzerStatus(
            name="rtl-security-analysis",
            status="failed",
            detail="FUSE RTL analyzer failed unexpectedly.",
        )
    if event_tracker is not None and rtl_status is not None:
        event_tracker.finish_from_analyzer(
            "rtl-analysis",
            "RTL structural analysis",
            rtl_status.status,
            detail=rtl_status.detail,
            analyzer=rtl_status.name,
        )
    findings.extend(rtl_findings)
    findings.extend(hardening_findings)
    findings.extend(workflow_findings)
    findings.extend(netlist_findings)
    findings.extend(hardware_bom_findings)
    for artifact in project_context.configuration_files:
        if artifact.sha256:
            manifest.update(
                f"project-context-artifact:{artifact.path}\0{artifact.sha256}\n".encode("utf-8")
            )

    findings.sort(
        key=lambda item: (
            item.file.casefold(),
            item.start_line if item.start_line is not None else 0,
            item.rule_id,
        )
    )
    native_partial = not firmware_image and bool(
        native_limits_reached or skipped or rule_timeouts or rule_incomplete or rule_errors
    )
    native_detail = (
        "Native scan hit one or more resource limits; review coverage details."
        if native_limits_reached
        else "One or more selected files were skipped; review coverage details."
        if skipped
        else "One or more isolated rules timed out or failed; review per-rule analyzer statuses."
        if rule_timeouts or rule_errors
        else "One or more rules could not analyze every selected input; review per-rule coverage."
        if rule_incomplete
        else "Native rules completed."
        if files_scanned and enabled_rules
        else "SBOM input is routed to inventory/advisory analyzers; native text rules were skipped."
        if sbom_input
        else "No selected text files or no enabled rules."
    )
    analyzer_status: tuple[AnalyzerStatus, ...] = (
        (
            AnalyzerStatus(
                name="sbom-input",
                status="skipped",
                detail="SBOM exceeds the 50 MiB input limit and was not parsed or hashed.",
            ),
        )
        if sbom_too_large
        else (
            AnalyzerStatus(
                name="fuse-native",
                status=(
                    "partial"
                    if native_partial
                    else "completed"
                    if files_scanned and enabled_rules
                    else "skipped"
                ),
                version=__version__,
                detail=native_detail,
                findings=native_findings_count,
            ),
        )
    )
    if firmware_input_rejected:
        analyzer_status = (
            *analyzer_status,
            AnalyzerStatus(
                name="firmware-input",
                status="failed",
                detail=(
                    f"Firmware image exceeds the configured {max_firmware_bytes}-byte limit; "
                    "the image was not hashed or passed to Binwalk."
                ),
            ),
        )
    if not sbom_too_large:
        rule_definition_by_id = {rule.id: rule for rule in enabled_rules}
        for rule_id, rule in rule_definition_by_id.items():
            rule_status: _AnalyzerStatusValue
            if rule_id in rule_errors:
                rule_status = "failed"
                detail = rule_errors[rule_id]
            elif rule_id in rule_timeouts:
                rule_status = "partial"
                detail = rule_timeouts[rule_id]
            elif rule_id in rule_incomplete:
                rule_status = "partial"
                detail = rule_incomplete[rule_id]
            elif rule_runs[rule_id]:
                rule_status = "partial" if native_limits_reached or skipped else "completed"
                detail = f"Evaluated {rule_runs[rule_id]} selected input(s)."
                if rule_prefilter_skips[rule_id]:
                    detail += (
                        f" The conservative prefilter excluded {rule_prefilter_skips[rule_id]} "
                        "inputs without the rule's required markers."
                    )
                if rule_status == "partial":
                    detail += " Other selected inputs were skipped or limited."
            else:
                rule_status = "skipped"
                detail = (
                    "No selected input matched this rule's supported input scope."
                    if rule_prefilter_skips[rule_id]
                    else "No selected input was passed to this rule."
                )
            parse_coverage = None
            if rule.parser_name and rule_id in parse_coverage_accumulators:
                parse_coverage = parse_coverage_accumulators[rule_id].build(
                    parse_selected_files[rule_id]
                )
                if rule_status != "failed" and (
                    parse_coverage.partially_parsed_files
                    or parse_coverage.unparseable_files
                    or parse_coverage.unsupported_files
                    or parse_coverage.failed_files
                    or parse_coverage.not_processed_files
                ):
                    rule_status = "partial"
                    parse_counts = (
                        f"full={parse_coverage.fully_parsed_files}, "
                        f"partial={parse_coverage.partially_parsed_files}, "
                        f"unparseable={parse_coverage.unparseable_files}, "
                        f"unsupported={parse_coverage.unsupported_files}, "
                        f"failed={parse_coverage.failed_files}, "
                        f"not_processed={parse_coverage.not_processed_files}"
                    )
                    if parse_coverage.unparseable_files:
                        detail = (
                            f"{parse_coverage.unparseable_files} selected input(s) could not be parsed. "
                            f"Parser coverage: {parse_counts}."
                        )
                    elif "not fully parsed" not in detail:
                        detail += f" Parser coverage is incomplete: {parse_counts}."
            analyzer_status = (
                *analyzer_status,
                AnalyzerStatus(
                    name=f"native-rule:{rule_id}",
                    status=rule_status,
                    version=rule.version,
                    detail=detail,
                    findings=rule_finding_counts[rule_id],
                    parse_coverage=parse_coverage,
                ),
            )
    if rule_pack_engine is not None:
        pack_evaluations = rule_pack_fact_rules_evaluated + rule_pack_composites_evaluated
        rule_pack_partial = bool(
            rule_pack_engine.limited
            or not discovery_complete
            or rule_pack_skipped_selected_input
            or rule_pack_context_incomplete
        )
        rule_pack_status: _AnalyzerStatusValue = (
            "partial" if rule_pack_partial else "completed" if pack_evaluations else "skipped"
        )
        rule_pack_detail = (
            f"Evaluated {rule_pack_fact_rules_evaluated} fact-rule/file selection(s) and "
            f"{rule_pack_composites_evaluated} composite(s); recorded {len(rule_pack_facts)} "
            f"fact(s) and {len(rule_pack_findings)} finding(s)."
        )
        if rule_pack_engine.limitations:
            rule_pack_detail += " " + " ".join(rule_pack_engine.limitations)
        if rule_pack_context_incomplete:
            rule_pack_detail += (
                " Build-context inputs may match selected pack rules, but path selection or "
                "evaluation was incomplete."
            )
        elif not rule_pack_engine.limitations and rule_pack_status == "partial":
            rule_pack_detail += " Discovery or selected source-file processing was incomplete."
        elif rule_pack_status == "skipped":
            rule_pack_detail += " No selected file matched the supported path scope, or all pack rules were disabled."
        pack_configuration = "\n".join(
            f"{pack.pack_id}\0{pack.pack_version}\0{pack.sha256}\0{pack.source_kind}"
            for pack in loaded_rule_packs
        ).encode("utf-8")
        analyzer_status = (
            *analyzer_status,
            AnalyzerStatus(
                name="fuse-rule-packs",
                status=rule_pack_status,
                version="1.0.0",
                detail=rule_pack_detail,
                findings=len(rule_pack_findings),
                configuration_sha256=hashlib.sha256(pack_configuration).hexdigest(),
            ),
        )
    if dependency_status is not None:
        analyzer_status = (*analyzer_status, dependency_status)
    if hardening_status is not None:
        analyzer_status = (*analyzer_status, hardening_status)
    analyzer_status = (
        *analyzer_status,
        AnalyzerStatus(
            name="firmware-candidate-inventory",
            status="partial" if firmware_candidates.status == "partial" else "completed",
            detail=(
                f"Recorded {firmware_candidates.candidate_count} filename and size candidate(s); no image contents were read or verified."
                if firmware_candidates.status != "partial"
                else "; ".join(firmware_candidates.limitations)
            ),
        ),
    )
    if github_actions.status != "not-detected":
        analyzer_status = (
            *analyzer_status,
            AnalyzerStatus(
                name="github-actions-static",
                status="partial" if github_actions.status == "partial" else "completed",
                detail=(
                    "Checked explicit write-all permissions, non-SHA action references, the privileged pull_request_target checkout pattern, and direct interpolation of selected untrusted event fields in step run scripts; no workflow code was executed."
                    if github_actions.status == "completed"
                    else "; ".join(github_actions.limitations)
                ),
                findings=github_actions.finding_count,
            ),
        )
    if netlist_inventory.status != "not-detected":
        analyzer_status = (
            *analyzer_status,
            AnalyzerStatus(
                name="kicad-netlist-static",
                status=(
                    "failed"
                    if netlist_failed
                    else "completed"
                    if netlist_inventory.status == "parsed"
                    else "partial"
                ),
                detail=(
                    "FUSE netlist analyzer failed unexpectedly."
                    if netlist_failed
                    else f"Inspected {netlist_inventory.net_count} KiCad net(s) and recorded {len(netlist_inventory.debug_net_candidates)} debug-net candidate(s)."
                    if netlist_inventory.status == "parsed"
                    else "; ".join(netlist_inventory.limitations)
                ),
                findings=len(netlist_findings),
                parse_coverage=netlist_inventory.parse_coverage,
            ),
        )
    if hardware_bom_inventory.status != "not-requested":
        analyzer_status = (
            *analyzer_status,
            AnalyzerStatus(
                name="hardware-bom-advisory-static",
                status=(
                    "completed"
                    if hardware_bom_inventory.status == "imported"
                    else "partial"
                    if hardware_bom_inventory.status == "partial"
                    else "failed"
                ),
                detail=(
                    f"Reviewed {hardware_bom_inventory.component_count} BOM component(s) against the packaged hardware advisory catalog; matches remain conditional on product and configuration evidence."
                    if hardware_bom_inventory.status in {"imported", "partial"}
                    else "; ".join(hardware_bom_inventory.limitations)
                ),
                findings=len(hardware_bom_findings),
            ),
        )
    if rtl_status is not None:
        analyzer_status = (*analyzer_status, rtl_status)
    if build_dir is not None:
        platform_rule_ids = {"FUSE006", "FUSE007"} if profile == "esp-idf" else set()
        platform_rules_incomplete = any(
            rule_id in rule_timeouts or rule_id in rule_incomplete or rule_id in rule_errors
            for rule_id in platform_rule_ids
        )
        platform_status: _AnalyzerStatusValue = (
            "completed"
            if generated_config_sources and not context_warnings and not platform_rules_incomplete
            else "partial"
        )
        analyzer_status = (
            *analyzer_status,
            AnalyzerStatus(
                name="platform-build-context",
                status=platform_status,
                detail=(
                    f"Inspected the selected {profile} build context without invoking its build system."
                    if platform_status == "completed"
                    else "; ".join(context_warnings)
                    or f"No recognized generated configuration was found in {project_context.build_dir}."
                ),
                findings=platform_findings,
            ),
        )
    target_kind = (
        "firmware-image"
        if firmware_image
        else "sbom"
        if sbom_input
        else "directory"
        if requested.is_dir()
        else "source-file"
        if profile_info.supports(requested)
        else "unsupported-file"
    )
    result = ScanResult(
        target=shareable_target,
        target_kind=target_kind,
        profile=profile_info.name,
        started_at=started_at,
        completed_at=_timestamp(),
        input_manifest_sha256=manifest.hexdigest(),
        files_discovered=files_discovered,
        files_selected=len(candidates),
        files_filtered=files_discovered - len(candidates),
        files_scanned=files_scanned,
        files_skipped_by_reason=dict(sorted(skipped.items())),
        rules_available=available,
        rules_enabled=(*tuple(rule.id for rule in enabled_rules), *enabled_external_rule_ids),
        analyzers=analyzer_status,
        findings=tuple(findings),
        unsupported_file_types=unsupported_file_types,
        hardware_inventory=HardwareInventory(
            scope="directory" if requested.is_dir() else "single-file",
            artifacts=tuple(hardware_items),
            complete=discovery_complete,
            rtl_analysis=rtl_analysis,
        ),
        project_context=project_context,
        platformio_inventory=platformio_inventory,
        firmware_candidates=firmware_candidates,
        netlist_inventory=netlist_inventory,
        github_actions=github_actions,
        compilation_database=compilation_database,
        hardware_bom=hardware_bom_inventory,
        source_bytes_read=files_scanned_bytes,
        discovery_complete=discovery_complete,
        limits_reached=tuple(sorted(limits_reached)),
        encoding_fallback_count=encoding_fallback_count,
        encoding_fallback_files=tuple(encoding_fallback_files),
        target_label=shareable_target,
        project_identity=project_identity,
        rule_packs=tuple(pack.provenance for pack in loaded_rule_packs),
        facts=tuple(
            sorted(
                rule_pack_facts,
                key=lambda fact: (fact.file.casefold(), fact.line, fact.fact_type, fact.id),
            )
        ),
    )
    if event_tracker is not None:
        native_status = next(
            (item for item in result.analyzers if item.name == "fuse-native"),
            None,
        )
        if native_status is None:
            event_tracker.finish_stage(
                "native-rules",
                StageStatus.SKIPPED,
                reason="The source rules were not applicable to this input.",
            )
        else:
            event_tracker.finish_from_analyzer(
                "native-rules",
                "Native security rules",
                native_status.status,
                detail=native_status.detail,
                analyzer=native_status.name,
            )
        if build_dir is not None:
            build_status = next(
                (item for item in result.analyzers if item.name == "platform-build-context"),
                None,
            )
            if build_status is not None:
                event_tracker.finish_from_analyzer(
                    "build-context",
                    "Build context rules",
                    build_status.status,
                    detail=build_status.detail,
                    analyzer=build_status.name,
                )
    return result
