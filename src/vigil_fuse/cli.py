from __future__ import annotations

import argparse
from contextlib import nullcontext
from dataclasses import asdict, replace
import hashlib
import importlib.metadata as importlib_metadata
import importlib.util
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Literal,
    Mapping,
    NotRequired,
    TextIO,
    TypedDict,
    cast,
)

from . import __version__
from . import user_state
from .attribution import citation_cff_text, scan_provenance_json
from .branding import ORGANIZATION, PRODUCT_FULL_NAME, PRODUCT_NAME
from .applicability import analyze_report, write_report as write_applicability_report
from .analyzer_sandbox import AnalyzerSandbox, parse_image_assignments
from .analyzer_runtime import (
    analyzer_execution_detail,
    analyzer_sandbox_context,
    inspect_tool_version,
    process_heartbeat_callback,
    resolve_analyzer_executable,
    resolve_host_executable,
)
from .docker_readiness import inspect_docker_readiness
from .analyzers import (
    AdapterResult,
    analyze_ghidra,
    generate_sbom,
    identify_firmware,
    inspect_ghidra,
    scan_git_history,
    scan_vulnerabilities,
)
from .software_semgrep import run_semgrep
from .software_codeql import run_codeql
from .software_iac import run_trivy_config
from .software_secrets import run_trivy_secrets
from .software_container_image import run_trivy_image
from .software_trivy_sca import run_trivy_sca
from .software_correlation import correlate_findings
from .dependency_analyzers import read_sbom_components
from .baseline import create_baseline, diff_baseline, suppress_finding, unsuppress_finding
from .build_context import inspect_compilation_database, inspect_platformio
from .config import ScanConfig, ScannerRuntimeConfig, load_config
from .scanner_contracts import (
    ExecutionAuthorization,
    TargetScope,
    execute_legacy_adapter,
    target_path_sha256,
)
from .crypto_cli import register_commands as register_crypto_commands
from .crypto_cli import run_command as run_crypto_command
from .component_graph import build_component_graph
from .analysis_router import plan_analysis
from .repo_dna import inspect_repository
from .ghidra_analyzer import (
    GHIDRA_DEFAULT_TIMEOUT_SECONDS,
    GHIDRA_MAXIMUM_INPUT_BYTES,
    GHIDRA_MAXIMUM_TIMEOUT_SECONDS,
    GHIDRA_MINIMUM_TIMEOUT_SECONDS,
    GHIDRA_SUPPORTED_VERSION,
    detect_binary_input,
)
from .esp_idf_lock import lock_parser_available
from .frontier_cli import (
    frontier_hints,
    register_commands as register_frontier_commands,
    run_command as run_frontier_command,
)
from .hardware_bom import hardware_bom_document
from .sparta_mapping import sparta_mapping_document
from .model import AnalysisArtifact, AnalyzerStatus, ScanResult
from .parse_resilience import ParseCoverage, ParseDiagnostic
from .scan_events import CompositeScanEventSink, ScanEventSink, ScanEventTracker, StageStatus
from .path_safety import (
    assert_no_path_aliases,
    ensure_safe_directory,
    safe_write_bytes,
    safe_write_text,
)
from .platform_context import detect_project_frameworks, resolve_build_dir
from .project_identity import inspect_project_identity
from .policy import (
    evaluate_policies,
    inspect_opa,
    policy_results_json,
    resolve_policy_files,
)
from .product_context import import_vex, inspect_provenance, validate_package_purl
from .profiles import PROFILES, get_profile
from .producer_federation import (
    PRODUCERS,
    PRODUCER_PROFILES,
    SCHEMA_VERSION as PRODUCER_SCHEMA_VERSION,
    ExecutionMode,
    NetworkMode,
    ProducerRoute,
    finalize_producer_routes,
    producer_runs_from_analyzers,
    route_profile,
)
from .active_validation import (
    MAX_AUTHORIZATION_BYTES,
    MAX_SOURCE_REPORT_BYTES,
    active_validation_plan,
    create_authorization_document,
    decode_authorization_document,
    execute_active_validation,
    parse_authorization_document,
    source_finding_binding,
)
from .evidence_graph import decode_json as decode_evidence_json
from .evidence_graph import graph_from_report, import_active_validation
from .reporting import to_json, to_text
from .reasoning.cli import add_commands, doctor_status, doctor_text, enrich_scan, run_command
from .report_pdf import write_pdf_report
from .rtl_analysis import inspect_rtl_backend
from .rule_execution import (
    DEFAULT_RULE_TIMEOUT_SECONDS,
    MAX_RULE_TIMEOUT_SECONDS,
    MIN_RULE_TIMEOUT_SECONDS,
    validate_rule_timeout,
)
from .sarif import to_sarif
from .scanner import (
    DiscoveryPreview,
    preview_discovery,
    scan,
)
from .setup.manager import (
    ToolCheck,
    inspect_environment,
    load_manifest,
    normalize_platform,
    powershell_executable,
    setup_plan,
    setup_tools,
)
from .setup.tool_paths import managed_tool_directory
from .support import CapabilitySummary, capability_for_plan, support_matrix
from .input_types import MAX_SBOM_DETECTION_BYTES, is_sbom_candidate, is_sbom_file
from .text_safety import safe_terminal_text
from .limits import (
    MAX_CONFIGURABLE_DISCOVERED_DIRECTORIES,
    MAX_CONFIGURABLE_DISCOVERED_PATHS,
    MAX_CONFIGURABLE_FIRMWARE_BYTES,
    MAX_CONFIGURABLE_SCAN_SECONDS,
    MAX_CONFIGURABLE_SOURCE_BYTES,
)
from .terminal import show_banner, show_first_run_welcome
from .target_labels import report_target_label
from .zephyr_hardening import resolve_hardening_report_path

if TYPE_CHECKING:
    from .clang_analyzer import SemanticResult

_SEVERITY_ORDER = {"unknown": -1, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_PlanStageStatus = Literal[
    "planned", "skipped", "unavailable", "incompatible", "unsupported", "partial"
]


class _FrameworkHint(TypedDict):
    name: str
    evidence: list[str]


class _PlanStage(TypedDict):
    name: str
    requested: bool
    status: _PlanStageStatus
    reason: str


class _ScanPlan(TypedDict):
    target: str
    target_kind: str
    profile: str
    project_identity: dict[str, object]
    analyzer_execution: str
    selected_build_dir: str | None
    selected_zephyr_hardening_report: str | None
    detected_frameworks: list[_FrameworkHint]
    framework_hints_are_advisory: bool
    frontier_hints: list[_FrameworkHint]
    frontier_hints_note: str
    build_context: dict[str, object]
    discovery_preview: DiscoveryPreview | None
    support: CapabilitySummary
    stages: list[_PlanStage]
    reports_directory: str | None
    report_file: str | None
    network: str
    resource_limits: dict[str, int | float]
    executed: bool
    producer_federation: dict[str, object] | None


class _ProducerReadinessStages(TypedDict):
    binary: str
    version_probe: str
    adapter: str
    adapter_validation: str
    live_validation: str
    package: NotRequired[str]


class _ProducerReadinessRow(TypedDict):
    producer_id: str
    display_name: str
    availability: str
    integration: str
    readiness_stages: _ProducerReadinessStages
    summary_status: str
    version: str | None
    executable: str | None
    capabilities: list[str]
    capability_execution_modes: dict[str, list[str]]
    sandbox_requirements: dict[str, str]
    sandbox_requirement: str
    detail: str


def _safe_print(
    *values: object,
    sep: str = " ",
    end: str = "\n",
    file: TextIO | None = None,
    flush: bool = False,
) -> None:
    rendered = sep.join(safe_terminal_text(str(value)) for value in values)
    print(rendered, end=end, file=file, flush=flush)


def _assert_active_validation_paths_distinct(
    source_report: Path,
    authorization: Path,
    artifact_output: Path,
    graph_output: Path,
) -> None:
    paths = (source_report, authorization, artifact_output, graph_output)
    identities = [os.path.normcase(str(path.expanduser().resolve(strict=False))) for path in paths]
    if len(set(identities)) != len(identities):
        raise ValueError(
            "Source report, authorization, active artifact, and graph paths must be distinct"
        )


def _optional_analyzer_available(
    name: str,
    sandbox: AnalyzerSandbox | None,
    *,
    target: Path | None = None,
) -> bool:
    if sandbox is None:
        return resolve_analyzer_executable(name, target=target) is not None
    image = sandbox.image_for(name)
    if sandbox.runtime is None or image is None:
        return False
    try:
        inspected = subprocess.run(
            [sandbox.runtime, "image", "inspect", "--format", "{{.Id}}", image],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return inspected.returncode == 0


def _producer_routes(
    *,
    profile: str,
    target_kind: str,
    analyzer_sandbox: AnalyzerSandbox | None,
    ghidra_install_dir: Path | None,
    semgrep_config: Path | None,
    codeql_database: Path | None,
    container_image: str | None,
    git_history: bool,
    trivy_cache_dir: Path | None = None,
    target: Path | None = None,
) -> tuple[ProducerRoute, ...]:
    available: dict[str, bool] = {}
    for producer_id in PRODUCERS:
        if producer_id in {"joern", "emba"}:
            available[producer_id] = False
        elif producer_id == "ghidra":
            available[producer_id] = (
                inspect_ghidra(ghidra_install_dir, target=target).status == "available"
            )
        elif producer_id == "lief":
            available[producer_id] = importlib.util.find_spec("lief") is not None
        elif producer_id == "codeql":
            available[producer_id] = codeql_database is not None and _optional_analyzer_available(
                producer_id, analyzer_sandbox, target=target
            )
        else:
            available[producer_id] = _optional_analyzer_available(
                producer_id, analyzer_sandbox, target=target
            )

    execution_mode: Literal["host", "docker"] = "docker" if analyzer_sandbox is not None else "host"
    trivy_cache_available = False
    if trivy_cache_dir is not None:
        try:
            assert_no_path_aliases(trivy_cache_dir)
            trivy_cache_available = trivy_cache_dir.is_dir()
        except (OSError, RuntimeError, ValueError):
            trivy_cache_available = False
    return route_profile(
        profile,
        target_kind=target_kind,
        available=available,
        capability_available={
            ("trivy", "dependency.inventory"): trivy_cache_available,
            ("trivy", "dependency.advisory"): trivy_cache_available,
        },
        execution_mode=execution_mode,
        authorized=True,
        local_semgrep_rules=semgrep_config is not None,
        local_container_image=container_image is not None,
        include_history=git_history,
        allow_high_cost=False,
    )


def _producer_route_plan(
    *,
    profile: str,
    target_kind: str,
    analyzer_sandbox: AnalyzerSandbox | None,
    ghidra_install_dir: Path | None,
    semgrep_config: Path | None,
    codeql_database: Path | None,
    container_image: str | None,
    git_history: bool,
    trivy_cache_dir: Path | None = None,
    target: Path | None = None,
) -> dict[str, object]:
    routes = _producer_routes(
        profile=profile,
        target_kind=target_kind,
        analyzer_sandbox=analyzer_sandbox,
        ghidra_install_dir=ghidra_install_dir,
        semgrep_config=semgrep_config,
        codeql_database=codeql_database,
        container_image=container_image,
        git_history=git_history,
        trivy_cache_dir=trivy_cache_dir,
        target=target,
    )
    return {
        "schema_version": PRODUCER_SCHEMA_VERSION,
        "profile": profile,
        "plan_only": True,
        "routes": [route.to_dict() for route in routes],
        "runs": [],
    }


def _producer_execution_requests(
    routes: tuple[ProducerRoute, ...], *, target: Path | None = None
) -> dict[str, bool]:
    """Map selected federation capabilities onto existing optional adapter switches."""
    requests = {
        "sbom": False,
        "vulnerabilities": False,
        "trivy_sca_inventory": False,
        "trivy_sca_advisory": False,
        "firmware": False,
        "ghidra": False,
        "git_history": False,
        "iac": False,
        "trivy_secrets": False,
        "codeql": False,
    }
    route_options = {
        ("dependency.inventory", "trivy"): "trivy_sca_inventory",
        ("dependency.inventory", "syft"): "sbom",
        ("dependency.advisory", "trivy"): "trivy_sca_advisory",
        ("dependency.advisory", "osv-scanner"): "vulnerabilities",
        ("firmware.signature", "binwalk"): "firmware",
        ("binary.callgraph", "ghidra"): "ghidra",
        ("secret.git-history", "gitleaks"): "git_history",
        ("iac.configuration", "trivy"): "iac",
        ("secret.current-tree", "trivy"): "trivy_secrets",
        ("source.semantic-flow", "codeql"): "codeql",
    }
    for route in routes:
        if route.status != "selected" or route.producer_id is None:
            continue
        option = route_options.get((route.capability_id, route.producer_id))
        if option is not None:
            requests[option] = True
    return requests


def _producer_readiness(
    checks: tuple[ToolCheck, ...], ghidra: object
) -> list[_ProducerReadinessRow]:
    managed_checks = {check.id: check for check in checks}
    ghidra_status = getattr(ghidra, "status", "unavailable")
    ghidra_version = getattr(ghidra, "version", None)
    ghidra_launcher = getattr(ghidra, "launcher", None)
    ghidra_detail = getattr(ghidra, "detail", "Ghidra readiness was not established.")
    rows: list[_ProducerReadinessRow] = []

    for producer_id, definition in PRODUCERS.items():
        version: str | None = None
        executable: str | None = None
        detail = ""
        if producer_id in managed_checks:
            check = managed_checks[producer_id]
            executable = check.executable
            version = check.version
            detail = check.detail
            availability = (
                "available"
                if check.status == "AVAILABLE"
                else "unsupported"
                if check.status in {"UNSUPPORTED", "WRONG_VERSION"}
                else "broken"
                if check.status == "BROKEN"
                else "version-unverified"
                if executable is not None
                else "unavailable"
            )
        elif producer_id == "ghidra":
            executable = str(ghidra_launcher) if ghidra_launcher is not None else None
            version = ghidra_version if isinstance(ghidra_version, str) else None
            detail = str(ghidra_detail)
            availability = (
                "available"
                if ghidra_status == "available" and version
                else "unsupported"
                if ghidra_status == "incompatible"
                else "version-unverified"
                if executable is not None
                else "unavailable"
            )
        elif producer_id == "lief":
            executable = "python package" if importlib.util.find_spec("lief") is not None else None
            if executable is not None:
                try:
                    version = importlib_metadata.version("lief")
                except importlib_metadata.PackageNotFoundError:
                    version = None
            availability = (
                "available"
                if version
                else "version-unverified"
                if executable is not None
                else "unavailable"
            )
            detail = "LIEF is imported as an optional Python package."
        else:
            executable = resolve_analyzer_executable(producer_id)
            version = inspect_tool_version(executable) if executable is not None else None
            availability = (
                "available"
                if version
                else "version-unverified"
                if executable is not None
                else "unavailable"
            )
            if producer_id == "joern":
                detail = (
                    "FUSE supports normalized import only; a live Joern runner is not implemented."
                )
            elif producer_id == "emba":
                detail = "FUSE has no managed EMBA runner; deep firmware integration is planned."
            elif executable is not None and version is None:
                detail = (
                    "Executable was found, but the bounded version probe did not confirm a version."
                )
            elif version:
                detail = (
                    "A bounded version probe completed; version compatibility policy is not pinned."
                )

        if not detail and not availability == "available":
            detail = "No usable producer executable or package was found."
        integration = (
            "active"
            if definition.active_capabilities
            else "import-only"
            if definition.import_capabilities
            else "planned"
        )
        capabilities = list(
            dict.fromkeys(
                (
                    *definition.active_capabilities,
                    *definition.import_capabilities,
                    *definition.planned_capabilities,
                )
            )
        )
        binary_present = executable is not None and executable != "python package"
        package_present = executable == "python package"
        version_probe = (
            "VERSION_PROBED"
            if version
            else "VERSION_PROBE_FAILED"
            if binary_present or package_present
            else "NOT_PROBED"
        )
        adapter_status = "ADAPTER_AVAILABLE" if integration != "planned" else "BLOCKED"
        adapter_validation = (
            "ADAPTER_VALIDATED" if adapter_status == "ADAPTER_AVAILABLE" else "NOT_VALIDATED"
        )
        live_validation = "LIVE_VALIDATION_PENDING" if integration == "active" else "BLOCKED"
        readiness_stages: _ProducerReadinessStages = {
            "binary": "BINARY_PRESENT" if binary_present else "NOT_FOUND",
            "version_probe": version_probe,
            "adapter": adapter_status,
            "adapter_validation": adapter_validation,
            "live_validation": live_validation,
        }
        if package_present:
            readiness_stages["package"] = "PACKAGE_PRESENT"
        elif producer_id == "lief":
            readiness_stages["package"] = "NOT_FOUND"

        if integration == "planned" or availability in {"unsupported", "broken"}:
            summary_status = "BLOCKED"
        elif integration == "import-only":
            summary_status = "ADAPTER_VALIDATED"
        elif not binary_present and not package_present:
            summary_status = "BLOCKED"
        elif version_probe != "VERSION_PROBED":
            summary_status = "PACKAGE_PRESENT" if package_present else "BINARY_PRESENT"
        elif adapter_validation == "ADAPTER_VALIDATED":
            summary_status = "ADAPTER_VALIDATED"
        else:
            summary_status = "ADAPTER_AVAILABLE"

        capability_execution_modes: dict[str, list[str]] = {
            capability: [
                str(mode)
                for mode in dict(definition.capability_modes).get(
                    capability, definition.execution_modes
                )
            ]
            for capability in capabilities
        }
        sandbox_requirements = {
            capability: (
                "Docker required"
                if modes == ["docker"]
                else "Host only; not an OS sandbox"
                if modes == ["host"]
                else "FUSE import only; no analyzer sandbox"
                if modes == ["import"]
                else "Native adapter; no external sandbox"
                if modes == ["native"]
                else "Host or Docker; Docker is required for strict no-network scans"
                if producer_id == "semgrep" and set(modes) == {"host", "docker"}
                else "Host or Docker"
                if set(modes) == {"host", "docker"}
                else "See registered execution modes"
            )
            for capability, modes in capability_execution_modes.items()
        }
        unique_execution_modes = {
            mode for modes in capability_execution_modes.values() for mode in modes
        }
        sandbox_requirement = (
            "runner not implemented"
            if integration == "planned"
            else "FUSE import only"
            if integration == "import-only"
            else "host execution only; not an OS sandbox"
            if unique_execution_modes == {"host"}
            else "Docker required"
            if unique_execution_modes == {"docker"}
            else "host or Docker; use Docker when strict isolation is required"
            if unique_execution_modes == {"host", "docker"}
            else "varies by capability; see capability_execution_modes"
        )
        rows.append(
            {
                "producer_id": producer_id,
                "display_name": definition.display_name,
                "availability": availability,
                "integration": integration,
                "readiness_stages": readiness_stages,
                "summary_status": summary_status,
                "version": safe_terminal_text(version) if version else None,
                "executable": safe_terminal_text(executable) if executable else None,
                "capabilities": capabilities,
                "capability_execution_modes": capability_execution_modes,
                "sandbox_requirements": sandbox_requirements,
                "sandbox_requirement": sandbox_requirement,
                "detail": safe_terminal_text(detail),
            }
        )
    return rows


def _producer_tool_digests(
    sandbox: AnalyzerSandbox, analyzers: tuple[AnalyzerStatus, ...]
) -> dict[str, str]:
    image_names = {
        "semgrep": "semgrep",
        "syft": "syft",
        "osv-scanner": "osv-scanner",
        "binwalk": "binwalk",
        "gitleaks": "gitleaks",
        "trivy": "trivy",
    }
    observed_producers = {
        {
            "gitleaks-history": "gitleaks",
            "trivy-config": "trivy",
            "trivy-secrets": "trivy",
            "trivy-sca-inventory": "trivy",
            "trivy-sca-advisory": "trivy",
            "trivy-image": "trivy",
        }.get(analyzer.name, analyzer.name)
        for analyzer in analyzers
    }
    digests: dict[str, str] = {}
    for producer_id in sorted(observed_producers):
        image_name = image_names.get(producer_id)
        reference = sandbox.image_for(image_name) if image_name is not None else None
        if reference is None or "sha256:" not in reference:
            continue
        digest = reference.rsplit("sha256:", 1)[-1].casefold()
        if len(digest) == 64 and all(character in "0123456789abcdef" for character in digest):
            digests[producer_id] = digest
    return digests


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vigil-fuse",
        description=f"{PRODUCT_NAME}, the {PRODUCT_FULL_NAME}. A {ORGANIZATION} Project.",
    )
    parser.add_argument(
        "--version", action="version", version=f"{PRODUCT_NAME} {__version__}"
    )
    commands = parser.add_subparsers(dest="command")
    register_frontier_commands(commands)
    register_crypto_commands(commands)
    commands.add_parser(
        "welcome",
        help="show the FUSE first-run welcome again",
        description="Display the initial FUSE welcome message with getting started information.",
    )
    inspect_parser = commands.add_parser(
        "inspect",
        help="inspect repository characteristics",
        description=(
            "Analyze a repository to identify its type, build system, "
            "and supported analysis profiles without running a full scan."
        ),
    )
    inspect_parser.add_argument("target", type=Path)
    authorize_parser = commands.add_parser(
        "authorize-target",
        help="create a short-lived authorization for one exact HTTPS origin",
        description=(
            "Record an explicit operator authorization for non-exploitative TLS validation "
            "against one HTTPS origin. This does not verify ownership or contact the target."
        ),
    )
    authorize_parser.add_argument("target", help="exact HTTPS origin, without a path")
    authorize_parser.add_argument(
        "--approved-by", required=True, help="operator or team identifier"
    )
    authorize_parser.add_argument("--expires-at", help="authorization expiry in ISO-8601 format")
    authorize_parser.add_argument(
        "--output", type=Path, required=True, help="write the authorization JSON to this path"
    )
    authorize_parser.add_argument(
        "--confirm-authorization",
        action="store_true",
        required=True,
        help="confirm you are authorized to perform TLS checks against this exact origin",
    )
    validate_parser = commands.add_parser(
        "validate",
        help="plan or run explicitly authorized TLS endpoint validation",
        description=(
            "Create a separate active-validation artifact for an exact target and source finding. "
            "--plan is inert. Execution requires a matching short-lived authorization file and "
            "a locally available digest-pinned SSLyze image."
        ),
    )
    validate_parser.add_argument("report", type=Path, help="source FUSE findings.json report")
    validate_parser.add_argument("--finding", required=True, help="finding id or fingerprint")
    validate_parser.add_argument("--target", required=True, help="exact HTTPS origin to validate")
    validate_parser.add_argument(
        "--profile", choices=("safe-active",), default="safe-active", help="bounded active profile"
    )
    validate_parser.add_argument(
        "--image", required=True, help="official digest-pinned SSLyze image"
    )
    validate_parser.add_argument(
        "--authorization-file", type=Path, help="matching short-lived authorization JSON"
    )
    validate_parser.add_argument("--plan", action="store_true", help="show the inert plan only")
    validate_parser.add_argument(
        "--output",
        type=Path,
        default=Path(".fuse-results/active-validation.json"),
        help="active-validation artifact output path",
    )
    validate_parser.add_argument(
        "--graph-output", type=Path, help="evidence graph output path (defaults beside artifact)"
    )
    formal_parser = commands.add_parser(
        "formal-validate-rtl",
        help="run an opt-in bounded RTL property check with a selected formal backend",
        description=(
            "Run the documented one-bit RTL property with the FUSE custom SMT backend, "
            "SymbiYosys, both, or an evidence-driven automatic selection. Validation creates a "
            "separate sidecar and never changes findings."
        ),
    )
    formal_parser.add_argument("source", type=Path, help="one SystemVerilog source file")
    formal_parser.add_argument("--target", required=True, help="one-bit target signal")
    formal_parser.add_argument("--guard", required=True, help="required one-bit input guard")
    formal_parser.add_argument(
        "--module", dest="module_name", help="module name when source has several"
    )
    formal_parser.add_argument(
        "--bound",
        type=int,
        choices=range(1, 11),
        default=4,
        help="maximum transition count (1 through 10; default: 4)",
    )
    formal_parser.add_argument(
        "--solver",
        choices=("z3", "cvc5", "both"),
        default="both",
        help="local solver backend(s); both requires agreement",
    )
    formal_parser.add_argument(
        "--backend",
        choices=("custom-smt", "symbiyosys", "both", "auto"),
        default="custom-smt",
        help="formal engine selection; default preserves the custom SMT route",
    )
    formal_parser.add_argument(
        "--request",
        help="debug request input for the SymbiYosys property binding when ambiguous",
    )
    formal_parser.add_argument("--clock", help="assert the detected SymbiYosys clock binding")
    formal_parser.add_argument("--reset", help="assert the detected SymbiYosys reset binding")
    formal_parser.add_argument(
        "--toolchain-root",
        type=Path,
        help="local YosysHQ toolchain root containing bin and lib directories",
    )
    formal_parser.add_argument(
        "--timeout",
        type=int,
        choices=range(1, 31),
        default=5,
        help="timeout in seconds per solver (1 through 30; default: 5)",
    )
    formal_parser.add_argument(
        "--candidate-id", help="optional candidate identifier to link in the sidecar"
    )
    formal_parser.add_argument(
        "--output",
        type=Path,
        default=Path(".fuse-results/formal-validation.json"),
        help="write the separate formal result sidecar",
    )
    formal_parser.add_argument(
        "--smt2-output", type=Path, help="write SMT-LIB input (defaults beside the JSON sidecar)"
    )
    spin_parser = commands.add_parser(
        "formal-spin-demo",
        help="check the fixed synthetic authorization FSM with local SPIN",
        description=(
            "Build and check one synthetic three-state Promela authorization example. It is not "
            "generated from RTL or a user project."
        ),
    )
    spin_parser.add_argument(
        "--timeout",
        type=int,
        choices=range(1, 21),
        default=10,
        help="timeout in seconds per SPIN/compiler/verifier stage (1 through 20)",
    )
    spin_parser.add_argument(
        "--output",
        type=Path,
        default=Path(".fuse-results/promela-spin.json"),
        help="write the separate model-checking sidecar",
    )
    spin_parser.add_argument(
        "--model-output",
        type=Path,
        help="write the Promela model (defaults beside the JSON sidecar)",
    )
    add_commands(commands)
    doctor_parser = commands.add_parser(
        "doctor",
        help="show runtime and optional analyzer availability",
        description=(
            "Check the FUSE runtime environment and analyzer availability. "
            "Examples:\n"
            "  vigil-fuse doctor\n"
            "  vigil-fuse doctor --format json"
        ),
    )
    doctor_parser.add_argument("--config", type=Path, help="load analyzer settings from TOML")
    doctor_parser.add_argument(
        "--sandbox-image",
        action="append",
        default=[],
        metavar="TOOL=IMAGE",
        help="check a digest-pinned image in the local Docker store without pulling or running it",
    )
    doctor_parser.add_argument(
        "--ghidra-install-dir",
        type=Path,
        help="override GHIDRA_INSTALL_DIR for installation discovery",
    )
    doctor_parser.add_argument(
        "--formal-toolchain-root",
        type=Path,
        help="inspect a local YosysHQ toolchain root containing bin and lib directories",
    )
    doctor_parser.add_argument(
        "--format", choices=("text", "json"), default="text", help="doctor output format"
    )
    setup_parser = commands.add_parser(
        "setup",
        help="check or prepare the FUSE analysis environment",
        description=(
            "Validate and install optional analysis tools. "
            "The core scanner requires no external dependencies. "
            "Optional tools extend coverage to firmware binaries, "
            "hardware designs, dependency analysis, and more."
        ),
    )
    setup_modes = setup_parser.add_mutually_exclusive_group()
    setup_modes.add_argument(
        "--minimal",
        action="store_true",
        help="validate only the core Python environment (no downloads)",
    )
    setup_modes.add_argument(
        "--recommended",
        action="store_true",
        help="install or detect recommended tools for common embedded analysis",
    )
    setup_modes.add_argument(
        "--full",
        action="store_true",
        help="include optional-heavy production analyzers (Ghidra, Yosys, etc.)",
    )
    setup_modes.add_argument(
        "--research",
        action="store_true",
        help="report research-only packages and toolchains (detection only, no installation)",
    )
    setup_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="show actions without downloading or changing the machine",
    )
    setup_parser.add_argument(
        "--upgrade",
        action="store_true",
        help="replace older FUSE-managed tool copies with newer versions",
    )
    setup_parser.add_argument(
        "--yes",
        action="store_true",
        help="auto-consent to pinned user-local tool downloads (non-interactive)",
    )
    baseline_parser = commands.add_parser(
        "baseline",
        help="compare findings and manage reasoned suppressions",
        description=(
            "Manage baseline comparisons for tracking security findings over time. "
            "Create baselines from complete scans, compare new scans against baselines, "
            "and manage reasoned suppressions for known issues."
        ),
    )
    baseline_commands = baseline_parser.add_subparsers(dest="baseline_action", required=True)
    baseline_create = baseline_commands.add_parser(
        "create",
        help="save findings from a complete scan as a baseline",
        description="Create a baseline snapshot from a complete FUSE scan for future comparison.",
    )
    baseline_create.add_argument("report", type=Path, help="FUSE findings.json report")
    baseline_create.add_argument(
        "--output",
        type=Path,
        default=Path(".fuse-results/baseline.json"),
        help="baseline JSON path",
    )
    baseline_diff = baseline_commands.add_parser(
        "diff",
        help="compare a scan report with a saved baseline",
        description="Compare a current scan against a baseline to identify new, fixed, or changed findings.",
    )
    baseline_diff.add_argument("report", type=Path, help="current FUSE findings.json report")
    baseline_diff.add_argument("--baseline", type=Path, required=True, help="baseline JSON path")
    baseline_diff.add_argument("--suppressions", type=Path, help="reasoned suppression JSON path")
    baseline_diff.add_argument(
        "--format", choices=("text", "json"), default="text", help="diff output format"
    )
    baseline_diff.add_argument(
        "--fail-on-new",
        choices=("none", "info", "low", "medium", "high", "critical"),
        default="none",
        help="exit 1 for an unsuppressed new finding at or above this severity",
    )
    baseline_suppress = baseline_commands.add_parser(
        "suppress",
        help="record a reasoned, optionally expiring suppression",
        description=(
            "Create a reasoned suppression for a specific finding. "
            "Suppressions can include an owner, reason, and optional expiry date."
        ),
    )
    baseline_suppress.add_argument(
        "report", type=Path, help="FUSE findings.json containing the finding"
    )
    baseline_suppress.add_argument(
        "--finding", required=True, help="finding fingerprint from the report"
    )
    baseline_suppress.add_argument(
        "--reason", required=True, help="why this finding is accepted for now"
    )
    baseline_suppress.add_argument("--owner", help="person or team responsible for review")
    baseline_suppress.add_argument("--expires", help="optional expiry date in YYYY-MM-DD format")
    baseline_suppress.add_argument(
        "--output",
        type=Path,
        default=Path(".fuse-results/suppressions.json"),
        help="suppression JSON path",
    )
    baseline_unsuppress = baseline_commands.add_parser(
        "unsuppress",
        help="remove a suppression using the current finding report",
        description="Remove a suppression for a specific finding from the suppressions file.",
    )
    baseline_unsuppress.add_argument(
        "report", type=Path, help="FUSE findings.json containing the finding"
    )
    baseline_unsuppress.add_argument(
        "--finding", required=True, help="finding fingerprint from the report"
    )
    baseline_unsuppress.add_argument(
        "--output",
        type=Path,
        default=Path(".fuse-results/suppressions.json"),
        help="suppression JSON path",
    )
    applicability_parser = commands.add_parser(
        "applicability",
        help="assess dependency findings against recorded product evidence",
        description=(
            "Assess whether dependency vulnerability findings apply to a specific "
            "product by correlating them with build and deployment evidence."
        ),
    )
    applicability_commands = applicability_parser.add_subparsers(
        dest="applicability_action", required=True
    )
    applicability_analyze = applicability_commands.add_parser(
        "analyze",
        help="compose a conservative applicability report from a FUSE JSON report",
        description=(
            "Generate an applicability report that evaluates whether dependency "
            "findings from a FUSE scan are present in the actual product build."
        ),
    )
    applicability_analyze.add_argument(
        "--report", required=True, type=Path, help="source FUSE findings.json report"
    )
    applicability_analyze.add_argument(
        "--output", type=Path, help="write applicability JSON to this path instead of stdout"
    )
    rules_parser = commands.add_parser(
        "rules",
        help="list, validate, and test declarative rule packs",
        description=(
            "Manage declarative rule packs for custom security checks. "
            "List available packs, validate pack syntax, and run bounded test fixtures."
        ),
    )
    rules_commands = rules_parser.add_subparsers(dest="rules_action", required=True)
    rules_list = rules_commands.add_parser(
        "list",
        help="list bundled declarative rule packs",
        description="Display all bundled and custom rule packs with their metadata.",
    )
    rules_list.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    rules_validate = rules_commands.add_parser(
        "validate",
        help="validate a rule pack",
        description="Check a rule pack for syntax errors and structural validity.",
    )
    rules_validate.add_argument("pack", help="TOML pack path or builtin:<catalog-id>")
    rules_validate.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    rules_test = rules_commands.add_parser(
        "test",
        help="run a pack's bounded fixture suite",
        description="Execute the test fixtures defined in a rule pack to verify rule behavior.",
    )
    rules_test.add_argument("pack", help="TOML pack path or builtin:<catalog-id>")
    rules_test.add_argument(
        "--fixtures", type=Path, help="fixture directory containing manifest.toml"
    )
    rules_test.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    scan_parser = commands.add_parser(
        "scan",
        help="analyze a project, SBOM, or supported firmware input",
        description=(
            "Analyze embedded projects, firmware images, or SBOMs for security findings. "
            "Examples:\n"
            "  vigil-fuse scan . --output-dir .fuse-results\n"
            "  vigil-fuse scan firmware.bin --profile binary\n"
            "  vigil-fuse scan project/ --producer-profile standard\n"
            "  vigil-fuse scan sbom.json --profile sbom"
        ),
    )
    scan_parser.add_argument(
        "target", nargs="?", default=".", help="project directory, file, SBOM, or firmware image"
    )
    scan_parser.add_argument(
        "--reason", action="store_true", help="optionally explain completed findings locally"
    )
    scan_parser.add_argument("--config", type=Path, help="load scan options from a TOML file")
    scan_parser.add_argument("--profile", choices=tuple(PROFILES), help="input discovery profile")
    scan_parser.add_argument(
        "--rtl-parser",
        choices=("native", "antlr", "auto"),
        help="experimental RTL parser backend (default: config or native)",
    )
    scan_parser.add_argument(
        "--producer-profile",
        choices=PRODUCER_PROFILES,
        help="select an opt-in evidence producer profile and run its available adapters",
    )
    scan_parser.add_argument(
        "--target-label",
        help="shareable report and baseline identity, such as organization/repository; local paths stay private",
    )
    scan_parser.add_argument(
        "--rule-pack",
        action="append",
        default=[],
        help="load a TOML rule pack or builtin:<catalog-id> (repeatable)",
    )
    scan_parser.add_argument(
        "--build-dir",
        type=Path,
        help="inspect a selected ESP-IDF or Zephyr build directory inside the target; no build is run",
    )
    scan_parser.add_argument(
        "--platformio-config",
        type=Path,
        help="inspect a PlatformIO INI file inside the target; no PlatformIO command is run",
    )
    scan_parser.add_argument(
        "--platformio-env",
        action="append",
        default=[],
        help="select a declared PlatformIO environment for the report matrix (repeatable; no build is run)",
    )
    scan_parser.add_argument(
        "--compile-commands",
        type=Path,
        help="index a compile_commands.json inside the target; commands are never executed",
    )
    scan_parser.add_argument(
        "--clang-semantic",
        action="store_true",
        help=(
            "run the optional native Clang analyzer on the explicitly selected compilation database; "
            "incompatible with --analyzer-sandbox docker; commands from the database are never executed"
        ),
    )
    scan_parser.add_argument(
        "--hardware-bom",
        type=Path,
        help="import an explicit hardware BOM CSV or TSV and emit a CycloneDX HBOM",
    )
    scan_parser.add_argument(
        "--hardware-netlist",
        type=Path,
        help="inspect one KiCad XML netlist for debug-interface candidates; no PCB exposure is asserted",
    )
    scan_parser.add_argument(
        "--policy",
        type=Path,
        help="evaluate an explicit .rego file or directory, or reference:production-iot",
    )
    scan_parser.add_argument(
        "--vex",
        type=Path,
        help="import reviewed CycloneDX VEX context for exact package and advisory matches",
    )
    scan_parser.add_argument(
        "--product-purl",
        help="product package URL required to bind an imported VEX document to this scan",
    )
    scan_parser.add_argument(
        "--provenance",
        type=Path,
        help="compare an in-toto/SLSA statement subject digest with a --firmware image",
    )
    scan_parser.add_argument(
        "--zephyr-hardening-report",
        type=Path,
        help=(
            "import Zephyr hardenconfig JSON from the selected --build-dir; "
            "FUSE does not run west or the build"
        ),
    )
    scan_parser.add_argument(
        "--include", action="append", default=[], help="include relative path glob (repeatable)"
    )
    scan_parser.add_argument(
        "--exclude", action="append", default=[], help="exclude relative path glob (repeatable)"
    )
    scan_parser.add_argument(
        "--disable-rule", action="append", default=[], help="disable a rule ID (repeatable)"
    )
    scan_parser.add_argument(
        "--max-file-bytes", type=int, help="maximum bytes read from one source file"
    )
    scan_parser.add_argument(
        "--max-firmware-bytes",
        type=int,
        help="maximum bytes accepted for a firmware image (default 536870912; maximum 2147483648)",
    )
    scan_parser.add_argument(
        "--max-discovered-paths",
        type=int,
        help=f"maximum filesystem paths visited (default 100000; maximum {MAX_CONFIGURABLE_DISCOVERED_PATHS})",
    )
    scan_parser.add_argument(
        "--max-discovered-directories",
        type=int,
        help=f"maximum directories visited (default 20000; maximum {MAX_CONFIGURABLE_DISCOVERED_DIRECTORIES})",
    )
    scan_parser.add_argument(
        "--max-source-bytes",
        type=int,
        help=f"maximum aggregate source bytes read (default 536870912; maximum {MAX_CONFIGURABLE_SOURCE_BYTES})",
    )
    scan_parser.add_argument(
        "--max-scan-seconds",
        type=int,
        help=f"maximum native scan time in seconds (default 600; maximum {MAX_CONFIGURABLE_SCAN_SECONDS})",
    )
    scan_parser.add_argument(
        "--rule-timeout",
        type=float,
        default=DEFAULT_RULE_TIMEOUT_SECONDS,
        help=(
            f"maximum time per native rule and input in seconds "
            f"({MIN_RULE_TIMEOUT_SECONDS:g} to {MAX_RULE_TIMEOUT_SECONDS:g})"
        ),
    )
    scan_parser.add_argument(
        "--sbom",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="generate a CycloneDX SBOM with optional Syft",
    )
    scan_parser.add_argument(
        "--vulnerabilities",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="match dependencies against OSV advisories with optional tools",
    )
    scan_parser.add_argument(
        "--firmware",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="identify signatures in a firmware image with Binwalk; no extraction",
    )
    scan_parser.add_argument(
        "--ghidra",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="analyze one executable with the optional Ghidra Headless Analyzer",
    )
    scan_parser.add_argument(
        "--ghidra-install-dir",
        type=Path,
        help="override configured Ghidra installation path and GHIDRA_INSTALL_DIR",
    )
    scan_parser.add_argument(
        "--ghidra-timeout-seconds",
        type=int,
        help=(
            f"Ghidra wall-time limit ({GHIDRA_MINIMUM_TIMEOUT_SECONDS} to "
            f"{GHIDRA_MAXIMUM_TIMEOUT_SECONDS} seconds; default {GHIDRA_DEFAULT_TIMEOUT_SECONDS})"
        ),
    )
    scan_parser.add_argument(
        "--ghidra-language",
        help="explicit Ghidra language ID for raw firmware, such as ARM:LE:32:v8",
    )
    scan_parser.add_argument(
        "--ghidra-base-address",
        help="explicit hexadecimal or decimal load address for raw firmware",
    )
    scan_parser.add_argument(
        "--ghidra-compiler-spec",
        help="optional Ghidra compiler specification for raw firmware with a language ID",
    )
    scan_parser.add_argument(
        "--semgrep-config", type=Path, help="run installed Semgrep with trusted local rules"
    )
    scan_parser.add_argument(
        "--codeql-database",
        type=Path,
        help="analyze an existing CodeQL database outside the target",
    )
    scan_parser.add_argument(
        "--codeql-queries", type=Path, help="trusted local CodeQL query or suite"
    )
    scan_parser.add_argument(
        "--iac",
        action="store_true",
        help="run offline Trivy configuration checks in the Docker analyzer sandbox",
    )
    scan_parser.add_argument(
        "--trivy-secrets",
        action="store_true",
        help="run redacted Trivy secret checks in the Docker analyzer sandbox",
    )
    scan_parser.add_argument(
        "--trivy-cache-dir",
        type=Path,
        help=(
            "use a prepopulated local Trivy database for producer-profile SCA; "
            "the cache is mounted read-only and database updates are disabled"
        ),
    )
    scan_parser.add_argument(
        "--container-image",
        help="scan an explicitly selected local Docker image with Trivy; no pulls or database updates",
    )
    scan_parser.add_argument(
        "--git-history",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="scan commits reachable from HEAD for historical secret patterns with optional Gitleaks",
    )
    scan_parser.add_argument(
        "--offline-vulnerabilities",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="use OSV-Scanner's local vulnerability database",
    )
    scan_parser.add_argument(
        "--no-network",
        action="store_true",
        help="require OSV-Scanner's strict offline mode when checking vulnerabilities",
    )
    scan_parser.add_argument(
        "--analyzer-sandbox",
        choices=("host", "docker"),
        default="host",
        help=(
            "run supported optional analyzers on the unsandboxed host with the current user's permissions "
            "or inside Docker; no automatic fallback; native Clang requires its documented container path"
        ),
    )
    scan_parser.add_argument(
        "--sandbox-image",
        action="append",
        default=[],
        metavar="TOOL=IMAGE@sha256:DIGEST",
        help="local digest-pinned analyzer image; repeat for semgrep, syft, osv-scanner, binwalk, gitleaks, or trivy",
    )
    scan_parser.add_argument(
        "--sandbox-allow-osv-network",
        action="store_true",
        help="allow the OSV-Scanner container to use bridge networking for online advisory lookup",
    )
    scan_parser.add_argument(
        "--plan", action="store_true", help="show selected analysis stages without running scanners"
    )
    scan_parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="stdout or single-file report format",
    )
    outputs = scan_parser.add_mutually_exclusive_group()
    outputs.add_argument("--output", type=Path, help="write one report to this file")
    outputs.add_argument(
        "--output-dir",
        type=Path,
        help="write JSON, text, SARIF, and requested analyzer artifacts into this directory",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high", "critical"),
        default="none",
        help="exit 1 when a finding at or above this severity is present",
    )
    return parser


def _resolve_output_dir(
    cli_output: Path | None,
    config: ScanConfig,
    config_path: Path | None,
) -> Path | None:
    if cli_output is not None:
        return cli_output.expanduser()
    if config.output_dir is None:
        return None
    configured = Path(config.output_dir).expanduser()
    if configured.is_absolute() or config_path is None:
        return configured
    return config_path.expanduser().parent / configured


def _default_output_dir(target: Path) -> Path:
    resolved = target.expanduser().resolve()
    if resolved.is_dir():
        if resolved.parent == resolved:
            raise ValueError("A filesystem root requires an explicit --output-dir")
        base = resolved.parent
        name = resolved.name
    elif resolved.is_file():
        base = resolved.parent
        name = resolved.name or "scan"
    else:
        base = Path.cwd().resolve()
        name = resolved.name or "scan"
    return base / ".fuse-results" / name


def _exclude_output_directory(
    target: str, output_dir: Path | None, excludes: tuple[str, ...]
) -> tuple[str, ...]:
    if output_dir is None:
        return excludes
    target_path = Path(target).expanduser()
    if not target_path.is_dir():
        return excludes
    target_abs = target_path.resolve()
    output_abs = output_dir.resolve()
    try:
        relative = output_abs.relative_to(target_abs)
    except ValueError:
        return excludes
    if relative == Path("."):
        raise ValueError("--output-dir cannot be the same directory as the scan target")
    return (*excludes, relative.as_posix().rstrip("/") + "/**")


def _write_reports(result: ScanResult, output_dir: Path) -> None:
    reports = {
        "findings.json": to_json(result).encode("utf-8"),
        "findings.txt": to_text(result).encode("utf-8"),
        "findings.sarif": to_sarif(result).encode("utf-8"),
    }
    for name, content in reports.items():
        safe_write_bytes(output_dir / name, content)
    for name, content in {
        "FUSE_SCAN_PROVENANCE.json": scan_provenance_json(result, reports).encode("utf-8"),
        "CITATION.cff": citation_cff_text().encode("utf-8"),
    }.items():
        safe_write_bytes(output_dir / name, content)


def _clang_parse_coverage(semantic: SemanticResult, fallback_selected: int) -> ParseCoverage:
    translation_units = [item for item in semantic.coverage if item.get("state") != "PRESENT"]
    selected = len(translation_units) if translation_units else max(0, fallback_selected)
    fully_parsed = 0
    partially_parsed = 0
    failed = 0
    not_processed = 0
    diagnostics: list[ParseDiagnostic] = []

    if translation_units:
        for unit in translation_units:
            path = str(unit.get("file", "<unknown>"))
            state = unit.get("state")
            if state == "BUILD_INCLUDED":
                fully_parsed += 1
            elif state == "NOT_PROCESSED":
                not_processed += 1
            else:
                failed += 1
                if len(diagnostics) < 8:
                    diagnostics.append(
                        ParseDiagnostic(
                            path=path,
                            parser="Clang AST",
                            status="failed",
                            reason="parser-error",
                        )
                    )
        not_processed += max(0, selected - len(translation_units))
    elif semantic.status.status == "failed" or semantic.status.status == "timeout":
        failed = selected
        if selected:
            diagnostics.append(
                ParseDiagnostic(
                    path="<compilation database>",
                    parser="Clang AST",
                    status="failed",
                    reason="analyzer-error",
                )
            )
    else:
        not_processed = selected

    return ParseCoverage(
        parser="Clang AST",
        selected_files=selected,
        fully_parsed_files=fully_parsed,
        partially_parsed_files=partially_parsed,
        unparseable_files=0,
        unsupported_files=0,
        failed_files=failed,
        not_processed_files=not_processed,
        diagnostics=tuple(diagnostics),
    )


def _attach_clang_semantics(
    result: ScanResult,
    root: Path,
    compilation_database: Path,
    *,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
) -> tuple[ScanResult, AnalyzerStatus]:
    from .clang_analyzer import analyze

    database_path = compilation_database
    if not database_path.is_absolute():
        database_path = root / database_path
    semantic = analyze(root, database_path, include=include, exclude=exclude)
    fallback_selected = (
        0
        if semantic.status.status == "skipped"
        else result.compilation_database.unique_translation_units
    )
    coverage = _clang_parse_coverage(semantic, fallback_selected)
    analyzer_status = semantic.status
    if analyzer_status.status == "completed" and (
        coverage.failed_files or coverage.not_processed_files
    ):
        analyzer_status = replace(
            analyzer_status,
            status="partial",
            detail="Clang returned incomplete translation-unit coverage",
        )
    status = replace(
        analyzer_status,
        findings=len(semantic.findings),
        parse_coverage=coverage,
    )
    integrated = replace(
        result,
        analyzers=(*result.analyzers, status),
        findings=(*result.findings, *semantic.findings),
    )
    return integrated, status


def _write_policy_results(document: dict[str, object], path: Path) -> None:
    safe_write_text(path, policy_results_json(document))


def _resolve_ghidra_install_dir(
    cli_path: Path | None,
    configured_path: str | None,
    config_path: Path | None,
) -> Path | None:
    if cli_path is not None:
        return cli_path.expanduser()
    if configured_path is None or not configured_path.strip():
        return None
    path = Path(configured_path).expanduser()
    if path.is_absolute() or config_path is None:
        return path
    return config_path.expanduser().parent / path


def _formal_expression_signals(expression: object) -> set[str]:
    names: set[str] = set()
    stack = [expression]
    while stack:
        current = stack.pop()
        signal_name = getattr(current, "signal_name", None)
        if isinstance(signal_name, str):
            names.add(signal_name)
        operands = getattr(current, "operands", ())
        if isinstance(operands, tuple):
            stack.extend(operands)
    return names


def _formal_sby_binding(
    *,
    module: Any,
    model: Any,
    source_path: str,
    source_sha256: str,
    target_signal: str,
    guard_signal: str,
    candidate_id: str | None,
    requested_clock: str | None,
    requested_reset: str | None,
    requested_signal: str | None,
) -> Any:
    from .formal_contracts import (
        PropertyBinding,
        StructuralEvidence,
        formal_candidate_fingerprint,
        get_property_definition,
    )

    body = getattr(module, "body", ())
    process_indexes = [index for index, token in enumerate(body) if token.text == "always_ff"]
    if len(process_indexes) != 1:
        raise ValueError("SYMBIYOSYS_UNSUPPORTED_PROCESS")
    clock_index = process_indexes[0] + 4
    if clock_index >= len(body) or tuple(
        token.text for token in body[process_indexes[0] + 1 : clock_index]
    ) != ("@", "(", "posedge"):
        raise ValueError("SYMBIYOSYS_UNSUPPORTED_CLOCK")
    clock_signal = body[clock_index].text
    if requested_clock is not None and requested_clock != clock_signal:
        raise ValueError("SYMBIYOSYS_CLOCK_BINDING_MISMATCH")

    initial_inputs: tuple[tuple[str, bool], ...] = model.initial_inputs
    if len(initial_inputs) != 1:
        raise ValueError("SYMBIYOSYS_RESET_ASSUMPTION_REQUIRED")
    reset_signal, reset_value = initial_inputs[0]
    if reset_value is not False:
        raise ValueError("SYMBIYOSYS_RESET_ASSUMPTION_REQUIRED")
    if requested_reset is not None and requested_reset != reset_signal:
        raise ValueError("SYMBIYOSYS_RESET_BINDING_MISMATCH")

    assignments = getattr(model, "assignments", ())
    referenced_signals: set[str] = set()
    for assignment in assignments:
        referenced_signals.update(_formal_expression_signals(assignment.condition))
        referenced_signals.update(_formal_expression_signals(assignment.value))
    candidates = sorted(
        (set(getattr(model, "input_signals", ())) - {guard_signal, reset_signal})
        & referenced_signals
    )
    if requested_signal is not None:
        if requested_signal not in candidates:
            raise ValueError("SYMBIYOSYS_REQUEST_BINDING_MISMATCH")
        request_signal = requested_signal
    elif len(candidates) == 1:
        request_signal = candidates[0]
    else:
        raise ValueError("SYMBIYOSYS_REQUEST_BINDING_REQUIRED")

    module_name = getattr(module, "name", None)
    if not isinstance(module_name, str):
        raise ValueError("SYMBIYOSYS_MODULE_BINDING_INVALID")
    candidate_fingerprint = formal_candidate_fingerprint(
        source_sha256=source_sha256,
        module_name=module_name,
        target_signal=target_signal,
        guard_signal=guard_signal,
        clock_signal=clock_signal,
        reset_signal=reset_signal,
        request_signal=request_signal,
    )
    evidence_common = {
        "source_path": source_path,
        "source_sha256": source_sha256,
        "candidate_fingerprint": candidate_fingerprint,
        "module_name": module_name,
        "target_signal": target_signal,
    }
    structural_evidence = (
        StructuralEvidence(
            kind="debug-control-path", source_signal=request_signal, **evidence_common
        ),
        StructuralEvidence(
            kind="authorization-guard", source_signal=guard_signal, **evidence_common
        ),
        StructuralEvidence(kind="clocked-target", source_signal=clock_signal, **evidence_common),
        StructuralEvidence(kind="synchronous-reset", source_signal=reset_signal, **evidence_common),
    )
    definition = get_property_definition("FUSE-PROP-RTL-DEBUG-AUTH@1")
    return PropertyBinding(
        property_id=definition.property_id,
        candidate_id=candidate_id or f"formal-{candidate_fingerprint[:16]}",
        candidate_fingerprint=candidate_fingerprint,
        source_path=source_path,
        source_sha256=source_sha256,
        module_name=module_name,
        target_signal=target_signal,
        guard_signal=guard_signal,
        clock_signal=clock_signal,
        reset_signal=reset_signal,
        reset_polarity="active-low",
        reset_style="synchronous",
        structural_evidence=structural_evidence,
        assumptions=definition.assumptions,
    )


def _formal_solver_names(solver: str) -> tuple[Literal["z3", "cvc5"], ...]:
    if solver == "both":
        return ("z3", "cvc5")
    if solver == "z3":
        return ("z3",)
    if solver == "cvc5":
        return ("cvc5",)
    raise ValueError("Formal solver selection is unsupported")


def _formal_sby_outcome(artifacts: list[Any]) -> str:
    if not artifacts:
        return "UNKNOWN"
    outcomes = {artifact.outcome.value for artifact in artifacts}
    if "MODEL_INCOMPLETE" in outcomes:
        return "MODEL_INCOMPLETE"
    definitive = outcomes & {"COUNTEREXAMPLE_FOUND", "BOUNDED_NO_COUNTEREXAMPLE"}
    if len(definitive) > 1:
        return "VALIDATION_CONFLICT"
    for outcome in ("TIMEOUT", "TOOL_ERROR", "UNSUPPORTED", "UNKNOWN"):
        if outcome in outcomes:
            return outcome
    if definitive:
        return str(next(iter(definitive)))
    return "UNKNOWN"


def _formal_backend_comparison(custom_status: str, sby_outcome: str) -> str:
    if custom_status == "SOLVER_DISAGREEMENT" or sby_outcome == "VALIDATION_CONFLICT":
        return "VALIDATION_CONFLICT"
    expected = {
        "SAT": "COUNTEREXAMPLE_FOUND",
        "UNSAT": "BOUNDED_NO_COUNTEREXAMPLE",
    }.get(custom_status)
    if expected is None or sby_outcome not in {
        "COUNTEREXAMPLE_FOUND",
        "BOUNDED_NO_COUNTEREXAMPLE",
    }:
        return "INCONCLUSIVE"
    if expected == sby_outcome:
        return (
            "AGREEMENT_COUNTEREXAMPLE"
            if expected == "COUNTEREXAMPLE_FOUND"
            else "AGREEMENT_BOUNDED_NO_COUNTEREXAMPLE"
        )
    return "VALIDATION_CONFLICT"


def _execute_formal_sby(
    *,
    args: argparse.Namespace,
    source_text: str,
    rtl: Any,
    binding: Any,
    source_sha256: str,
    resolved_source: Path,
) -> list[Any]:
    from .sby_backend import build_sby_artifact, prepare_sby_input, run_sby_validation

    artifacts = []
    for solver in _formal_solver_names(args.solver):
        prepared = prepare_sby_input(
            source_text,
            rtl,
            binding,
            bound=args.bound,
            solver=solver,
        )
        result = run_sby_validation(
            prepared,
            timeout_seconds=args.timeout,
            target=resolved_source,
            toolchain_root=args.toolchain_root,
        )
        artifacts.append(
            build_sby_artifact(
                prepared,
                result,
                validation_id=f"fva-{source_sha256[:16]}-{args.bound}-{solver}",
            )
        )
    return artifacts


def _formal_validate_rtl(args: argparse.Namespace) -> int:
    from .formal_validation import (
        DEFAULT_FORMAL_BOUND,
        DEFAULT_SOLVER_TIMEOUT_SECONDS,
        FormalBackendSelection,
        MAX_FORMAL_SOURCE_BYTES,
        SolverExecution,
        SolverStatus,
        build_formal_artifact,
        derive_formal_status,
        inspect_formal_readiness,
        run_formal_solver,
        select_formal_backend,
        serialize_bounded_query,
    )
    from .parsers.antlr.systemverilog import adapter as antlr_adapter
    from .rtl_formal import lower_rtl_transition
    from .rtl_ir import RTLSourceLocation

    source_path = args.source.expanduser()
    resolved_source = source_path.resolve(strict=True)
    resolved_cwd = Path.cwd().resolve(strict=True)
    try:
        relative_path = resolved_source.relative_to(resolved_cwd).as_posix()
    except ValueError:
        relative_path = resolved_source.name
    try:
        source_path_for_report = RTLSourceLocation(relative_path, 1, 1).path
    except ValueError:
        source_path_for_report = "source.sv"

    output_path = args.output.expanduser()
    smt2_path = (args.smt2_output or output_path.with_suffix(".smt2")).expanduser()
    requested_backend = cast(FormalBackendSelection, getattr(args, "backend", "custom-smt"))
    if requested_backend == "symbiyosys" and args.smt2_output is not None:
        raise ValueError("--smt2-output applies only to custom-smt or both backends")
    resolved_outputs = {
        str(path.resolve(strict=False)).casefold() for path in (output_path, smt2_path)
    }
    if len(resolved_outputs) != 2 or str(resolved_source).casefold() in resolved_outputs:
        raise ValueError("Formal output paths must be distinct from each other and from the source")

    raw_source: bytes | None = None
    source_sha256: str | None = None
    unsupported_code: str | None = None
    try:
        if resolved_source.stat().st_size > MAX_FORMAL_SOURCE_BYTES:
            unsupported_code = "source-size-limit"
        else:
            with resolved_source.open("rb") as source_stream:
                raw_source = source_stream.read(MAX_FORMAL_SOURCE_BYTES + 1)
            if len(raw_source) > MAX_FORMAL_SOURCE_BYTES:
                raw_source = None
                unsupported_code = "source-size-limit"
            else:
                source_sha256 = hashlib.sha256(raw_source).hexdigest()
    except OSError:
        raise

    model = None
    problem = None
    source_text: str | None = None
    rtl = None
    selected_module = None
    source_line: int | None = None
    if unsupported_code is None and raw_source is not None:
        try:
            source_text = raw_source.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            unsupported_code = "source-encoding-unsupported"
        else:
            parsed = antlr_adapter.parse_systemverilog(
                source_text,
                source_path_for_report,
                deadline=time.monotonic() + 8,
            )
            if parsed.status != "full" or parsed.value is None or parsed.value.directives:
                unsupported_code = "rtl-parse-incomplete"
            else:
                rtl = parsed.value
                modules = [unit for unit in rtl.units if unit.kind == "module"]
                if args.module_name is not None:
                    modules = [unit for unit in modules if unit.name == args.module_name]
                elif len(modules) != 1:
                    modules = []
                    unsupported_code = "module-selection-required"
                if len(modules) != 1:
                    unsupported_code = unsupported_code or "module-not-found-or-ambiguous"
                else:
                    selected_module = modules[0]
                    try:
                        model = lower_rtl_transition(
                            selected_module,
                            target_signal=args.target,
                            guard_signal=args.guard,
                        )
                        source_line = min(item.line for item in model.assignments)
                        problem = serialize_bounded_query(model, bound=args.bound)
                    except ValueError as error:
                        unsupported_code = (
                            "formula-or-resource-limit"
                            if "limit" in str(error).casefold() or "64 kib" in str(error).casefold()
                            else "rtl-unsupported"
                        )

    selected_solver_names = _formal_solver_names(args.solver)
    custom_model_supported = model is not None and problem is not None
    sby_binding = None
    sby_preparation_error = unsupported_code or "SYMBIYOSYS_MODEL_INCOMPLETE"
    sby_model_supported = False
    if (
        requested_backend in {"symbiyosys", "both", "auto"}
        and source_text is not None
        and source_sha256 is not None
        and rtl is not None
        and selected_module is not None
        and model is not None
    ):
        try:
            sby_binding = _formal_sby_binding(
                module=selected_module,
                model=model,
                source_path=source_path_for_report,
                source_sha256=source_sha256,
                target_signal=args.target,
                guard_signal=args.guard,
                candidate_id=args.candidate_id,
                requested_clock=args.clock,
                requested_reset=args.reset,
                requested_signal=args.request,
            )
            from .sby_backend import prepare_sby_input

            prepare_sby_input(
                source_text,
                rtl,
                sby_binding,
                bound=args.bound,
                solver=selected_solver_names[0],
            )
            sby_model_supported = True
        except ValueError as error:
            sby_preparation_error = str(error)

    readiness: dict[str, object] = {}
    if requested_backend == "auto" and (custom_model_supported or sby_model_supported):
        readiness = inspect_formal_readiness(toolchain_root=args.toolchain_root)
    solver_readiness = readiness.get("solvers", {})
    custom_tools_ready = isinstance(solver_readiness, dict) and all(
        isinstance(solver_readiness.get(name), dict)
        and isinstance(solver_readiness[name].get("binary"), dict)
        and solver_readiness[name]["binary"].get("status") == "AVAILABLE"
        for name in selected_solver_names
    )
    sby_readiness = readiness.get("symbiyosys", {})
    sby_tool_stages_ready = (
        isinstance(sby_readiness, dict)
        and isinstance(sby_readiness.get("toolchain_root"), dict)
        and sby_readiness["toolchain_root"].get("status") in {"PATH", "AVAILABLE"}
        and isinstance(sby_readiness.get("yosys"), dict)
        and sby_readiness["yosys"].get("status") == "AVAILABLE"
        and isinstance(sby_readiness.get("sby"), dict)
        and sby_readiness["sby"].get("status") == "AVAILABLE"
    )
    sby_solver_stages = sby_readiness.get("solvers", {}) if isinstance(sby_readiness, dict) else {}
    sby_tools_ready = bool(
        sby_tool_stages_ready
        and isinstance(sby_solver_stages, dict)
        and all(
            isinstance(sby_solver_stages.get(name), dict)
            and sby_solver_stages[name].get("status") == "AVAILABLE"
            for name in selected_solver_names
        )
    )
    selected_backend = select_formal_backend(
        requested_backend,
        custom_model_supported=custom_model_supported,
        custom_tools_ready=custom_tools_ready,
        sby_model_supported=sby_model_supported,
        sby_tools_ready=sby_tools_ready,
    )
    if selected_backend == "symbiyosys" and args.smt2_output is not None:
        raise ValueError("--smt2-output applies only when the custom SMT backend is selected")

    def run_custom_smt() -> tuple[str, dict[str, object]]:
        executions: tuple[SolverExecution, ...] = ()
        if problem is not None and model is not None:
            safe_write_text(smt2_path, problem.smt2)
            timeout_seconds = args.timeout or DEFAULT_SOLVER_TIMEOUT_SECONDS
            search_path = (
                str(args.toolchain_root.expanduser() / "bin")
                if args.toolchain_root is not None
                else None
            )
            solver_runs = []
            for solver_name in selected_solver_names:
                if args.toolchain_root is None:
                    execution = run_formal_solver(
                        problem,
                        backend=solver_name,
                        timeout_seconds=timeout_seconds,
                        target=resolved_source,
                    )
                else:
                    execution = run_formal_solver(
                        problem,
                        backend=solver_name,
                        timeout_seconds=timeout_seconds,
                        target=resolved_source,
                        search_path=search_path,
                        toolchain_root=args.toolchain_root,
                    )
                solver_runs.append(execution)
            executions = tuple(solver_runs)
            custom_status: SolverStatus = derive_formal_status(executions)
        else:
            custom_status = "UNSUPPORTED"
        document = build_formal_artifact(
            status=custom_status,
            source_sha256=source_sha256,
            source_path=source_path_for_report,
            source_line=source_line,
            target_signal=args.target,
            guard_signal=args.guard,
            bound=args.bound if args.bound is not None else DEFAULT_FORMAL_BOUND,
            candidate_id=args.candidate_id,
            problem=problem,
            executions=executions,
            model=model,
            diagnostic_code=unsupported_code,
        )
        return custom_status, document

    if selected_backend == "symbiyosys":
        if sby_binding is None or source_text is None or source_sha256 is None or rtl is None:
            report: dict[str, object] = {
                "schema_version": "fuse-formal-routing-1",
                "requested_backend": requested_backend,
                "selected_backend": "symbiyosys",
                "status": "UNSUPPORTED",
                "diagnostic_code": sby_preparation_error,
            }
            safe_write_text(
                output_path,
                json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2) + "\n",
            )
            _safe_print(f"Formal backend selection: {requested_backend} -> symbiyosys")
            _safe_print(f"Formal result: UNSUPPORTED ({sby_preparation_error})")
            _safe_print(f"Validation sidecar: {output_path}")
            return 2
        sby_artifacts = _execute_formal_sby(
            args=args,
            source_text=source_text,
            rtl=rtl,
            binding=sby_binding,
            source_sha256=source_sha256,
            resolved_source=resolved_source,
        )
        outcome = _formal_sby_outcome(sby_artifacts)
        if requested_backend == "symbiyosys" and len(sby_artifacts) == 1:
            report = sby_artifacts[0].to_dict()
        elif len(sby_artifacts) == 1:
            report = {
                "schema_version": "fuse-formal-routing-1",
                "requested_backend": requested_backend,
                "selected_backend": "symbiyosys",
                "status": outcome,
                "artifact": sby_artifacts[0].to_dict(),
            }
        else:
            report = {
                "schema_version": "fuse-formal-routing-1",
                "requested_backend": requested_backend,
                "selected_backend": "symbiyosys",
                "status": outcome,
                "backend_artifacts": [artifact.to_dict() for artifact in sby_artifacts],
            }
        safe_write_text(
            output_path,
            json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + "\n",
        )
        _safe_print(f"Formal backend selection: {requested_backend} -> symbiyosys")
        _safe_print(f"Formal result: {outcome}")
        _safe_print(f"Validation sidecar: {output_path}")
        return 0 if outcome in {"COUNTEREXAMPLE_FOUND", "BOUNDED_NO_COUNTEREXAMPLE"} else 2

    if selected_backend == "unsupported":
        custom_artifact = build_formal_artifact(
            status="UNSUPPORTED",
            source_sha256=source_sha256,
            source_path=source_path_for_report,
            source_line=source_line,
            target_signal=args.target,
            guard_signal=args.guard,
            bound=args.bound if args.bound is not None else DEFAULT_FORMAL_BOUND,
            candidate_id=args.candidate_id,
            problem=problem,
            executions=(),
            model=model,
            diagnostic_code=unsupported_code or "formal-backend-not-ready",
        )
        custom_artifact["routing"] = {"requested": "auto", "selected": "unsupported"}
        safe_write_text(
            output_path,
            json.dumps(
                custom_artifact, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False
            )
            + "\n",
        )
        _safe_print("Formal backend selection: auto -> unsupported")
        _safe_print("No formal backend is both applicable and ready; no solver was launched.")
        _safe_print(f"Validation sidecar: {output_path}")
        return 2

    custom_status, custom_artifact = run_custom_smt()
    if selected_backend == "both":
        both_artifacts: list[Any] = []
        if (
            sby_binding is not None
            and source_text is not None
            and source_sha256 is not None
            and rtl is not None
        ):
            both_artifacts = _execute_formal_sby(
                args=args,
                source_text=source_text,
                rtl=rtl,
                binding=sby_binding,
                source_sha256=source_sha256,
                resolved_source=resolved_source,
            )
        sby_outcome = _formal_sby_outcome(both_artifacts)
        comparison = _formal_backend_comparison(custom_status, sby_outcome)
        overall_status = "AGREEMENT" if comparison.startswith("AGREEMENT_") else comparison
        report = {
            "schema_version": "fuse-formal-routing-1",
            "requested_backend": requested_backend,
            "selected_backend": "both",
            "status": overall_status,
            "comparison": comparison,
            "comparison_basis": {
                "property_id": "FUSE-PROP-RTL-DEBUG-AUTH@1",
                "source_sha256": source_sha256,
                "bound_transitions": args.bound,
                "same_source_and_binding": sby_binding is not None,
                "binding": sby_binding.to_dict() if sby_binding is not None else None,
                "model_fingerprints_are_backend_specific": True,
            },
            "custom_smt": custom_artifact,
            "symbiyosys": [artifact.to_dict() for artifact in both_artifacts],
            "symbiyosys_diagnostic": None if both_artifacts else sby_preparation_error,
        }
        safe_write_text(
            output_path,
            json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + "\n",
        )
        _safe_print(f"Formal backend selection: {requested_backend} -> both")
        _safe_print(f"Formal backend comparison: {comparison}")
        _safe_print(f"Validation sidecar: {output_path}")
        return 0 if overall_status == "AGREEMENT" else 2

    if requested_backend == "auto":
        custom_artifact["routing"] = {"requested": "auto", "selected": selected_backend}
    safe_write_text(
        output_path,
        json.dumps(custom_artifact, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False)
        + "\n",
    )
    if requested_backend != "custom-smt":
        _safe_print(f"Formal backend selection: {requested_backend} -> {selected_backend}")
    _safe_print(f"Bounded formal result: {custom_status}")
    _safe_print("Interpretation is limited to the recorded one-bit model and transition bound.")
    _safe_print(f"SMT-LIB: {smt2_path if problem is not None else 'not generated'}")
    _safe_print(f"Validation sidecar: {output_path}")
    if custom_status in {"SAT", "UNSAT"}:
        return 0
    return 2


def _formal_spin_demo(args: argparse.Namespace) -> int:
    from .promela_validation import (
        build_promela_artifact,
        run_synthetic_spin_check,
        synthetic_authorization_model,
    )

    output_path = args.output.expanduser()
    model_path = (args.model_output or output_path.with_suffix(".pml")).expanduser()
    resolved = {str(path.resolve(strict=False)).casefold() for path in (output_path, model_path)}
    if len(resolved) != 2:
        raise ValueError("Promela model and result sidecar paths must be distinct")
    model = synthetic_authorization_model()
    execution = run_synthetic_spin_check(timeout_seconds=args.timeout)
    safe_write_text(model_path, model)
    artifact = build_promela_artifact(execution)
    safe_write_text(
        output_path,
        json.dumps(artifact, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + "\n",
    )
    _safe_print(f"Synthetic SPIN result: {execution.status}")
    _safe_print("This result describes only the fixed Promela demonstration model.")
    _safe_print(f"Promela model: {model_path}")
    _safe_print(f"Model-checking sidecar: {output_path}")
    return 0 if execution.status in {"COUNTEREXAMPLE", "SAFE_WITHIN_MODEL"} else 2


def _doctor(
    *,
    config: ScanConfig | None = None,
    config_path: Path | None = None,
    ghidra_install_dir: Path | None = None,
    sandbox_images: Mapping[str, str] | None = None,
    formal_toolchain_root: Path | None = None,
    output_format: str = "text",
) -> int:
    selected_install = _resolve_ghidra_install_dir(
        ghidra_install_dir,
        config.ghidra_install_dir if config is not None else None,
        config_path,
    )
    ghidra = inspect_ghidra(selected_install)
    ghidra_install_dir = getattr(ghidra, "install_dir", None)
    ghidra_install_present = isinstance(ghidra_install_dir, Path) and ghidra_install_dir.is_dir()
    ghidra_version = getattr(ghidra, "version", None)
    ghidra_launcher = getattr(ghidra, "launcher", None)
    ghidra_java_executable = getattr(ghidra, "java_executable", None)
    ghidra_java_version = getattr(ghidra, "java_version", None)
    ghidra_java_check_performed = bool(getattr(ghidra, "java_check_performed", False))
    ghidra_java_executable_status = (
        "PRESENT"
        if ghidra_java_executable is not None
        else "NOT_FOUND"
        if ghidra_java_check_performed
        else "NOT_PROBED"
    )
    ghidra_version_compatibility = (
        "COMPATIBLE"
        if ghidra_version == GHIDRA_SUPPORTED_VERSION
        else "INCOMPATIBLE"
        if ghidra_version is not None
        else "UNCONFIRMED"
    )
    ghidra_java_compatibility = (
        "COMPATIBLE"
        if ghidra.status == "available"
        else "INCOMPATIBLE"
        if ghidra_java_version is not None and ghidra.status == "incompatible"
        else "UNCONFIRMED"
    )
    ghidra_status = {
        "available": "AVAILABLE",
        "unavailable": "OPTIONAL",
        "incompatible": "WRONG_VERSION",
        "unsupported": "UNSUPPORTED",
    }.get(ghidra.status, "BROKEN")
    from .clang_analyzer import inspect_clang

    _, clang_status = inspect_clang()
    checks = inspect_environment()
    docker_check = next((check for check in checks if check.id == "docker"), None)
    docker_readiness = inspect_docker_readiness(docker_check, sandbox_images)
    rtl_availability, rtl_backend, rtl_version, verible_status = inspect_rtl_backend()
    from .parsers.antlr.systemverilog.adapter import inspect_antlr_runtime

    antlr_readiness = inspect_antlr_runtime()
    from .formal_validation import inspect_formal_readiness

    formal_readiness = inspect_formal_readiness(toolchain_root=formal_toolchain_root)
    reasoning_config = config.reasoning if config is not None else ScanConfig().reasoning
    reasoning_status = doctor_status(reasoning_config)
    producer_readiness = _producer_readiness(checks, ghidra)
    if output_format == "json":
        report = {
            "schema_version": 1,
            "fuse": {"category": "CORE", "status": "AVAILABLE", "version": __version__},
            "python": {
                "category": "CORE",
                "status": "AVAILABLE" if sys.version_info >= (3, 11) else "WRONG_VERSION",
                "version": platform.python_version(),
                "executable": sys.executable,
                "minimum_version": "3.11",
            },
            "platform": {
                "system": platform.system(),
                "release": platform.release(),
                "architecture": platform.machine(),
            },
            "rtl_analyzer": {
                "category": "CORE",
                "status": rtl_availability,
                "backend": rtl_backend,
                "version": rtl_version,
                "verible_parser_status": verible_status,
            },
            "antlr_rtl_parser": antlr_readiness,
            "formal_validation": formal_readiness,
            "local_reasoning": {
                "category": "OPTIONAL_HEAVY",
                "status": (
                    "AVAILABLE"
                    if reasoning_status["available"] and reasoning_status["installed"]
                    else "OPTIONAL"
                ),
                "endpoint_status": ("AVAILABLE" if reasoning_status["available"] else "MISSING"),
                "model": reasoning_config.model,
                "model_status": "AVAILABLE" if reasoning_status["installed"] else "MISSING",
                "impact": "Optional reasoning only; deterministic scans are unaffected.",
            },
            "core_python_dependencies": [],
            "clang_semantic": {
                "category": "OPTIONAL_HEAVY",
                "status": "AVAILABLE"
                if clang_status.status == "completed"
                else clang_status.status.upper(),
                "version": clang_status.version,
                "detail": clang_status.detail,
            },
            "optional_python_capabilities": {
                "esp_idf_yaml_parser": {
                    "category": "RECOMMENDED",
                    "status": "AVAILABLE" if lock_parser_available() else "OPTIONAL",
                    "install": "pip install vigil-fuse[esp-idf]",
                }
            },
            "powershell": (
                {
                    "status": "AVAILABLE" if powershell_executable() else "OPTIONAL",
                    "executable": powershell_executable(),
                }
                if platform.system().casefold() == "windows"
                else {"status": "UNSUPPORTED", "executable": None}
            ),
            "tools": [asdict(check) for check in checks]
            + [
                {
                    "id": "ghidra",
                    "display_name": "Ghidra",
                    "category": "OPTIONAL_HEAVY",
                    "status": ghidra_status,
                    "version": ghidra.version,
                    "executable": str(ghidra.launcher) if ghidra.launcher else None,
                    "source": "https://github.com/NationalSecurityAgency/ghidra/releases",
                    "capability": "Headless firmware binary analysis.",
                    "detail": ghidra.detail,
                }
            ],
            "producer_readiness": producer_readiness,
            "docker_runtime": docker_readiness,
            "ghidra_runtime": {
                "installation": "PRESENT" if ghidra_install_present else "NOT_FOUND",
                "version": ghidra_version,
                "version_compatibility": ghidra_version_compatibility,
                "headless_analyzer": "PRESENT" if ghidra_launcher is not None else "NOT_FOUND",
                "java": {
                    "executable_status": ghidra_java_executable_status,
                    "executable": str(ghidra_java_executable) if ghidra_java_executable else None,
                    "version": ghidra_java_version,
                    "compatibility": ghidra_java_compatibility,
                },
                "adapter": "ADAPTER_AVAILABLE",
                "live_validation": "NOT_RUN",
            },
        }
        _safe_print(json.dumps(report, indent=2, ensure_ascii=True))
        return 0

    _safe_print(f"{PRODUCT_NAME} {__version__} [AVAILABLE]")
    _safe_print(f"Python: {platform.python_version()} ({sys.executable}) [AVAILABLE]")
    _safe_print(f"Platform: {platform.system()} {platform.release()} ({platform.machine()})")
    _safe_print("External tools:")
    for check in checks:
        if check.executable is None:
            detail = "NOT INSTALLED" if check.status == "MISSING" else check.status
            _safe_print(f"  {check.display_name}: {detail} [{check.status}]")
        else:
            _safe_print(
                f"  {check.display_name}: {check.version or 'VERSION UNAVAILABLE'} "
                f"[{check.executable}] [{check.status}]"
            )
    docker_cli = docker_readiness["cli"]
    docker_daemon = docker_readiness["daemon"]
    _safe_print(
        "Docker readiness: "
        f"CLI {docker_cli['status']} ({docker_cli['version_status']}; "
        f"{docker_cli['version'] or 'version unconfirmed'}); "
        f"daemon {docker_daemon['status']}"
        + (f" ({docker_daemon['version']})" if docker_daemon["version"] else "")
        + f"; summary {docker_readiness['summary_status']}; live validation NOT RUN"
    )
    docker_context = docker_readiness["context"]
    _safe_print(
        "  Docker context: "
        f"{docker_context['status']}"
        + (f" ({docker_context['name']})" if docker_context["name"] else "")
        + f"; {docker_context['detail']}"
    )
    if not docker_readiness["images"]:
        _safe_print("  Docker images: NOT CHECKED (no image selected; no image was pulled)")
    for image in docker_readiness["images"]:
        _safe_print(f"  Docker image {image['analyzer']}: {image['status']} ({image['reference']})")
        _safe_print(f"    {image['detail']}")
    _safe_print("Evidence producer readiness:")
    for row in producer_readiness:
        capabilities = row["capabilities"]
        stages = row["readiness_stages"]
        stage_details = [
            ("binary", stages["binary"]),
            ("version", stages["version_probe"]),
            ("adapter", stages["adapter"]),
            ("adapter validation", stages["adapter_validation"]),
            ("live validation", stages["live_validation"]),
        ]
        if "package" in stages:
            stage_details.insert(1, ("package", stages["package"]))
        stage_text = "; ".join(f"{name} {status}" for name, status in stage_details)
        _safe_print(
            f"  {row['display_name']}: {row['summary_status']} "
            f"({stage_text})"
            f" / {row['version'] or 'VERSION NOT CONFIRMED'}"
        )
        if isinstance(capabilities, list):
            _safe_print("    capabilities: " + ", ".join(str(item) for item in capabilities))
            for capability in capabilities:
                modes = row["capability_execution_modes"].get(capability, [])
                requirement = row["sandbox_requirements"].get(
                    capability, "no execution mode registered"
                )
                _safe_print(
                    f"    {capability}: execution {', '.join(modes) or 'unknown'}; "
                    f"sandbox requirement: {requirement}"
                )
        _safe_print(f"    sandbox requirement: {row['sandbox_requirement']}")
        if row["detail"]:
            _safe_print(f"    {row['detail']}")
    clang_status_map = {
        "completed": "AVAILABLE",
        "partial": "PARTIAL",
        "unavailable": "UNAVAILABLE",
        "incompatible": "WRONG_VERSION",
        "unsupported": "UNSUPPORTED",
        "failed": "FAILED",
    }
    clang_availability = clang_status_map.get(clang_status.status, clang_status.status.upper())
    _safe_print(f"  Clang semantic analyzer: {clang_availability}")
    _safe_print(f"  LLVM/Clang version: {clang_status.version or 'NOT DETECTED'}")
    _safe_print(f"  Clang detail: {clang_status.detail}")
    _safe_print(
        "  Ghidra: "
        f"{'PRESENT' if ghidra_install_present else 'NOT FOUND'}; "
        f"version {ghidra_version or 'NOT DETECTED'} [{ghidra_version_compatibility}]"
    )
    _safe_print(
        "  Headless Analyzer: " + ("PRESENT" if ghidra_launcher is not None else "NOT FOUND")
    )
    _safe_print(
        "  Ghidra Java runtime: "
        + (
            f"{ghidra_java_version} [{ghidra_java_executable}] [{ghidra_java_compatibility}]"
            if ghidra_java_version and ghidra_java_executable
            else "EXECUTABLE PRESENT; VERSION NOT CONFIRMED"
            if ghidra_java_executable
            else "NOT FOUND"
            if ghidra_java_check_performed
            else "NOT PROBED"
        )
    )
    _safe_print("  Ghidra adapter: ADAPTER AVAILABLE; live validation NOT RUN")
    _safe_print(f"  Ghidra detail: {ghidra.detail}")
    rtl_availability, rtl_backend, rtl_version, verible_status = inspect_rtl_backend()
    _safe_print(f"RTL analyzer: {rtl_availability}")
    _safe_print(f"  backend: {rtl_backend}")
    _safe_print(f"  version: {rtl_version}")
    _safe_print(f"  Verible parser: {verible_status}")
    antlr_summary = antlr_readiness["summary"]["status"]
    _safe_print(f"ANTLR SystemVerilog parser: {antlr_summary}")
    _safe_print(
        "  runtime: "
        f"{antlr_readiness['runtime']['status']} "
        f"({antlr_readiness['runtime']['version']})"
    )
    _safe_print(
        "  generated parser: "
        f"{antlr_readiness['generated_parser']['status']} "
        f"({antlr_readiness['generated_parser']['version']})"
    )
    _safe_print(f"  Java generator runtime: {antlr_readiness['java']['status']} [DEVELOPER_ONLY]")
    _safe_print(f"  ANTLR generator: {antlr_readiness['generator']['status']} [DEVELOPER_ONLY]")
    _safe_print(
        "Formal validation readiness: "
        f"{formal_readiness['readiness_summary']} (live validation reported separately)"
    )
    formal_solver_rows = formal_readiness.get("solvers")
    if isinstance(formal_solver_rows, dict):
        for solver_name in ("z3", "cvc5"):
            solver_row = formal_solver_rows.get(solver_name)
            if not isinstance(solver_row, dict):
                continue
            binary_stage = solver_row.get("binary", {})
            adapter_stage = solver_row.get("adapter", {})
            live_stage = solver_row.get("live_validation", {})
            if not all(
                isinstance(stage, dict) for stage in (binary_stage, adapter_stage, live_stage)
            ):
                continue
            _safe_print(
                f"  {solver_name}: binary {binary_stage.get('status')} "
                f"({binary_stage.get('version') or 'version unconfirmed'}); "
                f"adapter {adapter_stage.get('status')}; "
                f"live validation {live_stage.get('status')}; "
                f"summary {solver_row.get('summary_status')}"
            )
    sby_readiness = formal_readiness.get("symbiyosys")
    if isinstance(sby_readiness, dict):
        yosys_stage = sby_readiness.get("yosys", {})
        sby_stage = sby_readiness.get("sby", {})
        toolchain_stage = sby_readiness.get("toolchain_root", {})
        sby_solvers = sby_readiness.get("solvers", {})
        adapter_stage = sby_readiness.get("adapter", {})
        live_stage = sby_readiness.get("live_validation", {})
        if all(
            isinstance(stage, dict)
            for stage in (
                toolchain_stage,
                yosys_stage,
                sby_stage,
                sby_solvers,
                adapter_stage,
                live_stage,
            )
        ):
            _safe_print("  SymbiYosys readiness stages:")
            _safe_print(f"    toolchain root: {toolchain_stage.get('status')}")
            _safe_print(
                f"    Yosys binary: {yosys_stage.get('status')} "
                f"({yosys_stage.get('version') or 'version unconfirmed'})"
            )
            _safe_print(
                f"    SBY binary: {sby_stage.get('status')} "
                f"({sby_stage.get('version') or 'version unconfirmed'})"
            )
            for solver_name in ("z3", "cvc5"):
                solver_stage = sby_solvers.get(solver_name)
                if isinstance(solver_stage, dict):
                    _safe_print(
                        f"    {solver_name} binary: {solver_stage.get('status')} "
                        f"({solver_stage.get('version') or 'version unconfirmed'})"
                    )
            _safe_print(
                f"    adapter: {adapter_stage.get('status')}; "
                f"live validation: {live_stage.get('status')}; "
                f"summary: {sby_readiness.get('summary_status')}"
            )
    python_packages = formal_readiness.get("python_packages")
    if isinstance(python_packages, dict):
        pysmt_package = python_packages.get("PySMT")
        if isinstance(pysmt_package, dict):
            _safe_print(
                "  PySMT package: "
                f"{pysmt_package.get('status')} "
                f"({pysmt_package.get('version') or 'not installed'}); "
                f"adapter {pysmt_package.get('adapter_status')}"
            )
    spin_readiness = formal_readiness.get("promela_spin")
    if isinstance(spin_readiness, dict):
        spin_binary = spin_readiness.get("binary", {})
        spin_adapter = spin_readiness.get("adapter", {})
        compiler_stage = spin_readiness.get("c_compiler", {})
        spin_live = spin_readiness.get("live_validation", {})
        if all(
            isinstance(stage, dict)
            for stage in (spin_binary, spin_adapter, compiler_stage, spin_live)
        ):
            _safe_print(
                "  SPIN: "
                f"binary {spin_binary.get('status')} "
                f"({spin_binary.get('version') or 'version unconfirmed'}); "
                f"adapter {spin_adapter.get('status')}; "
                f"C compiler {compiler_stage.get('status')} "
                f"({compiler_stage.get('name') or 'not found'}); "
                f"live validation {spin_live.get('status')}; "
                f"summary {spin_readiness.get('summary_status')}"
            )
    opa = inspect_opa()
    _safe_print(f"OPA/Rego: {'AVAILABLE' if opa.available else 'UNAVAILABLE'}")
    _safe_print(f"OPA version: {opa.version or 'NOT DETECTED'}")
    _safe_print("policy engine: optional")
    _safe_print(
        "ESP-IDF lockfile parser: "
        + (
            "AVAILABLE (PyYAML)"
            if lock_parser_available()
            else "NOT INSTALLED; use vigil-fuse[esp-idf]"
        )
    )
    ps = powershell_executable()
    if platform.system().casefold() == "windows":
        _safe_print(f"PowerShell: {ps or 'NOT FOUND'}")
    _safe_print(doctor_text(reasoning_config, reasoning_status), end="")
    _safe_print("Core scanner: AVAILABLE")
    _safe_print(
        "Native rule execution: isolated subprocess, "
        f"{DEFAULT_RULE_TIMEOUT_SECONDS:g} seconds per rule and input"
    )
    _safe_print("Support matrix:")
    for capability in support_matrix()["capabilities"]:
        _safe_print(f"  {capability['id']}: {capability['label']} - {capability['scope']}")
    return 0


def _setup(
    *,
    mode: str,
    dry_run: bool,
    upgrade: bool,
    yes: bool,
) -> int:
    if mode == "minimal":
        valid = sys.version_info >= (3, 11)
        _safe_print(
            f"CORE Python {platform.python_version()}: {'AVAILABLE' if valid else 'WRONG_VERSION'}"
        )
        _safe_print(f"CORE {PRODUCT_NAME} package: AVAILABLE")
        _safe_print("Python runtime dependencies: none")
        if dry_run:
            _safe_print("Dry run complete. No downloads or machine changes were made.")
        return 0 if valid else 1

    if mode == "research":
        _safe_print("RESEARCH Python packages:")
        for package, import_name in (
            ("jsonschema", "jsonschema"),
            ("matplotlib", "matplotlib"),
            ("psutil", "psutil"),
        ):
            _safe_print(
                f"  {package}: {'AVAILABLE' if importlib.util.find_spec(import_name) else 'MISSING'}"
            )
        for line in setup_plan("RESEARCH"):
            _safe_print(f"  {line}")
        _safe_print(
            "Install Python research extras with: python -m pip install 'vigil-fuse[research]'"
        )
        _safe_print(
            "Research toolchains are detected only and are never installed by --recommended."
        )
        if dry_run:
            _safe_print("Dry run complete. No downloads or machine changes were made.")
        return 0

    categories = ("RECOMMENDED", "OPTIONAL_HEAVY") if mode == "full" else ("RECOMMENDED",)
    directory = managed_tool_directory()
    plans: list[tuple[str, str]] = []
    checks_by_id = {check.id: check for check in inspect_environment(include_research=False)}
    for category in categories:
        for spec in load_manifest():
            if spec.category != category:
                continue
            check = checks_by_id.get(spec.id)
            if check is not None and check.status == "AVAILABLE" and not upgrade:
                action = f"reuse {check.version} at {check.executable}"
            elif category == "OPTIONAL_HEAVY" or spec.install_method == "manual":
                action = f"manual install, requires separate consent: {spec.download_source}"
            elif (
                check is not None
                and check.status in {"WRONG_VERSION", "BROKEN"}
                and check.executable
            ):
                managed = directory / Path(check.executable).name
                action = (
                    f"replace FUSE-managed copy at {managed}"
                    if managed.resolve() == Path(check.executable).resolve() and upgrade
                    else f"leave existing {check.status.lower()} installation unchanged"
                )
            else:
                asset_key = "/".join(normalize_platform(platform.system(), platform.machine()))
                asset = spec.assets.get(asset_key)
                action = (
                    f"download {asset.version} to {directory} after consent (SHA-256 verified)"
                    if asset
                    else "unsupported platform or architecture; no changes"
                )
            plans.append((spec.display_name, action))

    _safe_print(f"Setup mode: {mode}")
    for name, action in plans:
        _safe_print(f"  {name}: {action}")
    if mode == "full":
        _safe_print(
            "Heavy tools are not auto-installed; use their official installers from the links above."
        )
    if dry_run:
        _safe_print("Dry run complete. No downloads or machine changes were made.")
        return 0

    installable_missing = any(
        checks_by_id.get(spec.id) is not None
        and checks_by_id[spec.id].status in {"MISSING", "UNSUPPORTED"}
        and spec.install_method == "pinned_release"
        and "/".join(normalize_platform(platform.system(), platform.machine())) in spec.assets
        for spec in load_manifest()
        if spec.category == "RECOMMENDED"
    )
    if not installable_missing and not upgrade:
        _safe_print("Recommended tools are already available or require manual installation.")
        return 0
    consent = yes
    if not consent and sys.stdin.isatty():
        try:
            consent = input(
                f"Download missing recommended tools to {directory}? [y/N] "
            ).strip().casefold() in {"y", "yes"}
        except EOFError:
            consent = False
    if not consent:
        _safe_print("No installation performed. Review the plan, then rerun with --yes to consent.")
        return 0

    failed = False
    for name, result in setup_tools("RECOMMENDED", upgrade=upgrade):
        _safe_print(f"  {name}: {result}")
        failed = failed or result.startswith("failed:")
    if mode == "full":
        for name, result in setup_tools("OPTIONAL_HEAVY"):
            _safe_print(f"  {name}: {result}")
    return 1 if failed else 0


def _scan_plan(
    *,
    target: Path,
    profile: str,
    producer_profile: str | None,
    target_label: str | None,
    build_dir: Path | None,
    zephyr_hardening_report: Path | None,
    platformio_config: Path | None,
    platformio_environments: tuple[str, ...],
    compile_commands: Path | None,
    clang_semantic: bool,
    hardware_bom: Path | None,
    hardware_netlist: Path | None,
    vex: Path | None,
    provenance: Path | None,
    sbom: bool,
    vulnerabilities: bool,
    firmware: bool,
    binwalk: bool,
    ghidra: bool,
    ghidra_install_dir: Path | None,
    ghidra_timeout_seconds: int,
    ghidra_language: str | None,
    ghidra_base_address: str | None,
    ghidra_compiler_spec: str | None,
    max_firmware_bytes: int,
    max_discovered_paths: int,
    max_discovered_directories: int,
    max_source_bytes: int,
    max_scan_seconds: int,
    git_history: bool,
    offline_vulnerabilities: bool,
    no_network: bool,
    output_dir: Path,
    output_file: Path | None,
    sbom_input: bool,
    analyzer_sandbox: AnalyzerSandbox | None,
    output_format: str,
    include: tuple[str, ...],
    exclude: tuple[str, ...],
    rule_timeout_seconds: float,
    semgrep_config: Path | None = None,
    codeql_database: Path | None = None,
    iac: bool = False,
    trivy_secrets: bool = False,
    trivy_sca_inventory: bool = False,
    trivy_sca_advisories: bool = False,
    trivy_cache_dir: Path | None = None,
    container_image: str | None = None,
    path_filtered: bool = False,
) -> int:
    validate_rule_timeout(rule_timeout_seconds)
    for name, value, maximum in (
        ("--max-discovered-paths", max_discovered_paths, MAX_CONFIGURABLE_DISCOVERED_PATHS),
        (
            "--max-discovered-directories",
            max_discovered_directories,
            MAX_CONFIGURABLE_DISCOVERED_DIRECTORIES,
        ),
        ("--max-source-bytes", max_source_bytes, MAX_CONFIGURABLE_SOURCE_BYTES),
        ("--max-scan-seconds", max_scan_seconds, MAX_CONFIGURABLE_SCAN_SECONDS),
    ):
        if not 1 <= value <= maximum:
            raise ValueError(f"{name} must be between 1 and {maximum}")
    if not target.exists() or (not target.is_file() and not target.is_dir()):
        raise ValueError(f"Target does not exist or is not a regular file/directory: {target}")
    assert_no_path_aliases(target)
    shareable_target = report_target_label(target, target_label)
    project_identity = inspect_project_identity(
        target,
        max_paths=max_discovered_paths,
        max_directories=max_discovered_directories,
    )
    selected_build_dir = None
    if build_dir is not None:
        if profile not in {"esp-idf", "zephyr"}:
            raise ValueError("--build-dir requires the esp-idf or zephyr profile")
        if not target.is_dir():
            raise ValueError("--build-dir requires a project directory target")
        _, selected_build_dir = resolve_build_dir(target, build_dir)
    selected_hardening_report = None
    if zephyr_hardening_report is not None:
        if profile != "zephyr":
            raise ValueError("--zephyr-hardening-report requires the zephyr profile")
        if build_dir is None:
            raise ValueError("--zephyr-hardening-report requires --build-dir")
        _, selected_hardening_report = resolve_hardening_report_path(
            target, build_dir, zephyr_hardening_report
        )
    platformio_inventory = inspect_platformio(
        target,
        selected_environments=platformio_environments,
        config_path=platformio_config,
    )
    compilation_database = inspect_compilation_database(
        target,
        database_path=compile_commands,
    )
    kind = (
        "sbom"
        if sbom_input
        else "firmware-image"
        if firmware
        else "directory"
        if target.is_dir()
        else "file"
    )
    plan_preview_seconds = min(15, max_scan_seconds)
    sbom_too_large = sbom_input and target.stat().st_size > MAX_SBOM_DETECTION_BYTES
    firmware_too_large = (
        firmware and target.is_file() and target.stat().st_size > max_firmware_bytes
    )
    framework_hints: list[_FrameworkHint] = [
        {"name": name, "evidence": list(evidence)}
        for name, evidence in detect_project_frameworks(target)
    ]
    discovery_preview: DiscoveryPreview | None = None
    if not sbom_input and not firmware:
        discovery_preview = preview_discovery(
            target,
            profile,
            include,
            exclude,
            budget_seconds=plan_preview_seconds,
            max_discovered_paths=max_discovered_paths,
            max_discovered_directories=max_discovered_directories,
        )
    available = {
        name: _optional_analyzer_available(name, analyzer_sandbox, target=target)
        for name in ("syft", "osv-scanner", "binwalk", "gitleaks")
    }

    def unavailable_reason(name: str, host_message: str) -> str:
        return (
            host_message if analyzer_sandbox is None else analyzer_sandbox.unavailable_reason(name)
        )

    native_supported = (
        bool(discovery_preview["files_selected"])
        or not bool(discovery_preview["discovery_complete"])
        if discovery_preview is not None
        else not sbom_input and not firmware and get_profile(profile).supports(target)
    )
    stages: list[_PlanStage] = [
        {
            "name": "fuse-native",
            "requested": True,
            "status": "planned" if native_supported else "skipped",
            "reason": (
                "discovery preview was incomplete; matching source files may remain"
                if discovery_preview is not None
                and not discovery_preview["files_selected"]
                and not discovery_preview["discovery_complete"]
                else "selected source/configuration files"
                if native_supported
                else "no files match the active source profile and path filters"
                if discovery_preview is not None
                else "SBOM and firmware inputs use specialized stages"
                if sbom_input or firmware
                else "no native profile selects this file type"
            ),
        },
        {
            "name": "hardware-inventory",
            "requested": True,
            "status": "planned" if kind != "sbom" else "skipped",
            "reason": "filename-based inventory of recognized hardware artifacts",
        },
    ]
    if kind == "directory":
        netlist_count = (
            discovery_preview.get("hardware_category_counts", {}).get("netlist", 0)
            if discovery_preview is not None
            else 0
        )
        netlist_stage_requested = hardware_netlist is not None or bool(netlist_count)
        stages.extend(
            (
                {
                    "name": "firmware-candidate-inventory",
                    "requested": True,
                    "status": "planned",
                    "reason": "records candidate filenames, extensions, and sizes without reading binary contents",
                },
                {
                    "name": "github-actions-static",
                    "requested": True,
                    "status": "planned"
                    if (target / ".github" / "workflows").is_dir()
                    else "skipped",
                    "reason": "checks exact write-all permissions, mutable non-SHA action refs, privileged pull_request_target head checkout, and selected untrusted event fields interpolated into step run scripts without executing workflows",
                },
                {
                    "name": "kicad-netlist-static",
                    "requested": netlist_stage_requested,
                    "status": "planned" if netlist_stage_requested else "skipped",
                    "reason": (
                        "inspects a selected KiCad XML netlist for debug-labeled nets connected to connector candidates"
                        if hardware_netlist is not None
                        else "auto-selects one detected electronic netlist"
                        if netlist_count == 1
                        else "select a netlist with --hardware-netlist because multiple design variants were detected"
                        if netlist_count > 1
                        else "no electronic netlist was detected"
                    ),
                },
            )
        )
    if build_dir is not None:
        stages.append(
            {
                "name": "platform-build-context",
                "requested": True,
                "status": "planned",
                "reason": (
                    f"inspect selected {profile} build output without invoking its build system"
                ),
            }
        )
        if profile == "zephyr":
            stages.append(
                {
                    "name": "zephyr-hardenconfig",
                    "requested": zephyr_hardening_report is not None,
                    "status": "planned" if zephyr_hardening_report is not None else "skipped",
                    "reason": (
                        "imports the selected JSON emitted by Zephyr hardenconfig; no Zephyr command is run"
                        if zephyr_hardening_report is not None
                        else "optional; export JSON with HARDENCONFIG_JSON and pass --zephyr-hardening-report"
                    ),
                }
            )
    stages.append(
        {
            "name": "platformio-environment-matrix",
            "requested": True,
            "status": "planned" if platformio_inventory.status != "not-detected" else "skipped",
            "reason": (
                f"indexes {len(platformio_inventory.environments)} declared environment(s) without invoking PlatformIO"
                if platformio_inventory.status != "not-detected"
                else "no platformio.ini was detected"
            ),
        }
    )
    stages.append(
        {
            "name": "compilation-database-index",
            "requested": compile_commands is not None
            or compilation_database.status != "not-detected",
            "status": "planned" if compilation_database.status != "not-detected" else "skipped",
            "reason": (
                "indexes translation-unit and compiler metadata; compiler commands are never executed"
                if compilation_database.status != "not-detected"
                else "no compile_commands.json was detected or selected"
            ),
        }
    )
    stages.append(
        {
            "name": "hardware-bom-import",
            "requested": hardware_bom is not None,
            "status": "planned" if hardware_bom is not None else "skipped",
            "reason": (
                "imports a selected CSV or TSV into a CycloneDX hardware bill of materials"
                if hardware_bom is not None
                else "optional; select a BOM with --hardware-bom"
            ),
        }
    )
    stages.append(
        {
            "name": "cyclonedx-vex-context",
            "requested": vex is not None,
            "status": "planned" if vex is not None else "skipped",
            "reason": (
                "imports exact product, package PURL, and advisory matches as review metadata"
                if vex is not None
                else "optional; pass --vex together with --product-purl"
            ),
        }
    )
    stages.append(
        {
            "name": "slsa-subject-digest-check",
            "requested": provenance is not None,
            "status": "planned" if provenance is not None else "skipped",
            "reason": (
                "compares a supplied statement subject digest with the selected firmware image; no signature trust is asserted"
                if provenance is not None
                else "optional; pass --provenance with --firmware"
            ),
        }
    )
    if profile == "esp-idf":
        lockfile = target / "dependencies.lock" if target.is_dir() else None
        lock_exists = bool(lockfile and (lockfile.exists() or lockfile.is_symlink()))
        lock_is_link = bool(lockfile and lockfile.is_symlink())
        stages.append(
            {
                "name": "esp-idf-dependencies",
                "requested": True,
                "status": (
                    "skipped"
                    if not lock_exists
                    else "partial"
                    if lock_is_link
                    else "planned"
                    if lock_parser_available()
                    else "unavailable"
                ),
                "reason": (
                    "no project dependencies.lock was detected"
                    if not lock_exists
                    else "symbolic-link lockfiles are not followed"
                    if lock_is_link
                    else "optional parser is available; resolved metadata will be inventoried without running the component manager"
                    if lock_parser_available()
                    else "install the optional PyYAML parser with vigil-fuse[esp-idf]"
                ),
            }
        )
    if sbom_too_large:
        stages.append(
            {
                "name": "sbom-input",
                "requested": True,
                "status": "unsupported",
                "reason": "SBOM exceeds the 50 MiB parse and hash limit",
            }
        )
    if sbom or vulnerabilities:
        stages.append(
            {
                "name": "syft",
                "requested": bool(sbom or vulnerabilities) and not sbom_input,
                "status": "skipped"
                if sbom_input
                else "planned"
                if available["syft"]
                else "unavailable",
                "reason": "supplied SBOM is too large to process"
                if sbom_too_large
                else "local component inventory; not needed for a supplied SBOM"
                if sbom_input
                else "optional local component inventory"
                if available["syft"]
                else unavailable_reason(
                    "syft", "Install Syft to generate a local component inventory."
                ),
            }
        )
    if vulnerabilities:
        stages.append(
            {
                "name": "osv-scanner",
                "requested": True,
                "status": "skipped"
                if sbom_too_large
                else "planned"
                if available["osv-scanner"]
                else "unavailable",
                "reason": "input SBOM exceeds 50 MiB and will not be parsed"
                if sbom_too_large
                else "strict offline mode"
                if no_network
                else "offline database mode"
                if offline_vulnerabilities
                else "network lookup may occur"
                if available["osv-scanner"]
                else unavailable_reason("osv-scanner", "Install OSV-Scanner to match advisories."),
            }
        )
    if firmware:
        stages.append(
            {
                "name": "firmware-input",
                "requested": True,
                "status": "unsupported"
                if firmware_too_large or not target.is_file()
                else "planned",
                "reason": (
                    f"image is {target.stat().st_size} bytes, above the configured {max_firmware_bytes}-byte limit; it will not be hashed"
                    if firmware_too_large
                    else "Ghidra and Binwalk require one regular file input"
                    if not target.is_file()
                    else f"input size is capped at {max_firmware_bytes} bytes before hashing"
                ),
            }
        )
    if binwalk:
        stages.append(
            {
                "name": "binwalk",
                "requested": True,
                "status": "skipped"
                if firmware_too_large
                else "planned"
                if available["binwalk"]
                else "unavailable",
                "reason": "firmware input exceeded its size limit"
                if firmware_too_large
                else "signature identification only; extraction is not run"
                if available["binwalk"]
                else unavailable_reason(
                    "binwalk", "Install Binwalk to identify firmware signatures."
                ),
            }
        )
    ghidra_probe = inspect_ghidra(ghidra_install_dir, target=target) if ghidra else None
    ghidra_stage_status: _PlanStageStatus = "skipped"
    ghidra_stage_reason = "optional; select one executable with --ghidra"
    if ghidra:
        if analyzer_sandbox is not None:
            ghidra_stage_status = "unsupported"
            ghidra_stage_reason = (
                "Docker sandbox mode has no Ghidra image adapter; host fallback is disabled"
            )
        elif not target.is_file():
            ghidra_stage_status = "unsupported"
            ghidra_stage_reason = "Ghidra accepts one executable or firmware file, not a directory"
        elif firmware_too_large:
            ghidra_stage_status = "unsupported"
            ghidra_stage_reason = "input exceeds the active firmware input size cap"
        elif ghidra_probe is not None and ghidra_probe.status != "available":
            ghidra_stage_status = ghidra_probe.status
            ghidra_stage_reason = ghidra_probe.detail
        else:
            binary_input = detect_binary_input(target)
            if binary_input is None and not (ghidra_language and ghidra_base_address):
                ghidra_stage_status = "unsupported"
                ghidra_stage_reason = (
                    "input is not ELF, PE, or Mach-O; raw firmware needs --ghidra-language "
                    "and --ghidra-base-address"
                )
            elif binary_input is not None and any(
                value is not None
                for value in (ghidra_language, ghidra_base_address, ghidra_compiler_spec)
            ):
                ghidra_stage_status = "unsupported"
                ghidra_stage_reason = "raw-binary options only apply to an unrecognized raw input"
            else:
                ghidra_stage_status = "planned"
                ghidra_stage_reason = (
                    f"Ghidra {ghidra_probe.version if ghidra_probe else '12.2'} with a "
                    f"{ghidra_timeout_seconds}-second wall-time cap; no analysis runs in plan mode"
                )
    stages.append(
        {
            "name": "ghidra",
            "requested": ghidra,
            "status": ghidra_stage_status,
            "reason": ghidra_stage_reason,
        }
    )
    if git_history:
        repository_root = False
        git_available = resolve_host_executable("git", target=target) is not None
        if target.is_dir():
            git = resolve_host_executable("git", target=target)
            if git is not None:
                try:
                    root_result = subprocess.run(
                        [git, "rev-parse", "--show-toplevel"],
                        cwd=target,
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    repository_root = (
                        root_result.returncode == 0
                        and Path(root_result.stdout.strip()).resolve() == target.resolve()
                    )
                except (OSError, subprocess.TimeoutExpired):
                    repository_root = False
        stages.append(
            {
                "name": "gitleaks-history",
                "requested": True,
                "status": (
                    "planned"
                    if available["gitleaks"] and git_available and repository_root
                    else "unavailable"
                    if not available["gitleaks"]
                    else "unavailable"
                    if not git_available
                    else "skipped"
                ),
                "reason": (
                    unavailable_reason(
                        "gitleaks", "Install Gitleaks to run the requested history scan"
                    )
                    if not available["gitleaks"]
                    else "install Git to inspect repository history"
                    if not git_available
                    else "select the repository-root directory to scan Git history"
                    if not repository_root
                    else "redacted scan of commits reachable from HEAD; shallow histories are marked partial"
                ),
            }
        )

    for name, tool, requested, host_only in (
        ("semgrep", "semgrep", semgrep_config is not None, True),
        ("codeql", "codeql", codeql_database is not None, True),
        ("trivy-config", "trivy", iac, False),
        ("trivy-secrets", "trivy", trivy_secrets, False),
        ("trivy-sca", "trivy", trivy_sca_inventory or trivy_sca_advisories, False),
        ("trivy-image", "trivy", container_image is not None, True),
    ):
        status: _PlanStageStatus = "skipped"
        reason = "Not requested."
        if requested:
            if path_filtered and name != "trivy-image":
                reason = "This adapter cannot preserve the requested FUSE path filters."
            elif host_only and analyzer_sandbox is not None and name != "semgrep":
                reason = "This adapter cannot run in the selected Docker analyzer sandbox."
            elif not host_only and analyzer_sandbox is None:
                reason = "This adapter requires the no-network Docker analyzer sandbox."
            elif no_network and (
                name in {"codeql", "trivy-image"}
                or (name == "semgrep" and analyzer_sandbox is None)
            ):
                reason = "Strict host network isolation is unavailable; the adapter will not run."
            else:
                installed = _optional_analyzer_available(tool, analyzer_sandbox, target=target)
                if name == "trivy-sca" and trivy_cache_dir is None:
                    installed = False
                status = "planned" if installed else "unavailable"
                reason = (
                    "Offline vulnerability scan over Trivy-recognized local manifests using the supplied cache; build inclusion and reachability remain unknown."
                    if installed and name == "trivy-sca"
                    else "A local Trivy vulnerability database cache must be supplied with --trivy-cache-dir."
                    if name == "trivy-sca" and trivy_cache_dir is None
                    else "Explicit bounded analysis; coverage and applicability require review."
                    if installed
                    else "The configured optional analyzer is unavailable."
                )
        stages.append({"name": name, "requested": requested, "status": status, "reason": reason})

    cyber_physical_hints = (
        frontier_hints(
            discovery_preview["selected_files_sample"],
            discovery_preview["unsupported_file_types"],
            discovery_preview["hardware_category_counts"],
            has_bom=hardware_bom is not None,
            has_netlist=hardware_netlist is not None,
        )
        if discovery_preview is not None
        else []
    )
    if clang_semantic:
        compilation_ready = compilation_database.status in {"indexed", "partial"}
        stages.append(
            {
                "name": "clang-semantic",
                "requested": True,
                "status": "planned" if compilation_ready else "unavailable",
                "reason": (
                    "explicit compilation database selected; commands remain data and are not executed"
                    if compilation_ready
                    else "the selected compilation database could not be indexed"
                ),
            }
        )

    producer_federation = None
    if producer_profile is not None:
        producer_target_kind = (
            kind
            if kind in {"sbom", "firmware-image", "directory"}
            else "source-file"
            if get_profile(profile).supports(target)
            else "unsupported-file"
        )
        producer_federation = _producer_route_plan(
            profile=producer_profile,
            target_kind=producer_target_kind,
            analyzer_sandbox=analyzer_sandbox,
            ghidra_install_dir=ghidra_install_dir,
            semgrep_config=semgrep_config,
            codeql_database=codeql_database,
            container_image=container_image,
            git_history=git_history,
            trivy_cache_dir=trivy_cache_dir,
            target=target,
        )

    plan: _ScanPlan = {
        "target": shareable_target,
        "target_kind": kind,
        "profile": profile,
        "project_identity": project_identity.to_dict(),
        "analyzer_execution": (
            "host tools run with the current user's permissions; external analyzers are unsandboxed"
            if analyzer_sandbox is None
            else "Docker images are digest-pinned and local-only; containers have no network by default and do not fall back to host tools"
        ),
        "selected_build_dir": selected_build_dir,
        "selected_zephyr_hardening_report": selected_hardening_report,
        "detected_frameworks": framework_hints,
        "framework_hints_are_advisory": True,
        "frontier_hints": cyber_physical_hints,
        "frontier_hints_note": (
            "Advisory filename evidence only; selected-file samples are capped at 100. "
            "An absent hint is not proof of absence, and scan does not run these commands."
        ),
        "build_context": {
            "platformio": {
                "status": platformio_inventory.status,
                "path": platformio_inventory.path,
                "default_environments": list(platformio_inventory.default_environments),
                "selected_environments": list(platformio_inventory.selected_environments),
                "selection_source": platformio_inventory.selection_source,
                "environment_count": len(platformio_inventory.environments),
            },
            "compilation_database": {
                "status": compilation_database.status,
                "path": compilation_database.path,
                "context_id": compilation_database.context_id,
                "selection_source": compilation_database.selection_source,
                "path_case_sensitive": compilation_database.path_case_sensitive,
                "entry_count": compilation_database.entry_count,
                "unique_translation_units": compilation_database.unique_translation_units,
                "compiler_families": compilation_database.compiler_families,
                "source_membership_complete": compilation_database.source_membership_complete,
                "source_count": len(compilation_database.sources),
                "omitted_source_count": compilation_database.omitted_source_count,
            },
        },
        "discovery_preview": discovery_preview,
        "support": capability_for_plan(
            profile,
            sbom_input=sbom_input,
            firmware=firmware,
            ghidra=ghidra,
            ghidra_status=ghidra_stage_status if ghidra else None,
            oversized_sbom=sbom_too_large,
            oversized_firmware=firmware_too_large,
            unsupported_input=(
                not target.is_dir()
                and not sbom_input
                and not firmware
                and not get_profile(profile).supports(target)
            ),
        ),
        "stages": stages,
        "reports_directory": str(output_dir) if output_file is None else None,
        "report_file": str(output_file) if output_file is not None else None,
        "network": "blocked for vulnerability lookup"
        if no_network
        else "offline vulnerability database"
        if offline_vulnerabilities
        else "OSV network lookup may occur"
        if vulnerabilities
        else "no networked stage requested",
        "resource_limits": {
            "discovered_paths": max_discovered_paths,
            "discovered_directories": max_discovered_directories,
            "source_bytes": max_source_bytes,
            "firmware_image_bytes": max_firmware_bytes,
            "elapsed_seconds": max_scan_seconds,
            "native_rule_seconds_per_input": rule_timeout_seconds,
            "plan_preview_seconds": plan_preview_seconds,
        },
        "executed": False,
        "producer_federation": producer_federation,
    }
    if output_format == "json":
        _safe_print(json.dumps(plan, indent=2, ensure_ascii=True))
    elif output_format == "sarif":
        raise ValueError("--format sarif is not available with --plan; use text or json")
    else:
        _safe_print(f"{PRODUCT_NAME} scan plan for {plan['target']} ({kind}, profile: {profile})")
        _safe_print("No analyzer ran; this is a bounded path and metadata preview.")
        _safe_print(
            "Project identity: "
            f"{project_identity.primary_type}"
            + (f" ({project_identity.subtype})" if project_identity.subtype else "")
            + f" / {project_identity.confidence} confidence; advisory recommendations only"
        )
        _safe_print(
            "  Domain evidence scores: "
            + ", ".join(f"{name}={score:.3f}" for name, score in project_identity.domains.items())
        )
        for signal in project_identity.supporting_signals:
            _safe_print(f"  Evidence: {signal}")
        for limitation in project_identity.limitations:
            _safe_print(f"  Identity limitation: {limitation}")
        for name in project_identity.recommended_stages:
            _safe_print(f"  Recommended stage: {name}")
        for name in project_identity.optional_stages:
            _safe_print(f"  Optional stage: {name}")
        _safe_print(f"Optional analyzer execution: {plan['analyzer_execution']}")
        _safe_print(
            "Framework hints: "
            + (
                ", ".join(
                    f"{item['name']} ({'; '.join(item['evidence'])})" for item in framework_hints
                )
                if framework_hints
                else "none detected"
            )
        )
        if platformio_inventory.status != "not-detected":
            _safe_print(
                f"PlatformIO environments: {len(platformio_inventory.environments)} found; "
                f"selected: {', '.join(platformio_inventory.selected_environments) or 'none'}"
            )
            _safe_print("  PlatformIO commands will not run.")
        if compilation_database.status != "not-detected":
            _safe_print(
                f"Compilation database: {compilation_database.unique_translation_units} unique "
                f"translation unit(s); commands will not run."
            )
        _safe_print(f"Selected profile controls analyzer routing: {profile}")
        if producer_federation is not None:
            _safe_print(
                f"Evidence producer profile: {producer_profile} (route plan only; existing analyzer options control execution)"
            )
            routes = producer_federation.get("routes")
            if isinstance(routes, list):
                for route in routes:
                    if isinstance(route, dict):
                        _safe_print(
                            f"  {route.get('capability', 'unknown')}: "
                            f"{route.get('producer') or 'none'} / {route.get('status', 'unknown')}"
                            + (f" ({route['reason']})" if route.get("reason") else "")
                        )
        for hint in cyber_physical_hints:
            _safe_print(
                f"Experimental command available: {hint['name']} ({'; '.join(hint['evidence'])})"
            )
        _safe_print(plan["frontier_hints_note"])
        if discovery_preview is not None:
            _safe_print(
                "Discovery preview: "
                f"{discovery_preview['files_discovered']} supported, "
                f"{discovery_preview['files_selected']} selected, "
                f"{discovery_preview['files_filtered']} path-filtered; "
                f"complete: {'yes' if discovery_preview['discovery_complete'] else 'no'}"
            )
            unsupported = discovery_preview["unsupported_file_types"]
            if unsupported:
                _safe_print(
                    "File types not selected by this source profile: "
                    + ", ".join(f"{kind}={count}" for kind, count in unsupported.items())
                )
            if discovery_preview["files_filtered"] > 0:
                _safe_print(f"Files filtered by path policy: {discovery_preview['files_filtered']}")
            samples = discovery_preview["selected_files_sample"]
            if samples:
                _safe_print(f"Selected files: {discovery_preview['files_selected']}")
                if discovery_preview["selected_files_omitted"]:
                    _safe_print(
                        f"  (showing first 10 of {discovery_preview['files_selected']} files)"
                    )
                    for path in samples[:10]:
                        _safe_print(f"  {path}")
                else:
                    for path in samples[:10]:
                        _safe_print(f"  {path}")
                    if len(samples) > 10:
                        _safe_print(f"  ... {len(samples) - 10} more")
            if discovery_preview["hardware_artifact_count"]:
                _safe_print(
                    f"Hardware artifacts detected by filename: {discovery_preview['hardware_artifact_count']}"
                )
                for category, count in discovery_preview["hardware_category_counts"].items():
                    _safe_print(f"  {category}: {count}")
        _safe_print(
            f"Support: {plan['support']['label']} / {plan['support']['status']} "
            f"({plan['support']['capability_id']})"
        )
        for stage in stages:
            suffix = f" ({stage['reason']})" if stage.get("reason") else ""
            _safe_print(f"  {stage['name']}: {stage['status']}{suffix}")
        _safe_print(
            f"Reports directory: {output_dir}"
            if output_file is None
            else f"Report file: {output_file}"
        )
        if selected_build_dir is not None:
            _safe_print(f"Selected build directory: {selected_build_dir}")
        if selected_hardening_report is not None:
            _safe_print(f"Selected Zephyr hardening report: {selected_hardening_report}")
        _safe_print(f"Network: {plan['network']}")
        _safe_print(
            "Resource caps: "
            f"{max_discovered_paths} paths, {max_discovered_directories} directories, "
            f"{max_source_bytes // (1024 * 1024)} MiB of source, "
            f"{max_firmware_bytes // (1024 * 1024)} MiB per firmware image, "
            f"{rule_timeout_seconds:g} seconds per rule/input, {max_scan_seconds} seconds total"
        )
    return 0


def _annotate_analyzer_execution_status(analyzer: AnalyzerStatus, tool: str) -> AnalyzerStatus:
    """Retain sandbox mode and network policy for incomplete tool outcomes."""
    if analyzer.status not in {"completed", "partial", "failed", "timeout"}:
        return analyzer
    execution_detail = analyzer_execution_detail(tool)
    if execution_detail is None:
        return analyzer
    return replace(
        analyzer,
        detail=f"{analyzer.detail or ''} {execution_detail}".strip(),
    )


def _analyze_with_optional_tools(
    result: ScanResult,
    target: Path,
    output_dir: Path,
    *,
    sbom: bool,
    vulnerabilities: bool,
    firmware: bool,
    firmware_image: bool,
    ghidra: bool,
    ghidra_install_dir: Path | None,
    ghidra_timeout_seconds: int,
    ghidra_language: str | None,
    ghidra_base_address: str | None,
    ghidra_compiler_spec: str | None,
    offline_vulnerabilities: bool,
    git_history: bool = False,
    no_network: bool = False,
    osv_no_network: bool | None = None,
    sbom_input: bool = False,
    semgrep_config: Path | None = None,
    codeql_database: Path | None = None,
    codeql_queries: Path | None = None,
    iac: bool = False,
    trivy_secrets: bool = False,
    trivy_sca_inventory: bool = False,
    trivy_sca_advisories: bool = False,
    trivy_cache_dir: Path | None = None,
    container_image: str | None = None,
    path_filtered: bool = False,
    docker_sandbox: bool = False,
    event_tracker: ScanEventTracker | None = None,
    scanner_config: ScanConfig | None = None,
) -> ScanResult:
    if (
        scanner_config is not None
        and scanner_config.scanner_policy_explicit
        and scanner_config.scanner.network_access == "deny"
    ):
        no_network = True
        osv_no_network = True
        offline_vulnerabilities = True

    def invoke(adapter_id: str, handler: Callable[[], AdapterResult]) -> AdapterResult:
        scanner_settings = (
            scanner_config.scanner if scanner_config is not None else ScannerRuntimeConfig()
        )
        if no_network or (
            adapter_id == "osv-scanner" and (osv_no_network or offline_vulnerabilities)
        ):
            scanner_settings = replace(scanner_settings, network_access="deny")
        elif scanner_config is None or not scanner_config.scanner_policy_explicit:
            scanner_settings = replace(scanner_settings, network_access="allow")
        authorization = None
        if (
            adapter_id == "osv-scanner"
            and (scanner_config is None or not scanner_config.scanner_policy_explicit)
            and scanner_settings.network_access == "allow"
            and not no_network
            and not osv_no_network
            and not offline_vulnerabilities
        ):
            target_digest = target_path_sha256(target)
            authorization = ExecutionAuthorization(
                authorization_id=f"legacy-osv-network-{target_digest[:20]}",
                approved_by="legacy vulnerability scan request",
                target_identity=target_digest,
                target_path_sha256=target_digest,
                operations=("network",),
            )

        def handler_with_heartbeat() -> AdapterResult:
            if event_tracker is None:
                return handler()
            adapter_started = time.monotonic()

            def emit_heartbeat(_: float, timeout_seconds: float) -> None:
                event_tracker.heartbeat(
                    adapter_id,
                    elapsed_seconds=max(0.0, time.monotonic() - adapter_started),
                    timeout_seconds=timeout_seconds,
                )

            with process_heartbeat_callback(emit_heartbeat):
                return handler()

        return execute_legacy_adapter(
            adapter_id,
            target=target,
            output_dir=output_dir,
            handler=handler_with_heartbeat,
            scanner_settings=scanner_settings,
            adapter_settings=scanner_config.adapter_settings
            if scanner_config is not None
            else None,
            authorization=authorization,
        )

    def adapter_timeout_seconds(adapter_id: str) -> int:
        if scanner_config is None:
            return ScannerRuntimeConfig().timeout_seconds
        adapter_config = scanner_config.adapter(adapter_id)
        if adapter_config is not None and adapter_config.timeout_seconds is not None:
            return adapter_config.timeout_seconds
        return scanner_config.scanner.timeout_seconds

    analyzers = list(result.analyzers)
    findings = list(result.findings)
    artifacts = list(result.artifacts)
    sbom_path: Path | None = None
    components = result.software_components
    inventory_status = result.package_inventory_status
    sbom_too_large = sbom_input and target.stat().st_size > MAX_SBOM_DETECTION_BYTES

    if sbom_input:
        if sbom_too_large:
            inventory_status = "partial"
            if sbom or vulnerabilities:
                analyzers.append(
                    AnalyzerStatus(
                        "syft",
                        "skipped",
                        detail="The supplied SBOM exceeds the 50 MiB limit and will not be parsed or regenerated.",
                    )
                )
            if vulnerabilities:
                analyzers.append(
                    AnalyzerStatus(
                        "osv-scanner",
                        "skipped",
                        detail="The supplied SBOM exceeds the 50 MiB input limit; advisory matching was not run.",
                    )
                )
            if event_tracker is not None and (sbom or vulnerabilities):
                event_tracker.finish_stage(
                    "sbom-inventory",
                    StageStatus.SKIPPED,
                    reason="The supplied SBOM exceeds the 50 MiB input limit.",
                    analyzer="sbom-inventory",
                )
            if event_tracker is not None and vulnerabilities:
                event_tracker.finish_stage(
                    "osv-scanner",
                    StageStatus.SKIPPED,
                    reason="The supplied SBOM exceeds the configured input limit.",
                    analyzer="osv-scanner",
                )
        else:
            sbom_path = target
        if (sbom or vulnerabilities) and not sbom_too_large:
            if event_tracker is not None:
                event_tracker.start_stage(
                    "sbom-inventory", "SBOM inventory", analyzer="sbom-inventory"
                )
            inventory_result = read_sbom_components(target)
            components = inventory_result.software_components
            inventory_status = inventory_result.status.status
            analyzers.append(replace(inventory_result.status, name="sbom-inventory"))
            if event_tracker is not None:
                event_tracker.finish_from_analyzer(
                    "sbom-inventory",
                    "SBOM inventory",
                    inventory_result.status.status,
                    detail=inventory_result.status.detail,
                    analyzer="sbom-inventory",
                )
            analyzers.append(
                AnalyzerStatus(
                    "syft",
                    "skipped",
                    detail="The input is already an SBOM; FUSE uses it directly rather than regenerating it.",
                )
            )
    elif path_filtered and (sbom or vulnerabilities):
        inventory_status = "partial"
        if sbom:
            analyzers.append(
                AnalyzerStatus(
                    "syft",
                    "skipped",
                    detail="Dependency inventory cannot preserve the requested FUSE path filters.",
                )
            )
    elif sbom or vulnerabilities:
        if event_tracker is not None:
            event_tracker.start_stage("syft", "Dependency inventory", analyzer="syft")
        syft_result = invoke(
            "syft",
            lambda: generate_sbom(
                target, output_dir, timeout_seconds=adapter_timeout_seconds("syft")
            ),
        )
        analyzers.append(syft_result.status)
        findings.extend(syft_result.findings)
        artifacts.extend(syft_result.artifacts)
        components = syft_result.software_components
        inventory_status = syft_result.status.status
        if syft_result.status.status in {"completed", "partial"} and syft_result.artifacts:
            sbom_path = output_dir / "components.cdx.json"
        if event_tracker is not None:
            event_tracker.finish_from_analyzer(
                "syft",
                "Dependency inventory",
                syft_result.status.status,
                detail=syft_result.status.detail,
                analyzer="syft",
            )

    if vulnerabilities:
        if path_filtered:
            osv_result = None
            analyzers.append(
                AnalyzerStatus(
                    "osv-scanner",
                    "skipped",
                    detail="Dependency advisory scanning cannot preserve the requested FUSE path filters.",
                )
            )
            if event_tracker is not None:
                event_tracker.finish_stage(
                    "osv-scanner",
                    StageStatus.SKIPPED,
                    reason="Dependency advisory scanning cannot preserve the requested FUSE path filters.",
                    analyzer="osv-scanner",
                )
        elif sbom_too_large:
            osv_result = None
        elif firmware_image and sbom_path is None:
            osv_result = None
            analyzers.append(
                AnalyzerStatus(
                    "osv-scanner",
                    "skipped",
                    detail="A firmware-image SBOM is required; Syft did not produce one.",
                )
            )
            if event_tracker is not None:
                event_tracker.finish_stage(
                    "osv-scanner",
                    StageStatus.SKIPPED,
                    reason="A firmware-image SBOM is required; Syft did not produce one.",
                    analyzer="osv-scanner",
                )
        else:
            if event_tracker is not None:
                event_tracker.start_stage(
                    "osv-scanner", "Dependency advisories", analyzer="osv-scanner"
                )
            osv_result = invoke(
                "osv-scanner",
                lambda: scan_vulnerabilities(
                    target,
                    output_dir,
                    sbom_path=sbom_path,
                    offline=offline_vulnerabilities,
                    no_network=no_network if osv_no_network is None else osv_no_network,
                ),
            )
        if osv_result is not None:
            analyzers.append(osv_result.status)
            findings.extend(osv_result.findings)
            artifacts.extend(osv_result.artifacts)
            if event_tracker is not None:
                event_tracker.finish_from_analyzer(
                    "osv-scanner",
                    "Dependency advisories",
                    osv_result.status.status,
                    detail=osv_result.status.detail,
                    analyzer="osv-scanner",
                )

    if firmware:
        firmware_input = next(
            (item for item in analyzers if item.name == "firmware-input"),
            None,
        )
        if firmware_input is not None:
            analyzers.append(
                AnalyzerStatus(
                    "binwalk",
                    "skipped",
                    detail="Firmware input exceeded its configured size limit; signature identification was not run.",
                )
            )
            if event_tracker is not None:
                event_tracker.finish_stage(
                    "binwalk",
                    StageStatus.SKIPPED,
                    reason="Firmware input exceeded its configured size limit.",
                    analyzer="binwalk",
                )
        else:
            if event_tracker is not None:
                event_tracker.start_stage("binwalk", "Firmware identification", analyzer="binwalk")
            binwalk_result = invoke("binwalk", lambda: identify_firmware(target, output_dir))
            analyzers.append(binwalk_result.status)
            findings.extend(binwalk_result.findings)
            artifacts.extend(binwalk_result.artifacts)
            if event_tracker is not None:
                event_tracker.finish_from_analyzer(
                    "binwalk",
                    "Firmware identification",
                    binwalk_result.status.status,
                    detail=binwalk_result.status.detail,
                    analyzer="binwalk",
                )

    if ghidra:
        firmware_input = next(
            (item for item in analyzers if item.name == "firmware-input"),
            None,
        )
        if firmware_input is not None:
            ghidra_result = AdapterResult(
                AnalyzerStatus(
                    "ghidra",
                    "skipped",
                    detail="Firmware input exceeded its configured size limit; Ghidra was not run.",
                )
            )
            if event_tracker is not None:
                event_tracker.finish_stage(
                    "ghidra",
                    StageStatus.SKIPPED,
                    reason="Firmware input exceeded its configured size limit.",
                    analyzer="ghidra",
                )
        else:
            if event_tracker is not None:
                event_tracker.start_stage("ghidra", "Ghidra analysis", analyzer="ghidra")
            ghidra_result = invoke(
                "ghidra",
                lambda: analyze_ghidra(
                    target,
                    output_dir,
                    configured_install_dir=ghidra_install_dir,
                    timeout_seconds=ghidra_timeout_seconds,
                    language=ghidra_language,
                    base_address=ghidra_base_address,
                    compiler_spec=ghidra_compiler_spec,
                ),
            )
        analyzers.append(ghidra_result.status)
        findings.extend(ghidra_result.findings)
        artifacts.extend(ghidra_result.artifacts)
        if event_tracker is not None and firmware_input is None:
            event_tracker.finish_from_analyzer(
                "ghidra",
                "Ghidra analysis",
                ghidra_result.status.status,
                detail=ghidra_result.status.detail,
                analyzer="ghidra",
            )

    if git_history:
        if event_tracker is not None:
            event_tracker.start_stage(
                "gitleaks-history", "Git history analysis", analyzer="gitleaks-history"
            )
        history_result = invoke(
            "gitleaks-history",
            lambda: scan_git_history(
                target, output_dir, timeout_seconds=adapter_timeout_seconds("gitleaks-history")
            ),
        )
        analyzers.append(history_result.status)
        findings.extend(history_result.findings)
        artifacts.extend(history_result.artifacts)
        if event_tracker is not None:
            event_tracker.finish_from_analyzer(
                "gitleaks-history",
                "Git history analysis",
                history_result.status.status,
                detail=history_result.status.detail,
                analyzer="gitleaks-history",
            )

    for name, requested in (
        ("semgrep", semgrep_config is not None),
        ("codeql", codeql_database is not None),
        ("trivy-config", iac),
        ("trivy-secrets", trivy_secrets),
        ("trivy-sca", trivy_sca_inventory or trivy_sca_advisories),
        ("trivy-image", container_image is not None),
    ):
        if not requested:
            continue
        display_name = {
            "semgrep": "Semgrep analysis",
            "codeql": "CodeQL analysis",
            "trivy-config": "IaC analysis",
            "trivy-secrets": "Secret analysis",
            "trivy-sca": "Trivy filesystem SCA",
            "trivy-image": "Container image analysis",
        }[name]
        event_started = False
        if path_filtered and name != "trivy-image":
            detail = "This adapter cannot preserve requested FUSE path filters."
            if name == "trivy-sca":
                skipped_statuses = []
                if trivy_sca_inventory:
                    skipped_statuses.append(
                        AnalyzerStatus("trivy-sca-inventory", "skipped", detail=detail)
                    )
                if trivy_sca_advisories:
                    skipped_statuses.append(
                        AnalyzerStatus("trivy-sca-advisory", "skipped", detail=detail)
                    )
                adapter = AdapterResult(
                    skipped_statuses[0], capability_statuses=tuple(skipped_statuses[1:])
                )
            else:
                adapter = AdapterResult(AnalyzerStatus(name, "skipped", detail=detail))
            if event_tracker is not None:
                event_tracker.finish_stage(
                    name,
                    StageStatus.SKIPPED,
                    reason="This adapter cannot preserve requested FUSE path filters.",
                    analyzer=name,
                )
        elif name in {"codeql", "trivy-image"} and docker_sandbox:
            adapter = AdapterResult(
                AnalyzerStatus(
                    name,
                    "skipped",
                    detail="This host adapter cannot run in the selected Docker analyzer sandbox.",
                )
            )
            if event_tracker is not None:
                event_tracker.finish_stage(
                    name,
                    StageStatus.SKIPPED,
                    reason="This host adapter cannot run in the selected Docker analyzer sandbox.",
                    analyzer=name,
                )
        elif name == "semgrep":
            assert semgrep_config is not None
            if event_tracker is not None:
                event_tracker.start_stage(name, display_name, analyzer=name)
                event_started = True
            adapter = invoke(
                "semgrep",
                lambda: run_semgrep(
                    target, semgrep_config, no_network=no_network, output_dir=output_dir
                ),
            )
        elif name == "codeql":
            assert codeql_database is not None and codeql_queries is not None
            if event_tracker is not None:
                event_tracker.start_stage(name, display_name, analyzer=name)
                event_started = True
            adapter = invoke(
                "codeql",
                lambda: run_codeql(target, codeql_database, codeql_queries, no_network=no_network),
            )
        elif name == "trivy-config":
            if event_tracker is not None:
                event_tracker.start_stage(name, display_name, analyzer=name)
                event_started = True
            adapter = invoke("trivy-config", lambda: run_trivy_config(target))
        elif name == "trivy-secrets":
            if event_tracker is not None:
                event_tracker.start_stage(name, display_name, analyzer=name)
                event_started = True
            adapter = invoke("trivy-secrets", lambda: run_trivy_secrets(target))
        elif name == "trivy-sca":
            if trivy_cache_dir is None:
                adapter = AdapterResult(
                    AnalyzerStatus(
                        "trivy-sca-inventory",
                        "unavailable",
                        detail="An explicit local Trivy database cache is required for offline SCA.",
                    )
                )
            else:
                adapter = invoke(
                    "trivy-sca",
                    lambda: run_trivy_sca(
                        target,
                        cache_dir=trivy_cache_dir,
                        output_dir=output_dir,
                        input_sha256=result.input_manifest_sha256,
                        include_inventory=trivy_sca_inventory,
                        include_advisories=trivy_sca_advisories,
                    ),
                )
        elif no_network:
            adapter = AdapterResult(
                AnalyzerStatus(
                    name,
                    "skipped",
                    detail="Strict host network isolation is unavailable; image scanning was not launched.",
                )
            )
            if event_tracker is not None:
                event_tracker.finish_stage(
                    name,
                    StageStatus.SKIPPED,
                    reason="Strict host network isolation is unavailable; image scanning was not launched.",
                    analyzer=name,
                )
        else:
            assert container_image is not None
            if event_tracker is not None:
                event_tracker.start_stage(name, display_name, analyzer=name)
                event_started = True
            adapter = invoke("trivy-image", lambda: run_trivy_image(container_image, target=target))
        capability_statuses = getattr(adapter, "capability_statuses", ())
        analyzers.extend((adapter.status, *capability_statuses))
        findings.extend(adapter.findings)
        artifacts.extend(adapter.artifacts)
        if event_tracker is not None and event_started:
            event_tracker.finish_from_analyzer(
                name,
                display_name,
                adapter.status.status,
                detail=adapter.status.detail,
                analyzer=name,
            )
        if name in {"trivy-image", "trivy-sca"}:
            merged = {
                (c.source, c.ecosystem, c.name, c.version): c
                for c in (*components, *adapter.software_components)
            }
            if name == "trivy-image" or trivy_sca_inventory:
                inventory_analyzer = next(
                    (
                        item
                        for item in (adapter.status, *capability_statuses)
                        if item.name == "trivy-sca-inventory"
                    ),
                    adapter.status,
                )
                inventory_status = (
                    inventory_analyzer.status
                    if inventory_status == "not-requested"
                    else "completed"
                    if inventory_status == inventory_analyzer.status == "completed"
                    else "partial"
                )
                if len(merged) > 10_000:
                    inventory_status = "partial"
                components = tuple(merged[key] for key in sorted(merged)[:10_000])
    if event_tracker is not None:
        event_tracker.start_stage("evidence-correlation", "Evidence correlation")
    findings = list(correlate_findings(tuple(findings)))
    findings.sort(key=lambda item: (item.file.casefold(), item.start_line or 0, item.rule_id))
    if event_tracker is not None:
        event_tracker.finish_stage("evidence-correlation", StageStatus.COMPLETE)
    analyzer_names = {
        "syft": "syft",
        "osv-scanner": "osv-scanner",
        "binwalk": "binwalk",
        "gitleaks-history": "gitleaks",
    }
    execution_annotated: list[AnalyzerStatus] = []
    for analyzer in analyzers:
        tool = analyzer_names.get(analyzer.name)
        if tool is not None:
            analyzer = _annotate_analyzer_execution_status(analyzer, tool)
        execution_annotated.append(analyzer)
    analyzers = execution_annotated
    return replace(
        result,
        analyzers=tuple(analyzers),
        findings=tuple(findings),
        artifacts=tuple(artifacts),
        software_components=components,
        package_inventory_status=inventory_status,
    )


def _interactive_launch(*, confirm: bool = True) -> int:
    target = Path.cwd()
    if confirm:
        _safe_print("Current folder:", target, file=sys.stderr)
        _safe_print(
            "If this is not your project, open a terminal in the project folder before launching FUSE.",
            file=sys.stderr,
        )
        try:
            answer = input("Run FUSE scan here? [y/N] ").strip().casefold()
        except EOFError:
            answer = ""
        if answer not in {"y", "yes"}:
            _safe_print("Scan cancelled.", file=sys.stderr)
            return 0
    else:
        _safe_print(f"\nScan target: {target}", file=sys.stderr)

    _safe_print("Choose a scan type:", file=sys.stderr)
    _safe_print("  1. Full project scan", file=sys.stderr)
    _safe_print("  2. Profile-specific project scan", file=sys.stderr)
    _safe_print("  3. Project and dependency scan (Syft and OSV-Scanner)", file=sys.stderr)
    _safe_print("  4. Firmware signature scan (Binwalk, no extraction)", file=sys.stderr)
    _safe_print("  5. Ghidra reverse-engineering analysis (one binary)", file=sys.stderr)
    _safe_print("  0. Cancel", file=sys.stderr)
    _safe_print(
        "Ghidra records bounded binary metadata; FUSE checks supported signals in that evidence. "
        "It does not export decompiled pseudocode.",
        file=sys.stderr,
    )
    _safe_print("Run vigil-fuse doctor to check optional tools.", file=sys.stderr)
    try:
        choice = input("Scan type [1-5, 0 to cancel]: ").strip()
    except EOFError:
        choice = "0"
    if choice == "0":
        _safe_print("Scan cancelled.", file=sys.stderr)
        return 0

    scan_args = ["scan", str(target)]
    if choice == "2":
        for index, (name, profile) in enumerate(PROFILES.items(), start=1):
            _safe_print(f"  {index}. {name}: {profile.description}", file=sys.stderr)
        try:
            selected = input(f"Profile [1-{len(PROFILES)}]: ").strip()
        except EOFError:
            selected = ""
        names = tuple(PROFILES)
        if not selected.isdigit() or not 1 <= int(selected) <= len(names):
            _safe_print("Invalid profile selection. Scan cancelled.", file=sys.stderr)
            return 2
        scan_args.extend(["--profile", names[int(selected) - 1]])
    elif choice == "3":
        scan_args.extend(["--sbom", "--vulnerabilities"])
    elif choice in {"4", "5"}:
        label = "Firmware image" if choice == "4" else "Executable or firmware image"
        try:
            entered_path = input(f"{label} path: ").strip().strip('"').strip("'")
        except EOFError:
            entered_path = ""
        if not entered_path:
            _safe_print("Scan cancelled.", file=sys.stderr)
            return 0
        binary = Path(entered_path).expanduser()
        if not binary.is_absolute():
            binary = target / binary
        scan_args = ["scan", str(binary), "--firmware" if choice == "4" else "--ghidra"]
    elif choice != "1":
        _safe_print("Choose a scan type from 0 through 5. Scan cancelled.", file=sys.stderr)
        return 2

    return main(scan_args, _show_banner=False, _prompt_for_pdf=True, _interactive_scan=True)


def _interactive_shell() -> int:
    """Start the FUSE shell without running a scan until requested."""
    from .cliui import run_session

    return run_session(main)


def main(
    argv: list[str] | None = None,
    *,
    _show_banner: bool = True,
    _prompt_for_pdf: bool = False,
    _result_callback: Callable[[ScanResult, Path | None], None] | None = None,
    _interactive_scan: bool = False,
    _event_sink: ScanEventSink | None = None,
) -> int:
    actual_argv = list(argv) if argv is not None else sys.argv[1:]
    if not actual_argv and sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty():
        if _show_banner:
            show_banner()
            if not os.environ.get("CI") and not os.environ.get("GITHUB_ACTIONS"):
                if not user_state.welcome_seen():
                    show_first_run_welcome()
                    user_state.mark_welcome_seen()
        return _interactive_shell()

    parser = _parser()
    args = parser.parse_args(actual_argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "authorize-target":
        try:
            authorized_scope = TargetScope.from_url(args.target)
            document = create_authorization_document(
                args.target,
                args.approved_by,
                expires_at=args.expires_at,
            )
            safe_write_text(args.output, json.dumps(document, sort_keys=True, indent=2) + "\n")
            _safe_print(f"Authorization recorded for {authorized_scope.canonical_target}")
            _safe_print(f"Authorization file: {args.output}")
            return 0
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "validate":
        try:
            scope = TargetScope.from_url(args.target)
            report_path = args.report.expanduser()
            if report_path.is_symlink() or not report_path.is_file():
                raise ValueError("Source report must be a regular, non-symlink file")
            if report_path.stat().st_size > MAX_SOURCE_REPORT_BYTES:
                raise ValueError("Source report exceeds the byte limit")
            report_bytes = report_path.read_bytes()
            source_finding_binding(report_bytes, args.finding)
            if args.plan:
                _safe_print(
                    json.dumps(active_validation_plan(scope, args.finding, args.image), indent=2)
                )
                return 0
            report = decode_evidence_json(report_bytes, MAX_SOURCE_REPORT_BYTES)
            if not isinstance(report, dict):
                raise ValueError("Source report must be a JSON object")
            graph = graph_from_report(report)
            if args.authorization_file is None:
                raise ValueError(
                    "Execution requires --authorization-file; use --plan for an inert plan"
                )
            authorization_path = args.authorization_file.expanduser()
            if authorization_path.is_symlink() or not authorization_path.is_file():
                raise ValueError("Authorization must be a regular, non-symlink file")
            if authorization_path.stat().st_size > MAX_AUTHORIZATION_BYTES:
                raise ValueError("Authorization file exceeds the byte limit")
            document = decode_authorization_document(authorization_path.read_bytes())
            authorization = parse_authorization_document(document, expected_scope=scope)
            artifact_output = args.output.expanduser()
            graph_output = (
                args.graph_output.expanduser()
                if args.graph_output is not None
                else artifact_output.with_name(f"{artifact_output.stem}.graph.json")
            )
            _assert_active_validation_paths_distinct(
                report_path, authorization_path, artifact_output, graph_output
            )
            artifact = execute_active_validation(
                source_report=report_bytes,
                source_finding_id=args.finding,
                scope=scope,
                authorization=authorization,
                image=args.image,
            )
            import_active_validation(graph, artifact)
            safe_write_text(artifact_output, json.dumps(artifact, sort_keys=True, indent=2) + "\n")
            safe_write_text(
                graph_output, json.dumps(graph.to_dict(), sort_keys=True, indent=2) + "\n"
            )
            run_info = artifact.get("run")
            run_status = (
                run_info.get("status", "unknown") if isinstance(run_info, dict) else "unknown"
            )
            _safe_print(f"Active validation status: {run_status}")
            _safe_print(f"Artifact: {args.output}")
            _safe_print(f"Evidence graph: {graph_output}")
            return 0
        except (OSError, PermissionError, ValueError, RuntimeError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "welcome":
        show_banner()
        show_first_run_welcome()
        return 0
    if args.command in {"digital-twin", "flight-bus", "seu", "physical-reachability"}:
        return run_frontier_command(args)
    if args.command == "crypto":
        try:
            return run_crypto_command(args)
        except (OSError, RuntimeError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "inspect":
        try:
            dna = inspect_repository(args.target)
            identity = dna["project_identity"]
            _safe_print(
                json.dumps(
                    {
                        **dna,
                        "project_identity": identity.to_dict(),
                        "component_graph": build_component_graph(dna),
                        "analysis_plan": plan_analysis(identity),
                    },
                    indent=2,
                )
            )
            return 0
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "formal-validate-rtl":
        try:
            return _formal_validate_rtl(args)
        except (OSError, RuntimeError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "formal-spin-demo":
        try:
            return _formal_spin_demo(args)
        except (OSError, RuntimeError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "doctor":
        try:
            config_path = args.config.expanduser() if args.config else None
            config = load_config(config_path) if config_path else ScanConfig()
            install_dir = _resolve_ghidra_install_dir(
                args.ghidra_install_dir,
                config.ghidra_install_dir,
                config_path,
            )
            sandbox_images = parse_image_assignments(args.sandbox_image)
            return _doctor(
                config=config,
                config_path=config_path,
                ghidra_install_dir=install_dir,
                sandbox_images=sandbox_images,
                formal_toolchain_root=args.formal_toolchain_root,
                output_format=args.format,
            )
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "setup":
        mode = (
            "minimal"
            if args.minimal
            else "full"
            if args.full
            else "research"
            if args.research
            else "recommended"
        )
        try:
            return _setup(
                mode=mode,
                dry_run=args.dry_run,
                upgrade=args.upgrade,
                yes=args.yes,
            )
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command in {"reason", "reasoning-context"}:
        try:
            config = load_config(args.config) if args.config else ScanConfig()
            return run_command(args, config.reasoning)
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "baseline":
        try:
            if args.baseline_action == "create":
                return create_baseline(args.report, args.output)
            if args.baseline_action == "suppress":
                return suppress_finding(
                    args.report,
                    args.finding,
                    args.reason,
                    args.owner,
                    args.expires,
                    args.output,
                )
            if args.baseline_action == "unsuppress":
                return unsuppress_finding(args.report, args.finding, args.output)
            return diff_baseline(
                args.report,
                args.baseline,
                args.suppressions,
                args.format,
                args.fail_on_new,
            )
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "applicability":
        try:
            applicability_result = analyze_report(args.report)
            if args.output:
                write_applicability_report(args.report, args.output, applicability_result)
                _safe_print(f"Applicability report written to {args.output}", file=sys.stderr)
            else:
                sys.stdout.write(
                    json.dumps(applicability_result, indent=2, ensure_ascii=False) + "\n"
                )
            return 0
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    if args.command == "rules":
        try:
            from .rule_packs.commands import run_rules_command

            return run_rules_command(args)
        except (OSError, ValueError) as error:
            _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
            return 2
    event_tracker: ScanEventTracker | None = None
    try:
        config_path = args.config.expanduser() if args.config else None
        config = (
            load_config(config_path) if config_path else ScanConfig(scanner_policy_explicit=False)
        )
        if args.clang_semantic and args.compile_commands is None:
            raise ValueError("--clang-semantic requires an explicit --compile-commands path")
        if args.clang_semantic and args.analyzer_sandbox == "docker":
            raise ValueError(
                "--analyzer-sandbox docker does not support --clang-semantic; "
                "run FUSE inside the restricted container documented for native Clang analysis"
            )
        if args.policy is not None:
            if args.plan:
                raise ValueError("--policy cannot be combined with --plan")
            resolve_policy_files(args.policy)
        profile = args.profile or config.profile
        rtl_parser = args.rtl_parser or config.rtl_parser
        target_label = args.target_label if args.target_label is not None else config.target_label
        include = (*config.include, *args.include)
        exclude = (*config.exclude, *args.exclude)
        disabled_rules = (*config.disabled_rules, *args.disable_rule)
        sbom = config.sbom if args.sbom is None else args.sbom
        vulnerabilities = (
            config.vulnerabilities if args.vulnerabilities is None else args.vulnerabilities
        )
        firmware = config.firmware if args.firmware is None else args.firmware
        ghidra = config.ghidra if args.ghidra is None else args.ghidra
        firmware_input = firmware or ghidra
        ghidra_install_dir = _resolve_ghidra_install_dir(
            args.ghidra_install_dir,
            config.ghidra_install_dir,
            config_path,
        )
        ghidra_timeout_seconds = (
            args.ghidra_timeout_seconds
            if args.ghidra_timeout_seconds is not None
            else config.ghidra_timeout_seconds
        )
        if (
            not GHIDRA_MINIMUM_TIMEOUT_SECONDS
            <= ghidra_timeout_seconds
            <= GHIDRA_MAXIMUM_TIMEOUT_SECONDS
        ):
            raise ValueError(
                "--ghidra-timeout-seconds must be between "
                f"{GHIDRA_MINIMUM_TIMEOUT_SECONDS} and {GHIDRA_MAXIMUM_TIMEOUT_SECONDS}"
            )
        git_history = config.git_history if args.git_history is None else args.git_history
        iac = args.iac
        trivy_secrets = args.trivy_secrets
        trivy_sca_inventory = False
        trivy_sca_advisories = False
        trivy_cache_dir = args.trivy_cache_dir.expanduser() if args.trivy_cache_dir else None
        offline_vulnerabilities = (
            config.offline_vulnerabilities
            if args.offline_vulnerabilities is None
            else args.offline_vulnerabilities
        )
        analyzer_target = Path(args.target).expanduser()
        assert_no_path_aliases(analyzer_target)
        if trivy_cache_dir is not None:
            if args.producer_profile is None:
                raise ValueError("--trivy-cache-dir requires --producer-profile")
            assert_no_path_aliases(trivy_cache_dir)
            if not trivy_cache_dir.is_dir():
                raise ValueError("--trivy-cache-dir must name an existing local directory")
            target_root = analyzer_target.resolve()
            cache_root = trivy_cache_dir.resolve()
            if (
                target_root == cache_root
                or target_root in cache_root.parents
                or cache_root in target_root.parents
            ):
                raise ValueError("--trivy-cache-dir and the scan target must not overlap")
        sbom_candidate = analyzer_target.is_file() and is_sbom_candidate(analyzer_target)
        sbom_input = analyzer_target.is_file() and (
            (sbom_candidate and analyzer_target.stat().st_size > MAX_SBOM_DETECTION_BYTES)
            or is_sbom_file(analyzer_target)
        )
        if (
            args.producer_profile in {"binary", "firmware", "deep-firmware"}
            and analyzer_target.is_file()
            and not sbom_input
        ):
            ghidra = True
        if args.producer_profile in {"firmware", "deep-firmware"}:
            firmware = True
        if args.producer_profile == "history":
            git_history = True
        firmware_input = firmware or ghidra
        if firmware and not analyzer_target.is_file():
            raise ValueError("--firmware requires a single firmware image file")
        if ghidra and not analyzer_target.is_file() and not args.plan:
            raise ValueError("--ghidra requires one executable or firmware file")
        if not ghidra and any(
            value is not None
            for value in (args.ghidra_language, args.ghidra_base_address, args.ghidra_compiler_spec)
        ):
            raise ValueError("Raw-binary Ghidra options require --ghidra")
        if firmware_input and sbom_input:
            raise ValueError("The target is recognized as an SBOM, not a firmware image")
        if args.vex and not args.product_purl:
            raise ValueError(
                "--vex requires --product-purl so FUSE can bind the review to the intended product"
            )
        if args.product_purl:
            validate_package_purl(args.product_purl)
        if args.hardware_bom and not analyzer_target.is_dir():
            raise ValueError("--hardware-bom requires a project directory target")
        if args.hardware_netlist and not analyzer_target.is_dir():
            raise ValueError("--hardware-netlist requires a project directory target")
        if (
            args.platformio_config is not None
            or args.platformio_env
            or args.compile_commands is not None
            or args.clang_semantic
            or args.hardware_bom is not None
            or args.hardware_netlist is not None
        ) and not analyzer_target.is_dir():
            raise ValueError(
                "PlatformIO, compilation database, and hardware BOM options require a project directory target"
            )
        max_file_bytes = (
            args.max_file_bytes if args.max_file_bytes is not None else config.max_file_bytes
        )
        max_firmware_bytes = (
            args.max_firmware_bytes
            if args.max_firmware_bytes is not None
            else config.max_firmware_bytes
        )
        max_discovered_paths = (
            args.max_discovered_paths
            if args.max_discovered_paths is not None
            else config.max_discovered_paths
        )
        max_discovered_directories = (
            args.max_discovered_directories
            if args.max_discovered_directories is not None
            else config.max_discovered_directories
        )
        max_source_bytes = (
            args.max_source_bytes if args.max_source_bytes is not None else config.max_source_bytes
        )
        max_scan_seconds = (
            args.max_scan_seconds if args.max_scan_seconds is not None else config.max_scan_seconds
        )
        if not 1 <= max_firmware_bytes <= MAX_CONFIGURABLE_FIRMWARE_BYTES:
            raise ValueError(
                f"--max-firmware-bytes must be between 1 and {MAX_CONFIGURABLE_FIRMWARE_BYTES}"
            )
        if ghidra:
            max_firmware_bytes = min(max_firmware_bytes, GHIDRA_MAXIMUM_INPUT_BYTES)
        for name, value, maximum in (
            ("--max-discovered-paths", max_discovered_paths, MAX_CONFIGURABLE_DISCOVERED_PATHS),
            (
                "--max-discovered-directories",
                max_discovered_directories,
                MAX_CONFIGURABLE_DISCOVERED_DIRECTORIES,
            ),
            ("--max-source-bytes", max_source_bytes, MAX_CONFIGURABLE_SOURCE_BYTES),
            ("--max-scan-seconds", max_scan_seconds, MAX_CONFIGURABLE_SCAN_SECONDS),
        ):
            if not 1 <= value <= maximum:
                raise ValueError(f"{name} must be between 1 and {maximum}")
        output_dir = (
            None
            if args.output is not None
            else _resolve_output_dir(args.output_dir, config, config_path)
        )
        if args.output is None and output_dir is None:
            output_dir = _default_output_dir(analyzer_target)
        if output_dir is not None:
            output_dir = assert_no_path_aliases(output_dir, allow_missing=True)
        sandbox_images = parse_image_assignments(args.sandbox_image)
        if args.analyzer_sandbox == "host" and (sandbox_images or args.sandbox_allow_osv_network):
            raise ValueError(
                "--sandbox-image and --sandbox-allow-osv-network require --analyzer-sandbox docker"
            )
        if args.sandbox_allow_osv_network and (
            not vulnerabilities or offline_vulnerabilities or args.no_network
        ):
            raise ValueError(
                "--sandbox-allow-osv-network requires online --vulnerabilities and cannot be used with offline options"
            )
        if (
            args.analyzer_sandbox == "docker"
            and vulnerabilities
            and not offline_vulnerabilities
            and not args.no_network
            and not args.sandbox_allow_osv_network
        ):
            raise ValueError(
                "Online OSV matching in Docker mode requires explicit --sandbox-allow-osv-network"
            )
        analyzer_sandbox = AnalyzerSandbox(
            runtime=resolve_host_executable("docker", target=analyzer_target)
            if args.analyzer_sandbox == "docker"
            else None,
            images=sandbox_images,
            target=analyzer_target,
            output_dir=output_dir,
            allow_osv_network=args.sandbox_allow_osv_network,
        )
        if (args.codeql_database is None) != (args.codeql_queries is None):
            raise ValueError("--codeql-database and --codeql-queries must be supplied together")
        producer_routes: tuple[ProducerRoute, ...] = ()
        if args.producer_profile is not None:
            producer_target_kind = (
                "firmware-image"
                if firmware_input
                else "sbom"
                if sbom_input
                else "directory"
                if analyzer_target.is_dir()
                else "source-file"
                if get_profile(profile).supports(analyzer_target)
                else "unsupported-file"
            )
            producer_routes = _producer_routes(
                profile=args.producer_profile,
                target_kind=producer_target_kind,
                analyzer_sandbox=(analyzer_sandbox if args.analyzer_sandbox == "docker" else None),
                ghidra_install_dir=ghidra_install_dir,
                semgrep_config=args.semgrep_config,
                codeql_database=args.codeql_database,
                container_image=args.container_image,
                git_history=git_history,
                trivy_cache_dir=trivy_cache_dir,
                target=analyzer_target,
            )
            requests = _producer_execution_requests(producer_routes, target=analyzer_target)
            sbom = sbom or requests["sbom"]
            vulnerabilities = vulnerabilities or requests["vulnerabilities"]
            firmware = firmware or requests["firmware"]
            ghidra = ghidra or requests["ghidra"]
            git_history = git_history or requests["git_history"]
            iac = iac or requests["iac"]
            trivy_secrets = trivy_secrets or requests["trivy_secrets"]
            trivy_sca_inventory = requests["trivy_sca_inventory"]
            trivy_sca_advisories = requests["trivy_sca_advisory"]
            if requests["vulnerabilities"] and not args.sandbox_allow_osv_network:
                offline_vulnerabilities = True
        no_network = args.no_network or args.producer_profile is not None
        osv_no_network = args.no_network or (
            args.producer_profile is not None and not args.sandbox_allow_osv_network
        )
        if offline_vulnerabilities and not vulnerabilities:
            raise ValueError("--offline-vulnerabilities requires --vulnerabilities")
        if args.vex and not vulnerabilities:
            raise ValueError(
                "--vex requires --vulnerabilities so review records can match advisory findings"
            )
        if args.provenance and not firmware_input:
            raise ValueError("--provenance requires --firmware or --ghidra")
        optional_analysis = sbom or vulnerabilities or firmware or ghidra or git_history
        optional_analysis = optional_analysis or any(
            (
                args.semgrep_config,
                args.codeql_database,
                iac,
                trivy_secrets,
                args.container_image,
            )
        )
        optional_analysis = optional_analysis or trivy_sca_inventory or trivy_sca_advisories
        path_filtered = bool(include or exclude)
        if optional_analysis and args.output is not None:
            raise ValueError("Use --output-dir when enabling external analyzers")
        if args.hardware_bom and args.output is not None:
            raise ValueError("Use --output-dir when exporting a CycloneDX hardware BOM")
        if args.output is not None and output_dir is not None:
            raise ValueError("Use either --output or --output-dir, not both")
        exclude = _exclude_output_directory(args.target, output_dir, exclude)

        if args.plan:
            return _scan_plan(
                target=analyzer_target,
                profile=profile,
                producer_profile=args.producer_profile,
                target_label=target_label,
                build_dir=args.build_dir,
                zephyr_hardening_report=args.zephyr_hardening_report,
                platformio_config=args.platformio_config,
                platformio_environments=tuple(args.platformio_env),
                compile_commands=args.compile_commands,
                clang_semantic=args.clang_semantic,
                hardware_bom=args.hardware_bom,
                hardware_netlist=args.hardware_netlist,
                vex=args.vex,
                provenance=args.provenance,
                sbom=sbom,
                vulnerabilities=vulnerabilities,
                firmware=firmware_input,
                binwalk=firmware,
                ghidra=ghidra,
                ghidra_install_dir=ghidra_install_dir,
                ghidra_timeout_seconds=ghidra_timeout_seconds,
                ghidra_language=args.ghidra_language,
                ghidra_base_address=args.ghidra_base_address,
                ghidra_compiler_spec=args.ghidra_compiler_spec,
                max_firmware_bytes=max_firmware_bytes,
                max_discovered_paths=max_discovered_paths,
                max_discovered_directories=max_discovered_directories,
                max_source_bytes=max_source_bytes,
                max_scan_seconds=max_scan_seconds,
                git_history=git_history,
                offline_vulnerabilities=offline_vulnerabilities,
                no_network=no_network,
                output_dir=output_dir or Path(".fuse-results"),
                output_file=args.output,
                sbom_input=sbom_input,
                analyzer_sandbox=(analyzer_sandbox if args.analyzer_sandbox == "docker" else None),
                output_format=args.format,
                include=include,
                exclude=exclude,
                rule_timeout_seconds=args.rule_timeout,
                semgrep_config=args.semgrep_config,
                codeql_database=args.codeql_database,
                iac=iac,
                trivy_secrets=trivy_secrets,
                trivy_sca_inventory=trivy_sca_inventory,
                trivy_sca_advisories=trivy_sca_advisories,
                trivy_cache_dir=trivy_cache_dir,
                container_image=args.container_image,
                path_filtered=path_filtered,
            )

        from .cliui import TerminalProgressSink

        show_summary = _interactive_scan or (sys.stderr.isatty() and args.format == "text")
        sinks: list[ScanEventSink] = [
            TerminalProgressSink(
                color_enabled=args.format == "text",
                show_completion=not show_summary,
            )
        ]
        if _event_sink is not None:
            sinks.append(_event_sink)
        event_tracker = ScanEventTracker(CompositeScanEventSink(*sinks))
        event_tracker.start_scan(
            target=target_label or analyzer_target.name or "project", profile=profile
        )
        planned_stages: list[tuple[str, str, str | None]] = [
            ("project-identity", "Project identity", None),
            ("project-context", "Project and build context", None),
        ]
        if args.build_dir is not None:
            planned_stages.append(
                ("build-context", "Build context rules", "platform-build-context")
            )
        if profile == "esp-idf":
            planned_stages.append(
                ("esp-idf-dependencies", "ESP-IDF dependency lock", "esp-idf-dependencies")
            )
        if args.hardware_bom is not None:
            planned_stages.append(
                ("hardware-bom", "Hardware BOM review", "hardware-bom-advisory-static")
            )
        planned_stages.extend(
            (
                ("discovery", "Discovery and source inventory", None),
                ("firmware-candidates", "Firmware candidate inventory", None),
                ("github-actions", "GitHub Actions workflow checks", None),
            )
        )
        if args.hardware_netlist is not None:
            planned_stages.append(
                ("hardware-netlist", "KiCad netlist review", "kicad-netlist-static")
            )
        planned_stages.append(("native-rules", "Native security rules", "fuse-native"))
        if args.clang_semantic:
            planned_stages.append(
                ("clang-semantic", "Native Clang semantic analysis", "Clang semantic analyzer")
            )
        if optional_analysis and output_dir is not None:
            planned_stages.append(("output-directory", "Prepare analyzer output", None))
        if args.analyzer_sandbox == "docker" and optional_analysis:
            planned_stages.append(("analyzer-sandbox", "Analyzer sandbox setup", None))
        if sbom or vulnerabilities:
            planned_stages.append(
                ("sbom-inventory", "SBOM inventory", "sbom-inventory")
                if sbom_input
                else ("syft", "Dependency inventory", "syft")
            )
        if vulnerabilities:
            planned_stages.append(("osv-scanner", "Dependency advisories", "osv-scanner"))
        if firmware:
            planned_stages.append(("binwalk", "Firmware identification", "binwalk"))
        if ghidra:
            planned_stages.append(("ghidra", "Ghidra analysis", "ghidra"))
        if git_history:
            planned_stages.append(("gitleaks-history", "Git history analysis", "gitleaks-history"))
        for stage_id, stage_name, enabled in (
            ("semgrep", "Semgrep analysis", args.semgrep_config is not None),
            ("codeql", "CodeQL analysis", args.codeql_database is not None),
            ("trivy-config", "IaC analysis", iac),
            ("trivy-secrets", "Secret analysis", trivy_secrets),
            (
                "trivy-sca",
                "Trivy filesystem SCA",
                trivy_sca_inventory or trivy_sca_advisories,
            ),
            ("trivy-image", "Container image analysis", args.container_image is not None),
        ):
            if enabled:
                planned_stages.append((stage_id, stage_name, stage_id))
        if optional_analysis:
            planned_stages.append(("evidence-correlation", "Evidence correlation", None))
        if args.vex:
            planned_stages.append(("vex-import", "VEX import", None))
        if args.provenance:
            planned_stages.append(("provenance", "Build provenance", None))
        if args.policy is not None:
            planned_stages.append(("policy", "Policy evaluation", None))
        planned_stages.append(("reports", "Report generation", None))
        if args.reason:
            planned_stages.append(("reasoning", "Finding reasoning", None))
        for stage_id, stage_name, analyzer_name in planned_stages:
            event_tracker.plan_stage(stage_id, stage_name, analyzer=analyzer_name)

        result = scan(
            args.target,
            profile=profile,
            target_label=target_label,
            include=include,
            exclude=exclude,
            disabled_rules=disabled_rules,
            rule_packs=tuple(args.rule_pack),
            max_file_bytes=max_file_bytes,
            max_firmware_bytes=max_firmware_bytes,
            max_discovered_paths=max_discovered_paths,
            max_discovered_directories=max_discovered_directories,
            max_source_bytes=max_source_bytes,
            max_scan_seconds=max_scan_seconds,
            rtl_parser=rtl_parser,
            rule_timeout_seconds=args.rule_timeout,
            firmware_image=firmware_input,
            sbom_input=sbom_input,
            build_dir=args.build_dir,
            zephyr_hardening_report=args.zephyr_hardening_report,
            platformio_config=args.platformio_config,
            platformio_environments=tuple(args.platformio_env),
            compile_commands=args.compile_commands,
            hardware_bom=args.hardware_bom,
            hardware_netlist=args.hardware_netlist,
            event_tracker=event_tracker,
        )
        if args.clang_semantic:
            event_tracker.start_stage(
                "clang-semantic",
                "Native Clang semantic analysis",
                analyzer="Clang semantic analyzer",
            )
            result, clang_status = _attach_clang_semantics(
                result,
                analyzer_target,
                args.compile_commands,
                include=include,
                exclude=exclude,
            )
            stage_status = {
                "completed": StageStatus.COMPLETE,
                "partial": StageStatus.PARTIAL,
                "unavailable": StageStatus.UNAVAILABLE,
                "incompatible": StageStatus.INCOMPATIBLE,
                "timeout": StageStatus.TIMEOUT,
                "unsupported": StageStatus.UNSUPPORTED,
                "skipped": StageStatus.SKIPPED,
                "failed": StageStatus.FAILED,
            }.get(clang_status.status, StageStatus.FAILED)
            event_tracker.finish_stage(
                "clang-semantic",
                stage_status,
                message=clang_status.status,
                reason=clang_status.detail,
                analyzer=clang_status.name,
                coverage_status=clang_status.status,
            )
        network_policy = (
            "explicit-osv-network"
            if args.sandbox_allow_osv_network
            else "no-network"
            if no_network
            else "offline-vulnerabilities"
            if offline_vulnerabilities
            else "network-allowed"
            if vulnerabilities
            or args.semgrep_config
            or args.codeql_database
            or args.container_image
            else "no-network"
            if (iac or trivy_secrets) and args.analyzer_sandbox == "docker"
            else "not-requested"
        )
        result = replace(result, network_policy=network_policy)
        if optional_analysis and output_dir is not None:
            event_tracker.start_stage("output-directory", "Prepare analyzer output")
            output_dir = ensure_safe_directory(output_dir)
            event_tracker.finish_stage("output-directory", StageStatus.COMPLETE)
            sandbox_scope = (
                analyzer_sandbox_context(
                    analyzer_sandbox,
                    target=analyzer_target,
                )
                if args.analyzer_sandbox == "docker"
                else nullcontext()
            )
            if args.analyzer_sandbox == "docker":
                event_tracker.start_stage("analyzer-sandbox", "Analyzer sandbox setup")
            with sandbox_scope:
                if args.analyzer_sandbox == "docker":
                    event_tracker.finish_stage("analyzer-sandbox", StageStatus.COMPLETE)
                result = _analyze_with_optional_tools(
                    result,
                    analyzer_target,
                    output_dir,
                    sbom=sbom,
                    vulnerabilities=vulnerabilities,
                    firmware=firmware,
                    firmware_image=firmware_input,
                    ghidra=ghidra,
                    ghidra_install_dir=ghidra_install_dir,
                    ghidra_timeout_seconds=ghidra_timeout_seconds,
                    ghidra_language=args.ghidra_language,
                    ghidra_base_address=args.ghidra_base_address,
                    ghidra_compiler_spec=args.ghidra_compiler_spec,
                    git_history=git_history,
                    offline_vulnerabilities=offline_vulnerabilities,
                    no_network=no_network,
                    osv_no_network=osv_no_network,
                    sbom_input=sbom_input,
                    semgrep_config=args.semgrep_config,
                    codeql_database=args.codeql_database,
                    codeql_queries=args.codeql_queries,
                    iac=iac,
                    trivy_secrets=trivy_secrets,
                    trivy_sca_inventory=trivy_sca_inventory,
                    trivy_sca_advisories=trivy_sca_advisories,
                    trivy_cache_dir=trivy_cache_dir,
                    container_image=args.container_image,
                    path_filtered=path_filtered,
                    docker_sandbox=args.analyzer_sandbox == "docker",
                    event_tracker=event_tracker,
                    scanner_config=config,
                )
        if args.product_purl:
            result = replace(result, product_purl=args.product_purl)
        if args.vex:
            event_tracker.start_stage("vex-import", "VEX import")
            vex_root = analyzer_target if analyzer_target.is_dir() else analyzer_target.parent
            findings, vex_import = import_vex(
                vex_root,
                args.vex,
                product_purl=args.product_purl,
                findings=result.findings,
            )
            result = replace(result, findings=findings, vex_import=vex_import)
            event_tracker.finish_stage(
                "vex-import",
                {
                    "imported": StageStatus.COMPLETE,
                    "partial": StageStatus.PARTIAL,
                    "invalid": StageStatus.FAILED,
                }[vex_import.status],
                message=vex_import.status,
                reason="; ".join(vex_import.limitations[:2]) or None,
                coverage_status=vex_import.status,
            )
        if args.provenance:
            event_tracker.start_stage("provenance", "Build provenance")
            provenance = inspect_provenance(
                analyzer_target.parent,
                args.provenance,
                firmware_path=analyzer_target,
                max_firmware_bytes=max_firmware_bytes,
            )
            result = replace(result, provenance=provenance)
            event_tracker.finish_stage(
                "provenance",
                StageStatus.COMPLETE
                if provenance.status == "subject-match"
                else StageStatus.FAILED
                if provenance.status == "invalid"
                else StageStatus.PARTIAL,
                message=provenance.status,
                reason="; ".join(provenance.limitations[:2]) or None,
                coverage_status=provenance.status,
            )
        if args.policy is not None:
            event_tracker.start_stage("policy", "Policy evaluation")
            policy_results = evaluate_policies(args.policy, result, target=analyzer_target)
            event_tracker.finish_stage(
                "policy",
                StageStatus.COMPLETE,
                message=str(policy_results["status"]),
                coverage_status=str(policy_results["status"]),
            )
        else:
            policy_results = None
        if result.hardware_bom.status in {"imported", "partial"}:
            if output_dir is None:
                raise ValueError("A CycloneDX hardware BOM needs a report output directory")
            bom_path = output_dir / "hardware-bom.cdx.json"
            bom_content = hardware_bom_document(result.hardware_bom, product_name=result.target)
            bom_bytes = bom_content.encode("utf-8")
            safe_write_bytes(bom_path, bom_bytes)
            bom_digest = hashlib.sha256(bom_bytes).hexdigest()
            result = replace(
                result,
                artifacts=(
                    *result.artifacts,
                    AnalysisArtifact(
                        path=bom_path.relative_to(output_dir).as_posix(),
                        media_type="application/vnd.cyclonedx+json",
                        sha256=bom_digest,
                    ),
                ),
            )
            mapping_content = sparta_mapping_document(result.findings)
            if mapping_content is not None:
                mapping_path = output_dir / "hardware-sparta-mapping.json"
                mapping_bytes = mapping_content.encode("utf-8")
                safe_write_bytes(mapping_path, mapping_bytes)
                result = replace(
                    result,
                    artifacts=(
                        *result.artifacts,
                        AnalysisArtifact(
                            path=mapping_path.relative_to(output_dir).as_posix(),
                            media_type="application/json",
                            sha256=hashlib.sha256(mapping_bytes).hexdigest(),
                        ),
                    ),
                )
        docker_producers = {
            "semgrep",
            "syft",
            "osv-scanner",
            "binwalk",
            "gitleaks-history",
            "trivy-config",
            "trivy-secrets",
            "trivy-sca-inventory",
            "trivy-sca-advisory",
        }
        producer_execution_modes: dict[str, ExecutionMode] = {
            analyzer.name: (
                "docker"
                if args.analyzer_sandbox == "docker" and analyzer.name in docker_producers
                else "host"
            )
            for analyzer in result.analyzers
        }
        producer_network_modes: dict[str, NetworkMode] = {}
        if args.analyzer_sandbox == "docker":
            producer_network_modes["osv-scanner"] = (
                "bridge" if args.sandbox_allow_osv_network else "none"
            )
        producer_runs = producer_runs_from_analyzers(
            analyzers=result.analyzers,
            findings=result.findings,
            artifacts=result.artifacts,
            input_identity=f"{result.target_kind}:sha256:{result.input_manifest_sha256}",
            input_sha256=result.input_manifest_sha256,
            execution_modes=producer_execution_modes,
            network_modes=producer_network_modes,
            tool_digests=(
                _producer_tool_digests(analyzer_sandbox, result.analyzers)
                if args.analyzer_sandbox == "docker"
                else {}
            ),
        )
        federation_plan_only = args.producer_profile is None and not producer_runs
        producer_routes = finalize_producer_routes(
            producer_routes,
            producer_runs,
            plan_only=federation_plan_only,
        )
        result = replace(
            result,
            producer_profile=args.producer_profile or "unselected",
            producer_federation_plan_only=federation_plan_only,
            producer_routes=producer_routes,
            producer_runs=producer_runs,
        )
        event_tracker.start_stage("reports", "Report generation")
        if output_dir is not None:
            _write_reports(result, output_dir)
            policy_output = output_dir / "policy-results.json"
            if policy_results is not None:
                _write_policy_results(policy_results, policy_output)
                _safe_print(f"Policy results written to {policy_output}", file=sys.stderr)
            _safe_print(f"Reports written to {output_dir}", file=sys.stderr)
            if (
                args.output_dir is None
                and config.output_dir is None
                and (not _interactive_scan or args.format != "text")
            ):
                sys.stdout.write(
                    to_json(result)
                    if args.format == "json"
                    else to_sarif(result)
                    if args.format == "sarif"
                    else to_text(result)
                )
        elif args.output:
            report = (
                to_json(result)
                if args.format == "json"
                else to_sarif(result)
                if args.format == "sarif"
                else to_text(result)
            )
            safe_write_text(args.output, report)
            _safe_print(f"Report written to {args.output}", file=sys.stderr)
            if policy_results is not None:
                policy_output = args.output.with_name(f"{args.output.stem}.policy-results.json")
                _write_policy_results(policy_results, policy_output)
                _safe_print(f"Policy results written to {policy_output}", file=sys.stderr)
        else:
            sys.stdout.write(
                to_json(result)
                if args.format == "json"
                else to_sarif(result)
                if args.format == "sarif"
                else to_text(result)
            )
        event_tracker.finish_stage("reports", StageStatus.COMPLETE)
        if _result_callback is not None:
            _result_callback(result, output_dir or (args.output.resolve() if args.output else None))
        if args.reason:
            event_tracker.start_stage("reasoning", "Finding reasoning")
            canonical_path = (
                output_dir / "findings.json"
                if output_dir is not None
                else args.output
                if args.format == "json"
                else None
            )
            reasoning_path = (
                output_dir / "reasoning.json"
                if output_dir is not None
                else args.output.with_suffix(".reasoning.json")
                if args.output is not None
                else Path(".fuse-results/reasoning.json")
            )
            enrich_scan(
                to_json(result),
                config.reasoning,
                canonical_path,
                reasoning_path,
                show=args.format == "text",
            )
            event_tracker.finish_stage("reasoning", StageStatus.COMPLETE)
        incomplete = (
            not result.analysis_performed
            or not result.discovery_complete
            or bool(result.files_skipped or result.limits_reached)
            or any(
                item.status
                in {
                    "partial",
                    "failed",
                    "timeout",
                    "unavailable",
                    "skipped",
                    "incompatible",
                    "unsupported",
                }
                for item in result.analyzers
            )
        )
        event_tracker.complete_scan("Completed with incomplete coverage." if incomplete else None)
        if show_summary:
            from .cliui import present_scan_result

            present_scan_result(
                result,
                output_dir or (args.output.resolve() if args.output else None),
                elapsed_seconds=event_tracker.elapsed_seconds,
            )
        if _prompt_for_pdf and output_dir is not None:
            try:
                report_answer = input("Create a PDF report? [y/N] ").strip().casefold()
            except EOFError:
                report_answer = ""
            if report_answer in {"y", "yes"}:
                pdf_path, note = write_pdf_report(result, output_dir, target=analyzer_target)
                if pdf_path is not None:
                    _safe_print(f"PDF report written to {pdf_path}", file=sys.stderr)
                if note:
                    _safe_print(note, file=sys.stderr)
    except KeyboardInterrupt:
        if event_tracker is not None:
            event_tracker.cancel_scan("Interrupted by user.")
        _safe_print("Scan cancelled.", file=sys.stderr)
        return 130
    except (OSError, ValueError) as error:
        if event_tracker is not None and event_tracker.active:
            event_tracker.fail_scan(str(error))
        _safe_print(f"vigil-fuse: {error}", file=sys.stderr)
        return 2
    except Exception as error:
        if event_tracker is not None and event_tracker.active:
            event_tracker.fail_scan(f"{type(error).__name__}: {error}")
        raise

    required_analyzers = {
        "Clang semantic analyzer": args.clang_semantic,
        "syft": sbom and not sbom_input,
        "osv-scanner": vulnerabilities,
        "binwalk": firmware,
        "ghidra": ghidra,
        "gitleaks-history": git_history,
        "semgrep": args.semgrep_config is not None,
        "codeql": args.codeql_database is not None,
        "trivy-config": iac,
        "trivy-secrets": trivy_secrets,
        "trivy-sca-inventory": trivy_sca_inventory,
        "trivy-sca-advisory": trivy_sca_advisories,
        "trivy-image": args.container_image is not None,
    }
    if any(
        analyzer.status
        in {"partial", "unavailable", "incompatible", "timeout", "unsupported", "skipped", "failed"}
        for analyzer in result.analyzers
        if required_analyzers.get(analyzer.name, False)
    ):
        return 2
    if any(
        analyzer.name == "fuse-native" and analyzer.status == "partial"
        for analyzer in result.analyzers
    ):
        return 2
    if any(
        analyzer.name == "platform-build-context" and analyzer.status != "completed"
        for analyzer in result.analyzers
    ):
        return 2
    if any(
        analyzer.name == "esp-idf-dependencies" and analyzer.status != "completed"
        for analyzer in result.analyzers
    ):
        return 2
    if any(
        analyzer.name == "zephyr-hardenconfig" and analyzer.status != "completed"
        for analyzer in result.analyzers
    ):
        return 2
    if result.platformio_inventory.status in {"partial", "invalid"}:
        return 2
    if result.compilation_database.status in {"partial", "invalid"}:
        return 2
    if result.hardware_bom.status in {"partial", "invalid"}:
        return 2
    if result.vex_import.status in {"partial", "invalid"}:
        return 2
    if result.provenance.status not in {"not-requested", "subject-match"}:
        return 2
    if result.firmware_candidates.status == "partial":
        return 2
    if result.github_actions.status == "partial":
        return 2
    if result.netlist_inventory.status in {"partial", "invalid"}:
        return 2

    if policy_results is not None:
        policy_status = str(policy_results["status"])
        _safe_print(f"Policy evaluation: {policy_status.upper()}", file=sys.stderr)
        if policy_status == "fail":
            return 1
        if policy_status == "unknown":
            return 2

    if not result.analysis_performed:
        return 2

    if args.fail_on != "none":
        threshold = _SEVERITY_ORDER[args.fail_on]
        if any(_SEVERITY_ORDER[item.severity] >= threshold for item in result.findings):
            return 1
    return 0
