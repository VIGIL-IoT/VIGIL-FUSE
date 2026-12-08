from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol

from .parse_resilience import ParseCoverage
from .project_identity import ProjectIdentity

Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
Confidence = Literal["high", "medium", "low"]
Applicability = Literal["unknown", "candidate", "applicable", "not_applicable"]
ValidationMethod = Literal[
    "static", "generated-config", "advisory-match", "external-tool", "lab", "operator-guided"
]
ValidationStatus = Literal["not-validated", "validated", "not-applicable"]
SeverityBasis = Literal["rule", "upstream-label", "cvss-score", "cvss-vector", "unknown"]


@dataclass(frozen=True)
class SourceFile:
    """Decoded source text and its scan-root-relative display path."""

    path: str
    text: str
    sha256: str = ""
    byte_size: int = 0
    generated_config: bool = False
    encoding: str = "utf-8"


@dataclass(frozen=True)
class AnalyzerStatus:
    name: str
    status: Literal[
        "completed",
        "partial",
        "unavailable",
        "incompatible",
        "timeout",
        "unsupported",
        "skipped",
        "failed",
        "blocked",
    ]
    version: str | None = None
    detail: str | None = None
    findings: int = 0
    configuration_sha256: str | None = None
    parse_coverage: ParseCoverage | None = None

    @property
    def status_explanation(self) -> str:
        """Human-readable explanation of the analyzer status."""
        explanations = {
            "completed": "Analysis completed successfully",
            "partial": "Analysis partially completed; some results may be incomplete",
            "unavailable": "Required executable or dependency not detected",
            "incompatible": "Version or platform incompatible with current environment",
            "timeout": "Analysis exceeded configured time limit",
            "unsupported": "Not supported for this target type or configuration",
            "skipped": "Not selected by active profile or configuration",
            "failed": "Analyzer returned unusable output or crashed",
            "blocked": "Blocked by dependency or configuration constraint",
        }
        return explanations.get(self.status, f"Unknown status: {self.status}")


@dataclass(frozen=True)
class AnalysisArtifact:
    """A report or inventory emitted by an analyzer."""

    path: str
    media_type: str
    sha256: str


@dataclass(frozen=True)
class HardwareArtifact:
    """A recognized hardware design or manufacturing file, not a security finding."""

    path: str
    category: str
    format: str


@dataclass(frozen=True)
class RTLAnalysis:
    """Bounded RTL structure and security evidence; never proof of deployed logic."""

    status: Literal["not-detected", "completed", "partial"] = "not-detected"
    backend: str = "FUSE structural parser"
    version: str = "builtin-1"
    file_count: int = 0
    module_count: int = 0
    package_count: int = 0
    testbench_count: int = 0
    top_module_candidates: tuple[str, ...] = ()
    declared_top_modules: tuple[str, ...] = ()
    files: tuple[dict[str, object], ...] = ()
    related_files: tuple[dict[str, str], ...] = ()
    evidence: tuple[dict[str, object], ...] = ()
    omitted_files: int = 0
    omitted_units: int = 0
    omitted_evidence: int = 0
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class HardwareInventory:
    """Presence-only inventory of hardware artifacts in the selected target scope."""

    scope: str
    artifacts: tuple[HardwareArtifact, ...] = ()
    complete: bool = True
    rtl_analysis: RTLAnalysis = RTLAnalysis()

    @property
    def category_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for artifact in self.artifacts:
            counts[artifact.category] = counts.get(artifact.category, 0) + 1
        return dict(sorted(counts.items()))


@dataclass(frozen=True)
class PlatformIOEnvironment:
    """Allow-listed metadata for one declared PlatformIO environment."""

    name: str
    platform: str | None = None
    board: str | None = None
    frameworks: tuple[str, ...] = ()
    build_type: str | None = None
    upload_protocol: str | None = None
    debug_tool: str | None = None
    extends: str | None = None
    source_dir: str | None = None
    source_filter: tuple[str, ...] = ()


@dataclass(frozen=True)
class PlatformIOConfigArtifact:
    path: str
    sha256: str
    byte_size: int


@dataclass(frozen=True)
class GitHubWorkflowFile:
    path: str
    sha256: str
    byte_size: int


@dataclass(frozen=True)
class GitHubActionsInventory:
    status: Literal["not-detected", "completed", "partial"] = "not-detected"
    workflow_count: int = 0
    files: tuple[GitHubWorkflowFile, ...] = ()
    non_sha_action_reference_count: int = 0
    floating_branch_reference_count: int = 0
    finding_count: int = 0
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class PlatformIOInventory:
    status: Literal["not-detected", "parsed", "partial", "invalid"] = "not-detected"
    path: str | None = None
    sha256: str | None = None
    byte_size: int = 0
    default_environments: tuple[str, ...] = ()
    selected_environments: tuple[str, ...] = ()
    selection_source: Literal[
        "not-requested",
        "explicit",
        "declared-default",
        "single-declared-environment",
        "ambiguous",
        "none",
    ] = "not-requested"
    environments: tuple[PlatformIOEnvironment, ...] = ()
    configurations: tuple[PlatformIOConfigArtifact, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class FirmwareCandidate:
    """A filename and size candidate only, not a verified firmware image."""

    path: str
    format: str
    byte_size: int


@dataclass(frozen=True)
class FirmwareCandidateInventory:
    status: Literal["not-inspected", "complete", "partial"] = "not-inspected"
    scope: str = ""
    candidate_count: int = 0
    extension_counts: dict[str, int] = field(default_factory=dict)
    candidates: tuple[FirmwareCandidate, ...] = ()
    omitted_count: int = 0
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class NetlistInventory:
    status: Literal["not-detected", "parsed", "partial", "invalid"] = "not-detected"
    path: str | None = None
    sha256: str | None = None
    byte_size: int = 0
    component_count: int = 0
    net_count: int = 0
    debug_net_candidates: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    parse_coverage: ParseCoverage | None = None


@dataclass(frozen=True)
class CompilationDatabaseSource:
    """One target-relative translation unit observed in a compilation database."""

    path: str
    entry_count: int


@dataclass(frozen=True)
class CompilationDatabaseInventory:
    """Metadata-only index of a compile_commands.json file. Commands are never run."""

    status: Literal["not-detected", "indexed", "partial", "invalid"] = "not-detected"
    path: str | None = None
    context_id: str | None = None
    selection_source: Literal["not-requested", "explicit", "conventional-default"] = "not-requested"
    path_case_sensitive: bool | None = None
    sha256: str | None = None
    byte_size: int = 0
    entry_count: int = 0
    unique_translation_units: int = 0
    in_target_source_count: int = 0
    external_source_count: int = 0
    compiler_families: dict[str, int] = field(default_factory=dict)
    malformed_entries: int = 0
    sources: tuple[CompilationDatabaseSource, ...] = ()
    omitted_source_count: int = 0
    source_membership_complete: bool = False
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class HardwareBOMComponent:
    reference: str
    name: str
    quantity: int
    footprint: str | None = None
    manufacturer: str | None = None
    part_number: str | None = None
    description: str | None = None
    revision: str | None = None


@dataclass(frozen=True)
class HardwareBOMInventory:
    status: Literal["not-requested", "imported", "partial", "invalid"] = "not-requested"
    source_path: str | None = None
    sha256: str | None = None
    byte_size: int = 0
    format: str | None = None
    component_count: int = 0
    quantity_total: int = 0
    components: tuple[HardwareBOMComponent, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class DependencyComponent:
    name: str
    version: str
    ecosystem: str
    purl: str | None = None


@dataclass(frozen=True)
class SoftwareComponent:
    """A package recorded in a resolved SBOM, not proof of deployment or reachability."""

    name: str
    version: str
    ecosystem: str
    purl: str | None = None
    source: str = "CycloneDX SBOM"
    direct_dependency: bool | None = None


@dataclass(frozen=True)
class VexReview:
    state: str
    justification: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class VexImport:
    status: Literal["not-requested", "imported", "partial", "invalid"] = "not-requested"
    source_path: str | None = None
    sha256: str | None = None
    byte_size: int = 0
    product_purl: str | None = None
    record_count: int = 0
    matched_findings: int = 0
    unmatched_records: int = 0
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProvenanceRecord:
    status: Literal[
        "not-requested", "unverified", "subject-match", "subject-mismatch", "invalid"
    ] = "not-requested"
    source_path: str | None = None
    sha256: str | None = None
    byte_size: int = 0
    predicate_type: str | None = None
    builder_id: str | None = None
    build_type: str | None = None
    subject_name: str | None = None
    subject_sha256: str | None = None
    signature_verified: bool = False
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ContextArtifact:
    """A bounded, selected build-context file recorded by a platform adapter."""

    path: str
    role: str
    sha256: str | None
    byte_size: int


@dataclass(frozen=True)
class ContextSetting:
    """A small allow-listed setting read from selected generated configuration."""

    name: str
    value: str
    path: str
    line: int


@dataclass(frozen=True)
class ConfigurationDefault:
    """A candidate ESP-IDF defaults file in the observed processing order."""

    path: str
    order: int
    target_specific: bool
    state: Literal["present", "missing", "outside-target", "unreadable"]
    sha256: str | None = None
    byte_size: int = 0


@dataclass(frozen=True)
class ConfigurationOrigin:
    """Evidence describing the selected ESP-IDF config and defaults provenance."""

    status: Literal["not-inspected", "selected", "candidates-only", "partial", "unresolved"] = (
        "not-inspected"
    )
    selected_sdkconfig: str | None = None
    selected_sdkconfig_source: Literal["cmake-cache", "project-default", "unresolved", "none"] = (
        "none"
    )
    defaults_source: Literal[
        "cmake-cache", "conventional-candidate", "unavailable", "not-applicable"
    ] = "not-applicable"
    defaults_order_resolved: bool = False
    default_files: tuple[ConfigurationDefault, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResolvedComponent:
    """An ESP-IDF component version recorded in dependencies.lock."""

    name: str
    version: str
    source_type: str
    direct: bool
    component_hash: str | None = None
    compatible_targets: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()


@dataclass(frozen=True)
class ComponentLockInventory:
    """Validated metadata from an ESP-IDF Component Manager lock file."""

    status: Literal[
        "not-detected",
        "partial",
        "parser-unavailable",
        "invalid",
        "target-matches",
        "target-mismatch",
        "target-unverified",
    ] = "not-detected"
    path: str | None = None
    sha256: str | None = None
    byte_size: int = 0
    lock_version: str | None = None
    target: str | None = None
    selected_target_match: bool | None = None
    manifest_hash: str | None = None
    manifest_freshness: Literal["unverified", "missing"] = "unverified"
    direct_dependencies: tuple[str, ...] = ()
    components: tuple[ResolvedComponent, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProjectContext:
    """Evidence about a selected ESP-IDF or Zephyr project/build context."""

    framework: str | None = None
    status: str = "not-detected"
    project_detected: bool = False
    build_dir: str | None = None
    target: str | None = None
    board: str | None = None
    framework_version: str | None = None
    evidence: tuple[str, ...] = ()
    configuration_files: tuple[ContextArtifact, ...] = ()
    settings: tuple[ContextSetting, ...] = ()
    configuration_origin: ConfigurationOrigin = ConfigurationOrigin()
    component_lock: ComponentLockInventory = ComponentLockInventory()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class CodeFlowLocation:
    file: str
    line: int
    kinds: tuple[str, ...] = ()


@dataclass(frozen=True)
class RulePackProvenance:
    pack_id: str
    pack_version: str
    sha256: str
    source_kind: Literal["fuse-bundled", "external-local"]
    publisher_category_claim: Literal["fuse-official", "third-party", "local-user"]
    publisher_category_status: Literal["bundled", "unverified"]
    claimed_maintainer: str
    fact_rule_count: int
    composite_rule_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "pack_id": self.pack_id,
            "pack_version": self.pack_version,
            "sha256": self.sha256,
            "source_kind": self.source_kind,
            "publisher_category_claim": self.publisher_category_claim,
            "publisher_category_status": self.publisher_category_status,
            "claimed_maintainer": self.claimed_maintainer,
            "fact_rule_count": self.fact_rule_count,
            "composite_rule_count": self.composite_rule_count,
        }


@dataclass(frozen=True)
class RuleProvenance:
    pack_id: str
    pack_version: str
    pack_sha256: str
    source_kind: Literal["fuse-bundled", "external-local"]
    publisher_category_claim: Literal["fuse-official", "third-party", "local-user"]
    publisher_category_status: Literal["bundled", "unverified"]
    rule_id: str
    rule_version: str
    detector: str
    maturity: str
    claimed_maturity: str
    maturity_basis: Literal["bundled-synthetic-fixtures", "unverified-pack-claim"]
    claimed_maintainer: str
    scope: str | None = None
    required_facts: tuple[str, ...] = ()
    observed_fact_ids: tuple[str, ...] = ()
    unknown_fact_types: tuple[str, ...] = ()
    evaluation_reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "pack_id": self.pack_id,
            "pack_version": self.pack_version,
            "pack_sha256": self.pack_sha256,
            "source_kind": self.source_kind,
            "publisher_category_claim": self.publisher_category_claim,
            "publisher_category_status": self.publisher_category_status,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "detector": self.detector,
            "maturity": self.maturity,
            "claimed_maturity": self.claimed_maturity,
            "maturity_basis": self.maturity_basis,
            "claimed_maintainer": self.claimed_maintainer,
            **({"scope": self.scope} if self.scope is not None else {}),
            "required_facts": list(self.required_facts),
            "observed_fact_ids": list(self.observed_fact_ids),
            "unknown_fact_types": list(self.unknown_fact_types),
            **(
                {"evaluation_reason": self.evaluation_reason}
                if self.evaluation_reason is not None
                else {}
            ),
        }


@dataclass(frozen=True)
class RuleFact:
    id: str
    fact_type: str
    state: Literal["true", "false", "unknown"]
    file: str
    line: int
    source_sha256: str
    parser: str
    configuration_source: Literal["project-config", "selected-build-config"]
    applicability: Applicability
    analyzer: str
    observation: str
    rule_provenance: RuleProvenance

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "fact_type": self.fact_type,
            "state": self.state,
            "location": {"file": self.file, "line": self.line},
            "source_sha256": self.source_sha256,
            "parser": self.parser,
            "configuration_source": self.configuration_source,
            "applicability": self.applicability,
            "analyzer": self.analyzer,
            "observation": self.observation,
            "rule_provenance": self.rule_provenance.to_dict(),
        }


@dataclass(frozen=True)
class Finding:
    id: str
    fingerprint: str
    rule_id: str
    rule_version: str
    analyzer: str
    title: str
    severity: Severity
    confidence: Confidence
    category: str
    file: str
    start_line: int | None
    end_line: int | None
    evidence: str
    explanation: str
    potential_impact: str
    remediation: str
    references: tuple[str, ...] = ()
    applicability: Applicability = "unknown"
    validation_method: ValidationMethod = "static"
    validation_status: ValidationStatus = "not-validated"
    severity_basis: SeverityBasis = "rule"
    severity_score: float | None = None
    severity_vector: str | None = None
    severity_version: str | None = None
    component: DependencyComponent | None = None
    vex_review: VexReview | None = None
    engine_rule_id: str | None = None
    engine_rule_name: str | None = None
    cwe: tuple[str, ...] = ()
    external_severity: str | None = None
    correlation_group: str | None = None
    precision: str | None = None
    code_flow: tuple[tuple[CodeFlowLocation, ...], ...] = ()
    rule_provenance: RuleProvenance | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "analyzer": self.analyzer,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "location": {
                "file": self.file,
                "start_line": self.start_line,
                "end_line": self.end_line,
            },
            "evidence": self.evidence,
            "explanation": self.explanation,
            "potential_impact": self.potential_impact,
            "remediation": self.remediation,
            "references": list(self.references),
            "applicability": self.applicability,
            "validation_method": self.validation_method,
            "validation_status": self.validation_status,
            "severity_basis": self.severity_basis,
            "severity_score": self.severity_score,
            "severity_vector": self.severity_vector,
            "severity_version": self.severity_version,
            "component": (
                {
                    "name": self.component.name,
                    "version": self.component.version,
                    "ecosystem": self.component.ecosystem,
                    "purl": self.component.purl,
                }
                if self.component
                else None
            ),
            **({"engine_rule_id": self.engine_rule_id} if self.engine_rule_id else {}),
            **({"engine_rule_name": self.engine_rule_name} if self.engine_rule_name else {}),
            **({"cwe": list(self.cwe)} if self.cwe else {}),
            **({"external_severity": self.external_severity} if self.external_severity else {}),
            **({"correlation_group": self.correlation_group} if self.correlation_group else {}),
            **({"precision": self.precision} if self.precision else {}),
            **({"rule_provenance": self.rule_provenance.to_dict()} if self.rule_provenance else {}),
            **(
                {
                    "code_flow": [
                        [
                            {
                                "file": loc.file,
                                "line": loc.line,
                                **({"kinds": list(loc.kinds)} if loc.kinds else {}),
                            }
                            for loc in path
                        ]
                        for path in self.code_flow
                    ]
                }
                if self.code_flow
                else {}
            ),
            "vex_review": (
                {
                    "state": self.vex_review.state,
                    "justification": self.vex_review.justification,
                    "detail": self.vex_review.detail,
                }
                if self.vex_review
                else None
            ),
        }


class ProducerCoverageRecord(Protocol):
    @property
    def capability_id(self) -> str: ...

    @property
    def status(self) -> str: ...

    @property
    def scope(self) -> str: ...

    @property
    def findings_observed(self) -> int: ...

    @property
    def findings_referenced(self) -> int: ...

    @property
    def findings_omitted(self) -> int: ...


class ProducerSandboxRecord(Protocol):
    @property
    def mode(self) -> str: ...

    @property
    def network(self) -> str: ...

    @property
    def input_read_only(self) -> bool | None: ...

    @property
    def scratch_only(self) -> bool | None: ...

    @property
    def resource_limits(self) -> bool | None: ...


class ProducerRouteRecord(Protocol):
    @property
    def capability_id(self) -> str: ...

    @property
    def producer_id(self) -> str | None: ...

    @property
    def status(self) -> str: ...

    @property
    def cost(self) -> str: ...

    @property
    def reason(self) -> str: ...

    @property
    def execution_mode(self) -> str | None: ...

    @property
    def execution_status(self) -> str: ...

    def to_dict(self) -> dict[str, object]: ...


class ProducerRunRecord(Protocol):
    @property
    def run_id(self) -> str: ...

    @property
    def producer_id(self) -> str: ...

    @property
    def producer_version(self) -> str | None: ...

    @property
    def capability_id(self) -> str: ...

    @property
    def status(self) -> str: ...

    @property
    def execution_mode(self) -> str: ...

    @property
    def coverage(self) -> tuple[ProducerCoverageRecord, ...]: ...

    @property
    def limitations(self) -> tuple[str, ...]: ...

    @property
    def sandbox(self) -> ProducerSandboxRecord: ...

    def to_dict(self) -> dict[str, object]: ...


@dataclass(frozen=True)
class ScanResult:
    target: str
    target_kind: str
    profile: str
    started_at: str
    completed_at: str
    input_manifest_sha256: str
    files_discovered: int
    files_selected: int
    files_filtered: int
    files_scanned: int
    files_skipped_by_reason: dict[str, int]
    rules_available: tuple[str, ...]
    rules_enabled: tuple[str, ...]
    analyzers: tuple[AnalyzerStatus, ...]
    findings: tuple[Finding, ...]
    unsupported_file_types: dict[str, int] = field(default_factory=dict)
    hardware_inventory: HardwareInventory = HardwareInventory(scope="single-file")
    project_context: ProjectContext = ProjectContext()
    platformio_inventory: PlatformIOInventory = PlatformIOInventory()
    firmware_candidates: FirmwareCandidateInventory = FirmwareCandidateInventory()
    netlist_inventory: NetlistInventory = NetlistInventory()
    github_actions: GitHubActionsInventory = GitHubActionsInventory()
    compilation_database: CompilationDatabaseInventory = CompilationDatabaseInventory()
    hardware_bom: HardwareBOMInventory = HardwareBOMInventory()
    product_purl: str | None = None
    vex_import: VexImport = VexImport()
    provenance: ProvenanceRecord = ProvenanceRecord()
    network_policy: str = "not-requested"
    source_bytes_read: int = 0
    discovery_complete: bool = True
    limits_reached: tuple[str, ...] = ()
    artifacts: tuple[AnalysisArtifact, ...] = ()
    encoding_fallback_count: int = 0
    encoding_fallback_files: tuple[str, ...] = ()
    software_components: tuple[SoftwareComponent, ...] = ()
    package_inventory_status: str = "not-requested"
    target_label: str | None = None
    project_identity: ProjectIdentity = field(default_factory=ProjectIdentity)
    rule_packs: tuple[RulePackProvenance, ...] = ()
    facts: tuple[RuleFact, ...] = ()
    producer_profile: str = "unselected"
    producer_routes: tuple[ProducerRouteRecord, ...] = ()
    producer_runs: tuple[ProducerRunRecord, ...] = ()
    producer_federation_plan_only: bool = True

    @property
    def files_skipped(self) -> int:
        return sum(self.files_skipped_by_reason.values())

    @property
    def analysis_performed(self) -> bool:
        return (self.files_scanned > 0 and bool(self.rules_enabled)) or any(
            analyzer.status in {"completed", "partial"}
            and analyzer.name not in {"fuse-native", "firmware-candidate-inventory"}
            for analyzer in self.analyzers
        )
