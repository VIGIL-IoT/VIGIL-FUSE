"""Versioned evidence connections. Graph operations never update finding verdicts."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path, PurePosixPath
from typing import Any

from .producer_federation import (
    SCHEMA_VERSION as PRODUCER_SCHEMA_VERSION,
    ProducerRoute,
    ProducerRun,
)

VERSION = "1.1"
SUPPORTED_VERSIONS = frozenset({"1.0", VERSION})
MAX_BYTES = 16 * 1024 * 1024
MAX_NODES = 10000
MAX_EDGES = 30000
MAX_RTL_GRAPH_SIGNALS = 2000
NODE_TYPES = frozenset(
    "Finding File Function Symbol Component Package Advisory FirmwareImage Binary HardwareComponent Net Pin Interface BuildTarget TranslationUnit Policy AnalyzerRun EvidenceArtifact Filesystem Service Configuration RuntimeObservation CallPath VulnerableSymbol RTLModule RTLSignal".split()
)
EDGE_TYPES = frozenset(
    "contains builds includes depends_on calls may_call flows_to connected_to configured_by derived_from verified_by supports contradicts corresponds_to sanitized_by references".split()
)
ASSERTIONS = frozenset("OBSERVED ASSERTED INFERRED NEGATED UNKNOWN".split())
STATUSES = frozenset(
    "completed partial unsupported unavailable timeout failed skipped incompatible blocked".split()
)


def canonical(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("Invalid evidence JSON") from exc


def identity(kind: str, value: object) -> str:
    return kind + ":" + hashlib.sha256(canonical(value).encode()).hexdigest()


def text(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 4096
        or any(ord(c) < 32 for c in value)
    ):
        raise ValueError("Expected bounded evidence text")
    return value


def strings(value: object) -> list[str]:
    if not isinstance(value, list) or len(value) > 1000:
        raise ValueError("Expected bounded evidence list")
    return [text(item) for item in value]


def object_fields(value: object, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("Missing or unknown evidence fields")
    return value


def relative_path(value: object) -> str:
    path = text(value).replace("\\", "/")
    if path.startswith("/") or ":" in path or ".." in PurePosixPath(path).parts:
        raise ValueError("Evidence paths must be relative")
    return str(PurePosixPath(path))


def read_json(path: Path, limit: int = MAX_BYTES) -> Any:
    with path.open("rb") as stream:
        payload = stream.read(limit + 1)
    return decode_json(payload, limit)


def decode_json(payload: bytes, limit: int = MAX_BYTES) -> Any:
    if len(payload) > limit:
        raise ValueError("Evidence exceeds byte limit")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def constant(_: str) -> None:
        raise ValueError("Nonfinite evidence number")

    try:
        value = json.loads(payload, object_pairs_hook=pairs, parse_constant=constant)
        if len(canonical(value)) > limit:
            raise ValueError("Evidence exceeds canonical size limit")
        return value
    except (UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed evidence JSON") from exc


class EvidenceGraph:
    def __init__(self, target_identity: str) -> None:
        self.target_identity = text(target_identity)
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}
        self.producer_runs: dict[str, dict[str, Any]] = {}
        self.coverage: dict[str, str] = {}
        self.provenance: list[str] = []

    def node(self, kind: str, key: object, **attributes: Any) -> str:
        if kind not in NODE_TYPES or len(canonical(attributes)) > 32768:
            raise ValueError("Invalid node type or oversized attributes")
        node_id = identity(kind, [self.target_identity, key])
        row = {"id": node_id, "type": kind, "identity": key, "attributes": attributes}
        if node_id in self.nodes and self.nodes[node_id] != row:
            raise ValueError("Conflicting attributes for the same evidence identity")
        if node_id not in self.nodes and len(self.nodes) >= MAX_NODES:
            raise ValueError("Graph node limit exceeded")
        self.nodes[node_id] = row
        return node_id

    def run(
        self, producer: str, status: str, *, version: str = "unknown", artifact: str = "unknown"
    ) -> str:
        text(producer)
        text(version)
        text(artifact)
        if status not in STATUSES:
            raise ValueError("Invalid producer coverage status")
        run_id = self.node("AnalyzerRun", [producer, version, artifact, status])
        self.producer_runs[run_id] = {
            "producer": producer,
            "status": status,
            "version": version,
            "artifact": artifact,
        }
        self.coverage[run_id] = status
        return run_id

    def edge(
        self,
        source: str,
        target: str,
        relation: str,
        *,
        producer: str,
        method: str,
        evidence_refs: list[str],
        assertion: str = "OBSERVED",
        confidence: float | None = None,
        limitations: list[str] | None = None,
    ) -> str:
        if (
            source not in self.nodes
            or target not in self.nodes
            or producer not in self.producer_runs
        ):
            raise ValueError("Dangling edge or producer")
        if relation not in EDGE_TYPES or assertion not in ASSERTIONS:
            raise ValueError("Invalid edge relation or assertion")
        if confidence is not None and (
            type(confidence) not in (int, float)
            or not math.isfinite(confidence)
            or not 0 <= confidence <= 1
        ):
            raise ValueError("Invalid edge confidence")
        refs = sorted(set(strings(evidence_refs)))
        if not refs:
            raise ValueError("Edge evidence references required")
        row = {
            "source": source,
            "target": target,
            "relation": relation,
            "assertion": assertion,
            "confidence": confidence,
            "method": text(method),
            "producer": producer,
            "evidence_refs": refs,
            "limitations": sorted(set(strings(limitations or []))),
        }
        edge_id = identity("edge", row)
        if edge_id not in self.edges and len(self.edges) >= MAX_EDGES:
            raise ValueError("Graph edge limit exceeded")
        self.edges[edge_id] = {"id": edge_id, **row}
        return edge_id

    def to_dict(self) -> dict[str, Any]:
        value = {
            "schema_version": VERSION,
            "target_identity": self.target_identity,
            "nodes": sorted(self.nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(self.edges.values(), key=lambda e: e["id"]),
            "producer_runs": dict(sorted(self.producer_runs.items())),
            "coverage": dict(sorted(self.coverage.items())),
            "provenance": sorted(set(strings(self.provenance))),
        }
        if len(canonical(value).encode()) > MAX_BYTES:
            raise ValueError("Graph byte limit exceeded")
        return value

    @classmethod
    def from_dict(cls, value: object) -> EvidenceGraph:
        row = object_fields(
            value,
            {
                "schema_version",
                "target_identity",
                "nodes",
                "edges",
                "producer_runs",
                "coverage",
                "provenance",
            },
        )
        if (
            row["schema_version"] not in SUPPORTED_VERSIONS
            or len(canonical(row).encode()) > MAX_BYTES
        ):
            raise ValueError("Unsupported or oversized graph")
        graph = cls(row["target_identity"])
        if not isinstance(row["nodes"], list) or not isinstance(row["edges"], list):
            raise ValueError("Invalid graph collections")
        if len(row["nodes"]) > MAX_NODES or len(row["edges"]) > MAX_EDGES:
            raise ValueError("Graph size limit exceeded")
        for node in row["nodes"]:
            n = object_fields(node, {"id", "type", "identity", "attributes"})
            if not isinstance(n["attributes"], dict) or n["id"] in graph.nodes:
                raise ValueError("Invalid or duplicate graph node")
            if graph.node(n["type"], n["identity"], **n["attributes"]) != n["id"]:
                raise ValueError("Graph node identity mismatch")
        if not isinstance(row["producer_runs"], dict) or not isinstance(row["coverage"], dict):
            raise ValueError("Invalid graph coverage")
        for run_id, run in row["producer_runs"].items():
            r = object_fields(run, {"producer", "status", "version", "artifact"})
            if run_id not in graph.nodes or graph.run(**r) != run_id:
                raise ValueError("Graph producer mismatch")
        if graph.coverage != row["coverage"]:
            raise ValueError("Graph coverage mismatch")
        for edge in row["edges"]:
            e = object_fields(
                edge,
                {
                    "id",
                    "source",
                    "target",
                    "relation",
                    "assertion",
                    "confidence",
                    "method",
                    "producer",
                    "evidence_refs",
                    "limitations",
                },
            )
            arguments = {k: v for k, v in e.items() if k != "id"}
            if e["id"] in graph.edges or graph.edge(**arguments) != e["id"]:
                raise ValueError("Invalid or duplicate graph edge")
        graph.provenance = strings(row["provenance"])
        return graph


def graph_from_report(report: dict[str, Any]) -> EvidenceGraph:
    """Map report evidence only. Never open paths named by an untrusted report."""
    graph = EvidenceGraph(
        identity("project", [report["target"], report["scan"]["input_manifest_sha256"]])
    )
    graph.provenance = [identity("report", report)]
    run = graph.run(
        "fuse-report",
        "completed",
        version=str(report["schema_version"]),
        artifact=graph.provenance[0],
    )

    def link(a: str, b: str, relation: str, assertion: str = "OBSERVED") -> str:
        return graph.edge(
            a,
            b,
            relation,
            producer=run,
            method="report-import",
            evidence_refs=graph.provenance,
            assertion=assertion,
            limitations=[
                "Presence does not prove reachability, execution or physical accessibility."
            ],
        )

    def file(path: str, digest: str = "unknown") -> str:
        return graph.node("File", [relative_path(path), digest])

    for item in report["coverage"]["analyzers"]:
        graph.run(item["name"], item["status"], version=item.get("version") or "unknown")
    finding_nodes: dict[str, str] = {}
    finding_records: dict[str, dict[str, Any]] = {}
    for finding in report["findings"]:
        f = graph.node("Finding", finding["fingerprint"], finding=finding)
        finding_id = text(finding["id"])
        if finding_id in finding_nodes:
            raise ValueError("Duplicate finding identifier in report")
        finding_nodes[finding_id] = f
        finding_records[finding_id] = finding
        path = finding["location"]["file"]
        # External-tool pseudo locations have no filesystem identity.
        if path and not Path(path).is_absolute() and ":" not in path:
            link(f, file(path), "derived_from")
        component = finding.get("component")
        if component:
            p = graph.node(
                "Package",
                [
                    component.get("purl") or [component["ecosystem"], component["name"]],
                    component["version"],
                ],
            )
            a = graph.node("Advisory", [finding["analyzer"], finding["rule_id"]])
            link(f, a, "derived_from")
            link(a, p, "supports", "ASSERTED")
            if finding.get("vex_review"):
                vex = graph.node(
                    "EvidenceArtifact",
                    ["vex", finding["fingerprint"]],
                    review=finding["vex_review"],
                )
                state = finding["vex_review"]["state"]
                link(
                    vex,
                    f,
                    "contradicts"
                    if state
                    in {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}
                    else "supports",
                    "UNKNOWN" if state == "in_triage" else "ASSERTED",
                )
    context = report.get("project_context", {})
    if context.get("target"):
        target = graph.node(
            "BuildTarget", [context.get("framework"), context["target"], context.get("build_dir")]
        )
        for item in context.get("configuration_files", []):
            link(target, file(item["path"], item.get("sha256") or "unknown"), "configured_by")
    rtl_analysis = report.get("hardware_inventory", {}).get("rtl_analysis", {})
    rtl_modules: dict[tuple[str, str], str] = {}
    rtl_signals: dict[tuple[str, str, str], str] = {}

    def rtl_signal(
        path: str,
        module_name: str,
        module_id: str,
        name: object,
        line: int,
        *,
        direction: str = "unknown",
        conditional: bool = False,
    ) -> str | None:
        try:
            signal_name = text(name)
        except ValueError:
            return None
        if len(signal_name) > 512:
            return None
        key = (path, module_name, signal_name)
        if key in rtl_signals:
            return rtl_signals[key]
        if len(rtl_signals) >= MAX_RTL_GRAPH_SIGNALS:
            return None
        signal_id = graph.node(
            "RTLSignal",
            list(key),
            observation="security-relevant-identifier",
            direction=direction
            if direction in {"input", "output", "inout", "internal"}
            else "unknown",
            conditional=conditional,
            source_line=line,
        )
        rtl_signals[key] = signal_id
        link(module_id, signal_id, "references", "INFERRED")
        return signal_id

    rtl_files = rtl_analysis.get("files", []) if isinstance(rtl_analysis, dict) else []
    if isinstance(rtl_files, list):
        for item in rtl_files[:200]:
            if not isinstance(item, dict) or not item.get("path"):
                continue
            path = relative_path(item["path"])
            source_file = file(path, item.get("sha256") or "unknown")
            candidate = graph.node("BuildTarget", ["rtl-candidate", path])
            link(candidate, source_file, "includes", "INFERRED")
            units = item.get("units", [])
            if not isinstance(units, list):
                continue
            for unit in units[:100]:
                if (
                    not isinstance(unit, dict)
                    or unit.get("kind") != "module"
                    or not isinstance(unit.get("name"), str)
                ):
                    continue
                module_name = text(unit["name"])
                line = unit.get("line")
                if type(line) is not int or line < 1:
                    continue
                module_id = graph.node(
                    "RTLModule",
                    [path, module_name, line],
                    language=text(item.get("language") or "unknown"),
                    parser_backend=text(item.get("parse_status") or "unknown"),
                    source_line=line,
                )
                link(source_file, module_id, "contains", "OBSERVED")
                rtl_modules[(path, module_name)] = module_id
                signals = unit.get("debug_test_signals", [])
                if not isinstance(signals, list):
                    continue
                for signal in signals[:100]:
                    if not isinstance(signal, dict):
                        continue
                    signal_line = signal.get("line")
                    if type(signal_line) is not int or signal_line < 1:
                        signal_line = line
                    rtl_signal(
                        path,
                        module_name,
                        module_id,
                        signal.get("name"),
                        signal_line,
                        direction=str(signal.get("direction", "unknown")),
                        conditional=signal.get("conditional") is True,
                    )

    events = rtl_analysis.get("evidence", []) if isinstance(rtl_analysis, dict) else []
    if isinstance(events, list):
        for event in events[:200]:
            if not isinstance(event, dict) or event.get("kind") != "rtl-debug-control":
                continue
            raw_path = event.get("file")
            raw_module = event.get("module")
            raw_evidence = event.get("evidence")
            if not isinstance(raw_path, str) or not isinstance(raw_module, str):
                continue
            path = relative_path(raw_path)
            module_name = text(raw_module)
            matched_module_id = rtl_modules.get((path, module_name))
            if matched_module_id is None:
                continue
            event_line = event.get("line")
            if type(event_line) is not int or event_line < 1:
                event_line = 1
            source_id = rtl_signal(
                path, module_name, matched_module_id, event.get("signal"), event_line
            )
            controls = raw_evidence.get("controls", []) if isinstance(raw_evidence, dict) else []
            if source_id is None or not isinstance(controls, list):
                continue
            for target_name in controls[:100]:
                target_id = rtl_signal(
                    path, module_name, matched_module_id, target_name, event_line
                )
                if target_id is None or target_id == source_id:
                    continue
                graph.edge(
                    source_id,
                    target_id,
                    "references",
                    producer=run,
                    method="rtl-static-assignment-input",
                    evidence_refs=[*graph.provenance, f"{path}:{line}:rtl-debug-control"],
                    assertion="INFERRED",
                    limitations=[
                        "Static identifier occurrence in an assignment expression; control flow and runtime reachability are not resolved.",
                        "This relationship does not establish synthesized use, physical exposure, or a vulnerability.",
                    ],
                )
    for item in report.get("hardware_bom", {}).get("components", []):
        graph.node("HardwareComponent", [report["hardware_bom"].get("sha256"), item["reference"]])
    netlist = report.get("hardware_netlist", {})
    for name in netlist.get("debug_net_candidates", []):
        net = graph.node("Net", [netlist.get("sha256"), name])
        interface = graph.node("Interface", [netlist.get("sha256"), name])
        link(net, interface, "supports", "INFERRED")
    for item in report.get("artifacts", []):
        artifact = graph.node(
            "EvidenceArtifact", [item["path"], item["sha256"]], media_type=item["media_type"]
        )
        link(artifact, run, "derived_from")
    producer_federation = report.get("producer_federation")
    if producer_federation is not None:
        _import_producer_federation(graph, producer_federation, finding_nodes, finding_records)
    return graph


def import_active_validation(graph: EvidenceGraph, artifact: object) -> EvidenceGraph:
    """Add a bounded active-validation run without changing its source finding."""
    from .active_validation import validate_active_validation_artifact

    value = validate_active_validation_artifact(artifact)
    fingerprint = value["source_finding_fingerprint"]
    finding_nodes = [
        node_id
        for node_id, node in graph.nodes.items()
        if node["type"] == "Finding" and node["identity"] == fingerprint
    ]
    if len(finding_nodes) != 1:
        raise ValueError("Active validation source finding is not uniquely present in the graph")
    finding_node = graph.nodes[finding_nodes[0]]
    finding_attributes = finding_node.get("attributes")
    finding_record = (
        finding_attributes.get("finding") if isinstance(finding_attributes, dict) else None
    )
    if not isinstance(finding_record, dict):
        raise ValueError("Active validation source finding record is missing")
    if (
        finding_record.get("id") != value["source_finding_id"]
        and finding_record.get("fingerprint") != value["source_finding_id"]
    ):
        raise ValueError("Active validation source finding id does not match the graph")
    finding_digest = hashlib.sha256(canonical(finding_record).encode("utf-8")).hexdigest()
    if finding_digest != value["source_finding_hash"]:
        raise ValueError("Active validation source finding hash does not match the graph")
    target_scope = value["target_scope"]
    run_info = value["run"]
    producer_info = value["producer"]
    artifact_digest = hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()
    provenance = identity("active-validation-artifact", artifact_digest)
    graph.provenance = sorted(set([*graph.provenance, provenance]))
    run = graph.run(
        producer_info["id"],
        run_info["status"],
        version=producer_info["version"],
        artifact=artifact_digest,
    )
    target = graph.node(
        "Service",
        [target_scope["kind"], target_scope["sha256"]],
        canonical_target=target_scope["canonical_target"],
        scope_sha256=target_scope["sha256"],
    )
    validation_artifact = graph.node(
        "EvidenceArtifact",
        ["active-validation", artifact_digest],
        schema_version=value["schema_version"],
        sha256=artifact_digest,
        producer=producer_info["id"],
    )
    evidence_refs = [provenance, artifact_digest]
    limitations = [
        "Active endpoint observations are separate evidence and do not rewrite canonical findings.",
        "The relationship between this endpoint and the source finding remains unresolved.",
    ]
    graph.edge(
        finding_nodes[0],
        validation_artifact,
        "corresponds_to",
        producer=run,
        method="explicit-source-finding-binding",
        evidence_refs=evidence_refs,
        assertion="UNKNOWN",
        limitations=limitations,
    )
    target_assertion = (
        "OBSERVED"
        if run_info["status"] in {"completed", "partial"} and value["observations"]
        else "UNKNOWN"
    )
    graph.edge(
        target,
        validation_artifact,
        "verified_by",
        producer=run,
        method="authorized-target-scope",
        evidence_refs=evidence_refs,
        assertion=target_assertion,
        limitations=limitations,
    )
    for observation in value["observations"]:
        if not isinstance(observation, dict):
            raise ValueError("Active validation observation must be an object")
        key = observation.get("protocol")
        if not isinstance(key, str):
            raise ValueError("Active validation observation protocol is missing")
        observation_node = graph.node(
            "RuntimeObservation",
            [artifact_digest, observation.get("kind"), key],
            observation=observation,
            target_scope_sha256=target_scope["sha256"],
        )
        graph.edge(
            observation_node,
            validation_artifact,
            "derived_from",
            producer=run,
            method="sslyze-normalized-json",
            evidence_refs=evidence_refs,
            assertion="OBSERVED",
            limitations=limitations,
        )
        graph.edge(
            target,
            observation_node,
            "corresponds_to",
            producer=run,
            method="sslyze-target-location",
            evidence_refs=evidence_refs,
            assertion="OBSERVED",
            limitations=limitations,
        )
    return graph


def import_formal_validation(
    graph: EvidenceGraph,
    *,
    source_report: object,
    finding_id: object,
    finding_fingerprint: object,
    finding_sha256: object,
    artifact: object,
) -> EvidenceGraph:
    """Attach one validated formal artifact without modifying its source finding."""
    from .formal_contracts import (
        MAX_FORMAL_ARTIFACT_BYTES,
        FormalOutcome,
        FormalValidationArtifact,
        get_property_definition,
    )

    if not isinstance(graph, EvidenceGraph) or not isinstance(source_report, dict):
        raise ValueError("A report-backed evidence graph and source report are required")
    try:
        report_bytes = canonical(source_report).encode("utf-8")
    except ValueError as error:
        raise ValueError("Formal source report is invalid") from error
    if len(report_bytes) > MAX_BYTES:
        raise ValueError("Formal source report exceeds its byte limit")
    report_identity = identity("report", source_report)
    scan = source_report.get("scan")
    if not isinstance(scan, dict) or not isinstance(scan.get("input_manifest_sha256"), str):
        raise ValueError("Formal source report is missing its input manifest")
    expected_target = identity(
        "project", [source_report.get("target"), scan["input_manifest_sha256"]]
    )
    if graph.target_identity != expected_target or report_identity not in graph.provenance:
        raise ValueError("Formal source report provenance does not match the evidence graph")

    selected_id = text(finding_id)
    selected_fingerprint = text(finding_fingerprint)
    selected_hash = text(finding_sha256)

    def valid_sha256(value: str) -> bool:
        return len(value) == 64 and all(character in "0123456789abcdef" for character in value)

    if not valid_sha256(selected_fingerprint) or not valid_sha256(selected_hash):
        raise ValueError("Formal finding fingerprint and hash must be lowercase SHA-256 values")
    raw_findings = source_report.get("findings")
    if not isinstance(raw_findings, list) or len(raw_findings) > 100_000:
        raise ValueError("Formal source report findings are invalid or oversized")
    selected_records = [
        item
        for item in raw_findings
        if isinstance(item, dict)
        and item.get("id") == selected_id
        and item.get("fingerprint") == selected_fingerprint
    ]
    if (
        len(selected_records) != 1
        or sum(isinstance(item, dict) and item.get("id") == selected_id for item in raw_findings)
        != 1
        or sum(
            isinstance(item, dict) and item.get("fingerprint") == selected_fingerprint
            for item in raw_findings
        )
        != 1
    ):
        raise ValueError("Formal source finding must be uniquely selected by ID and fingerprint")
    finding_record = selected_records[0]
    finding_digest = hashlib.sha256(canonical(finding_record).encode("utf-8")).hexdigest()
    if finding_digest != selected_hash:
        raise ValueError("Formal source finding hash does not match the canonical finding record")
    finding_nodes = [
        (node_id, node)
        for node_id, node in graph.nodes.items()
        if node.get("type") == "Finding" and node.get("identity") == selected_fingerprint
    ]
    if len(finding_nodes) != 1:
        raise ValueError("Formal source finding is not uniquely present in the graph")
    finding_node_id, finding_node = finding_nodes[0]
    finding_attributes = finding_node.get("attributes")
    if (
        not isinstance(finding_attributes, dict)
        or finding_attributes.get("finding") != finding_record
        or hashlib.sha256(canonical(finding_attributes.get("finding")).encode("utf-8")).hexdigest()
        != selected_hash
    ):
        raise ValueError("Formal source finding record or hash does not match the graph")

    if isinstance(artifact, bytes):
        artifact_value = decode_json(artifact, MAX_FORMAL_ARTIFACT_BYTES)
    elif isinstance(artifact, FormalValidationArtifact):
        artifact_value = artifact.to_dict()
    else:
        artifact_value = artifact
    formal_artifact = FormalValidationArtifact.from_dict(artifact_value)
    if (
        formal_artifact.finding_fingerprint is not None
        and formal_artifact.finding_fingerprint != selected_fingerprint
    ):
        raise ValueError("Formal artifact finding fingerprint does not match the selected finding")
    binding = formal_artifact.binding
    location = finding_record.get("location")
    if not isinstance(location, dict):
        raise ValueError("Formal finding source location is missing")
    try:
        finding_path = relative_path(location.get("file"))
    except ValueError as error:
        raise ValueError("Formal finding source path is invalid") from error
    if finding_path != binding.source_path:
        raise ValueError("Formal artifact source path does not match the selected finding")

    inventory = source_report.get("hardware_inventory")
    rtl_analysis = inventory.get("rtl_analysis") if isinstance(inventory, dict) else None
    rtl_files = rtl_analysis.get("files") if isinstance(rtl_analysis, dict) else None
    if not isinstance(rtl_files, list) or len(rtl_files) > 10_000:
        raise ValueError("Formal source report has no bounded RTL inventory")
    matching_modules: list[dict[str, Any]] = []
    source_digest_verified = False
    for file_record in rtl_files:
        if not isinstance(file_record, dict) or not isinstance(file_record.get("path"), str):
            continue
        try:
            file_path = relative_path(file_record["path"])
        except ValueError:
            continue
        if file_path != binding.source_path:
            continue
        digest = file_record.get("sha256")
        if digest not in (None, "unknown") and digest != binding.source_sha256:
            raise ValueError("Formal artifact source digest does not match the RTL inventory")
        if digest == binding.source_sha256:
            source_digest_verified = True
        units = file_record.get("units")
        if not isinstance(units, list) or len(units) > 1000:
            continue
        matching_modules.extend(
            unit
            for unit in units
            if isinstance(unit, dict)
            and unit.get("kind") == "module"
            and unit.get("name") == binding.module_name
        )
    if len(matching_modules) != 1:
        raise ValueError("Formal module binding is not unique in the source report RTL inventory")

    definition = get_property_definition(binding.property_id)
    artifact_document = formal_artifact.to_dict()
    artifact_digest = hashlib.sha256(canonical(artifact_document).encode("utf-8")).hexdigest()
    artifact_provenance = identity("formal-validation-artifact", artifact_digest)
    trial = EvidenceGraph.from_dict(graph.to_dict())
    trial.provenance = sorted(set([*trial.provenance, artifact_provenance]))
    outcome = formal_artifact.outcome
    if outcome in {
        FormalOutcome.COUNTEREXAMPLE_FOUND,
        FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE,
        FormalOutcome.PROPERTY_PROVEN,
    }:
        run_status = "completed"
    elif outcome in {FormalOutcome.TIMEOUT}:
        run_status = "timeout"
    elif outcome is FormalOutcome.UNSUPPORTED:
        run_status = "unsupported"
    elif outcome is FormalOutcome.TOOL_ERROR:
        run_status = "failed"
    elif outcome is FormalOutcome.UNKNOWN:
        run_status = "partial"
    else:
        run_status = "partial"
    producer_run = trial.run(
        "fuse-formal-validation",
        run_status,
        version=formal_artifact.schema_version,
        artifact=artifact_digest,
    )
    property_node = trial.node(
        "Policy",
        [definition.property_id, definition.property_version],
        property_id=definition.property_id,
        property_version=definition.property_version,
        name=definition.name,
        security_intent=definition.security_intent,
        assumptions=list(binding.assumptions),
        bounded_only=definition.bounded_only,
    )
    backend_summaries = [
        {
            "backend": run.backend,
            "backend_version": run.backend_version,
            "solver": run.solver_id,
            "solver_version": run.solver_version,
            "method": run.method,
            "native_status": run.native_status.strip().upper(),
            "outcome": run.outcome.value,
            "bound": run.bound,
            "engine_depth": run.engine_depth,
            "runtime_ms": run.runtime_ms,
            "timeout_ms": run.timeout_ms,
            "model_fingerprint": run.model_fingerprint,
        }
        for run in formal_artifact.backend_runs
    ]
    artifact_limitations = list(
        dict.fromkeys((*definition.limitations, *formal_artifact.limitations))
    )
    validation_node = trial.node(
        "EvidenceArtifact",
        ["formal-validation", artifact_digest],
        formal_validation=True,
        schema_version=formal_artifact.schema_version,
        sha256=artifact_digest,
        validation_id=formal_artifact.validation_id,
        candidate_fingerprint=binding.candidate_fingerprint,
        source_sha256=binding.source_sha256,
        source_path=binding.source_path,
        property_id=definition.property_id,
        outcome=outcome.value,
        backend_runs=backend_summaries,
        limitations=artifact_limitations,
    )
    evidence_refs = sorted(set([report_identity, artifact_provenance]))
    base_limitations = [
        "Formal evidence applies only to the encoded RTL model, property, finite bound, and recorded assumptions.",
        "A formal result does not establish exploitability, selected-build identity, physical accessibility, or device behavior.",
    ]
    if not source_digest_verified:
        base_limitations.append(
            "The source report has no per-file digest for this RTL path, so its file bytes are not independently matched to the formal source digest."
        )
    trial.edge(
        finding_node_id,
        property_node,
        "corresponds_to",
        producer=producer_run,
        method="explicit-formal-property-binding",
        evidence_refs=evidence_refs,
        assertion="UNKNOWN",
        limitations=base_limitations,
    )
    trial.edge(
        finding_node_id,
        validation_node,
        "corresponds_to",
        producer=producer_run,
        method="canonical-finding-binding",
        evidence_refs=evidence_refs,
        assertion="UNKNOWN",
        limitations=base_limitations,
    )
    if outcome is FormalOutcome.COUNTEREXAMPLE_FOUND:
        relation, assertion = "contradicts", "ASSERTED"
        result_limitation = "The counterexample demonstrates a violation only in this encoded model under its assumptions."
    elif outcome in {FormalOutcome.BOUNDED_NO_COUNTEREXAMPLE, FormalOutcome.PROPERTY_PROVEN}:
        relation, assertion = "supports", "ASSERTED"
        result_limitation = "No counterexample at the recorded bound is not an unbounded proof."
    else:
        relation, assertion = "corresponds_to", "UNKNOWN"
        result_limitation = "The formal outcome is inconclusive for this property and bound."
    trial.edge(
        validation_node,
        property_node,
        relation,
        producer=producer_run,
        method="normalized-formal-result",
        evidence_refs=evidence_refs,
        assertion=assertion,
        limitations=[*base_limitations, result_limitation],
    )
    if formal_artifact.trace is not None:
        trace = formal_artifact.trace
        trace_node = trial.node(
            "EvidenceArtifact",
            ["formal-trace", artifact_digest],
            trace=True,
            sha256=trace.trace_sha256,
            format=trace.trace_format,
            cycle_count=trace.cycle_count,
            violation_step=trace.violation_step,
            samples=[sample.to_dict() for sample in trace.samples],
        )
        trial.edge(
            trace_node,
            validation_node,
            "derived_from",
            producer=producer_run,
            method="normalized-scalar-counterexample-trace",
            evidence_refs=evidence_refs,
            assertion="OBSERVED",
            limitations=base_limitations,
        )

    trial.to_dict()
    graph.nodes = trial.nodes
    graph.edges = trial.edges
    graph.producer_runs = trial.producer_runs
    graph.coverage = trial.coverage
    graph.provenance = trial.provenance
    return graph


def _import_producer_federation(
    graph: EvidenceGraph,
    value: object,
    finding_nodes: dict[str, str],
    finding_records: dict[str, dict[str, Any]],
) -> None:
    federation = object_fields(value, {"schema_version", "profile", "plan_only", "routes", "runs"})
    if (
        federation["schema_version"] != PRODUCER_SCHEMA_VERSION
        or not isinstance(federation["profile"], str)
        or type(federation["plan_only"]) is not bool
        or not isinstance(federation["routes"], list)
        or len(federation["routes"]) > 64
        or not isinstance(federation["runs"], list)
        or len(federation["runs"]) > 64
    ):
        raise ValueError("Invalid producer federation envelope")
    profile = text(federation["profile"])
    routes = tuple(ProducerRoute.from_dict(item) for item in federation["routes"])
    runs = tuple(ProducerRun.from_dict(item) for item in federation["runs"])
    if federation["plan_only"] and runs:
        raise ValueError("Plan-only producer federation cannot contain execution runs")
    run_routes: dict[tuple[str, str, str], list[ProducerRun]] = {}
    for run in runs:
        run_routes.setdefault((run.producer_id, run.capability_id, run.execution_mode), []).append(
            run
        )
    for route in routes:
        if federation["plan_only"]:
            if route.execution_status != "planned":
                raise ValueError("Plan-only producer route has a non-planned execution status")
            continue
        if route.status == "selected":
            if route.producer_id is None or route.execution_mode is None:
                raise ValueError(
                    "Selected producer route is missing its producer or execution mode"
                )
            route_identity = (route.producer_id, route.capability_id, route.execution_mode)
            matching_runs = run_routes.get(route_identity, [])
            if len(matching_runs) != 1:
                raise ValueError(
                    "Selected non-plan-only producer route has no matching producer run"
                )
            expected_status = {
                "completed": "executed",
                "partial": "executed",
                "skipped": "skipped",
                "blocked": "blocked",
                "failed": "failed",
                "timeout": "timeout",
                "unavailable": "unavailable",
                "unsupported": "unsupported",
            }[matching_runs[0].status]
        else:
            expected_status = {
                "unavailable": "unavailable",
                "unsupported": "unsupported",
                "blocked_by_policy": "blocked",
            }[route.status]
        if route.execution_status != expected_status:
            raise ValueError("Producer route execution status does not match its outcome")

    route_nodes: set[str] = set()
    for route in routes:
        route_node = graph.node(
            "Configuration",
            ["producer-route", profile, route.capability_id],
            profile=profile,
            capability=route.capability_id,
            producer_id=route.producer_id,
            route_status=route.status,
            cost=route.cost,
            fallback=route.fallback,
            reason=route.reason,
            execution_mode=route.execution_mode,
            execution_status=route.execution_status,
            plan_only=federation["plan_only"],
        )
        if route_node in route_nodes:
            raise ValueError("Duplicate producer route in federation envelope")
        route_nodes.add(route_node)

    run_ids: set[str] = set()
    for run in runs:
        if run.run_id in run_ids:
            raise ValueError("Duplicate producer run in federation envelope")
        run_ids.add(run.run_id)
        graph_run = graph.run(
            run.producer_id,
            run.status,
            version=run.producer_version or "unknown",
            artifact=run.run_id,
        )
        run_metadata = graph.node(
            "EvidenceArtifact",
            ["producer-run", run.run_id],
            producer_id=run.producer_id,
            capability=run.capability_id,
            input_identity=run.input_identity,
            input_sha256=run.input_sha256,
            execution_mode=run.execution_mode,
            tool_identity=run.tool_identity,
            tool_digest=run.tool_digest,
            configuration_sha256=run.configuration_sha256,
            sandbox=run.sandbox.to_dict(),
        )
        graph.edge(
            run_metadata,
            graph_run,
            "derived_from",
            producer=graph_run,
            method="normalized-producer-run",
            evidence_refs=[run.run_id, run.input_sha256],
            limitations=[
                "FUSE validated the normalized envelope; it does not establish a verdict."
            ],
        )
        input_node = graph.node(
            "EvidenceArtifact",
            ["producer-input", run.input_sha256],
            input_identity=run.input_identity,
            input_sha256=run.input_sha256,
        )
        graph.edge(
            input_node,
            graph_run,
            "derived_from",
            producer=graph_run,
            method="producer-input-identity",
            evidence_refs=[run.input_sha256],
            limitations=["Input identity does not prove finding reachability or runtime behavior."],
        )

        for coverage in run.coverage:
            coverage_node = graph.node(
                "Configuration",
                ["producer-coverage", run.run_id, coverage.capability_id],
                capability=coverage.capability_id,
                status=coverage.status,
                scope=coverage.scope,
                findings_observed=coverage.findings_observed,
                findings_referenced=coverage.findings_referenced,
                findings_omitted=coverage.findings_omitted,
            )
            graph.edge(
                coverage_node,
                graph_run,
                "configured_by",
                producer=graph_run,
                method="producer-coverage",
                evidence_refs=[run.run_id],
            )
        for index, limitation in enumerate(run.limitations):
            limitation_node = graph.node(
                "Configuration",
                ["producer-limitation", run.run_id, index],
                producer_id=run.producer_id,
                limitation=limitation,
            )
            graph.edge(
                limitation_node,
                graph_run,
                "configured_by",
                producer=graph_run,
                method="producer-limitation",
                evidence_refs=[run.run_id],
            )

        for reference in run.evidence:
            finding = finding_records.get(reference.finding_id)
            finding_node = finding_nodes.get(reference.finding_id)
            if finding is None or finding_node is None:
                raise ValueError("Producer evidence refers to an unknown FUSE finding")
            location = finding.get("location")
            if (
                finding.get("fingerprint") != reference.fingerprint
                or finding.get("rule_id") != reference.rule_id
                or not isinstance(location, dict)
                or location.get("file") != reference.path
                or location.get("start_line") != reference.start_line
            ):
                raise ValueError("Producer evidence reference does not match its FUSE finding")
            graph.edge(
                finding_node,
                graph_run,
                "derived_from",
                producer=graph_run,
                method="normalized-producer-evidence",
                evidence_refs=[reference.finding_id, reference.fingerprint],
                limitations=["Producer evidence is provenance, not a FUSE vulnerability verdict."],
            )

        for artifact in run.artifacts:
            artifact_node = graph.node(
                "EvidenceArtifact",
                ["producer-artifact", run.run_id, artifact.identity, artifact.sha256],
                path=relative_path(artifact.identity),
                media_type=artifact.media_type,
                artifact_sha256=artifact.sha256,
            )
            graph.edge(
                artifact_node,
                graph_run,
                "derived_from",
                producer=graph_run,
                method="unverified-producer-artifact-claim",
                evidence_refs=[artifact.sha256, run.run_id, *graph.provenance],
                assertion="ASSERTED",
                limitations=[
                    "The imported report claims this producer/artifact relationship; report authenticity and referenced artifact content are not verified."
                ],
            )


def import_sbom(graph: EvidenceGraph, document: dict[str, Any]) -> None:
    if document.get("bomFormat") != "CycloneDX" or not isinstance(document.get("components"), list):
        raise ValueError("Expected CycloneDX components")
    run = graph.run("cyclonedx", "completed", artifact=identity("sbom", document))
    refs: dict[str, str] = {}
    for component in document["components"]:
        purl, version = text(component["purl"]), text(component["version"])
        node = graph.node("Package", [purl, version])
        if component.get("bom-ref"):
            refs[text(component["bom-ref"])] = node
    for dependency in document.get("dependencies", []):
        for target in dependency["dependsOn"]:
            if dependency["ref"] not in refs or target not in refs:
                raise ValueError("Unresolved SBOM relationship")
            graph.edge(
                refs[dependency["ref"]],
                refs[target],
                "depends_on",
                producer=run,
                method="cyclonedx-relationship",
                evidence_refs=[graph.producer_runs[run]["artifact"]],
                assertion="ASSERTED",
            )


def import_netlist(graph: EvidenceGraph, topology: Any) -> None:
    """Consume the existing bounded KiCad parser's topology, never infer accessibility."""
    status = {"parsed": "completed", "invalid": "failed"}.get(topology.status, topology.status)
    run = graph.run("kicad", status, artifact=topology.sha256 or "unknown")
    if status not in {"completed", "partial"}:
        return
    components = {
        ref: graph.node("HardwareComponent", [topology.sha256, ref]) for ref in topology.components
    }
    for net in topology.nets:
        n = graph.node("Net", [topology.sha256, net.name])
        for endpoint in net.endpoints:
            pin = graph.node("Pin", [topology.sha256, endpoint.reference, endpoint.pin])
            for a, b, relation in (
                (components[endpoint.reference], pin, "contains"),
                (pin, n, "connected_to"),
            ):
                graph.edge(
                    a,
                    b,
                    relation,
                    producer=run,
                    method="kicad-netlist",
                    evidence_refs=[topology.sha256],
                    limitations=["Connectivity does not establish physical accessibility."],
                )


def import_ghidra(graph: EvidenceGraph, document: dict[str, Any]) -> None:
    from .ghidra_analyzer import _validate_result_document

    digest = text(document["input"]["sha256"])
    _validate_result_document(document, digest, document["input"]["format"])
    run = graph.run(
        "ghidra",
        document["analysis"]["status"],
        version=document["tool"]["version"],
        artifact=identity("ghidra", document),
    )
    binary = graph.node("Binary", digest)
    for group, kind, address in (
        ("functions", "Function", "entry_address"),
        ("imports", "Symbol", "address"),
    ):
        for record in document[group]["records"]:
            node = graph.node(kind, ["ghidra", digest, record[address], record["name"]])
            graph.edge(
                binary,
                node,
                "contains",
                producer=run,
                method="ghidra-inventory",
                evidence_refs=[digest],
            )
    for record in document["api_references"]["records"]:
        source = graph.node(
            "Function", ["ghidra", digest, record["function_entry_address"], record["function"]]
        )
        target = graph.node("Symbol", ["ghidra", digest, record["address"], record["symbol"]])
        graph.edge(
            source,
            target,
            "references",
            producer=run,
            method="ghidra-import-reference",
            evidence_refs=[digest],
            limitations=["An imported API reference is not necessarily a direct call."],
        )
    for record in document["cross_references"]["records"]:
        source = graph.node(
            "Function", ["ghidra", digest, record["function_entry_address"], record["function"]]
        )
        target = graph.node(
            "EvidenceArtifact", ["binary-string", digest, record["string_address"]], redacted=True
        )
        graph.edge(
            target,
            source,
            "references",
            producer=run,
            method="ghidra-string-reference",
            evidence_refs=[digest + ":" + record["from_address"]],
        )


def import_build(graph: EvidenceGraph, document: dict[str, Any]) -> None:
    """Normalized build inclusion supplied by an adapter, never compiler commands."""
    object_fields(document, {"target", "translation_units", "artifact"})
    run = graph.run("build-metadata", "completed", artifact=text(document["artifact"]))
    target = graph.node("BuildTarget", text(document["target"]))
    if not isinstance(document["translation_units"], list):
        raise ValueError("Expected translation units")
    for unit in document["translation_units"]:
        object_fields(unit, {"path", "sha256", "included"})
        if type(unit["included"]) is not bool:
            raise ValueError("Build inclusion must be explicit")
        key = [relative_path(unit["path"]), text(unit["sha256"])]
        f, tu = graph.node("File", key), graph.node("TranslationUnit", [document["target"], key])
        for a, b, relation in ((target, tu, "builds"), (tu, f, "includes")):
            graph.edge(
                a,
                b,
                relation,
                producer=run,
                method="build-metadata",
                evidence_refs=[document["artifact"]],
                assertion="OBSERVED" if unit["included"] else "NEGATED",
            )


def import_policy(graph: EvidenceGraph, document: dict[str, Any]) -> None:
    object_fields(document, {"policy", "evidence_nodes", "artifact"})
    run = graph.run("policy", "completed", artifact=text(document["artifact"]))
    policy = graph.node("Policy", text(document["policy"]))
    for node in strings(document["evidence_nodes"]):
        graph.edge(
            policy,
            node,
            "derived_from",
            producer=run,
            method="policy-evidence",
            evidence_refs=[document["artifact"]],
            assertion="ASSERTED",
        )
