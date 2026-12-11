from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from vigil_fuse import evidence_graph as eg
from vigil_fuse.model import AnalysisArtifact, AnalyzerStatus, Finding
from vigil_fuse.producer_federation import ProducerRoute, producer_runs_from_analyzers
from vigil_fuse.reporting import to_json
from vigil_fuse.scanner import scan


def graph() -> eg.EvidenceGraph:
    result = eg.EvidenceGraph("project:fixture")
    run = result.run("fixture", "partial")
    a = result.node("Function", ["fixture", "entry"])
    b = result.node("Function", ["fixture", "sink"])
    result.edge(
        a,
        b,
        "may_call",
        producer=run,
        method="fixture",
        evidence_refs=["fixture:1"],
        assertion="UNKNOWN",
        limitations=["Runtime unknown"],
    )
    return result


def test_deterministic_roundtrip_dedup_and_contradictions() -> None:
    g = graph()
    assert g.to_dict() == graph().to_dict()
    assert eg.EvidenceGraph.from_dict(json.loads(json.dumps(g.to_dict()))).to_dict() == g.to_dict()
    edge = next(iter(g.edges.values()))
    args = {k: v for k, v in edge.items() if k != "id"}
    g.edge(**args)
    assert len(g.edges) == 1
    args["assertion"] = "NEGATED"
    g.edge(**args)
    assert len(g.edges) == 2
    assert edge["confidence"] is None
    assert eg.identity("File", ["a.c", "a" * 64]) != eg.identity("File", ["a.c", "b" * 64])


def test_graph_preserves_blocked_status_and_reads_the_previous_schema_version() -> None:
    result = eg.EvidenceGraph("project:blocked")
    run = result.run("producer", "blocked", artifact="run:blocked")
    row = result.to_dict()
    previous = copy.deepcopy(row)
    previous["schema_version"] = "1.0"

    assert result.coverage[run] == "blocked"
    assert eg.EvidenceGraph.from_dict(previous).to_dict()["schema_version"] == "1.1"


def test_graph_rejects_producer_coverage_reference_count_without_evidence(tmp_path: Path) -> None:
    report = json.loads(to_json(scan(tmp_path)))
    input_digest = report["scan"]["input_manifest_sha256"]
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed"),),
        findings=(),
        artifacts=(),
        input_identity=f"directory:sha256:{input_digest}",
        input_sha256=input_digest,
        execution_modes={"semgrep": "host"},
    )[0].to_dict()
    run["coverage"][0]["findings_observed"] = 1
    run["coverage"][0]["findings_referenced"] = 1
    run["coverage"][0]["findings_omitted"] = 0
    report["producer_federation"] = {
        "schema_version": "0.1",
        "profile": "standard",
        "plan_only": False,
        "routes": [],
        "runs": [run],
    }

    with pytest.raises(ValueError, match="referenced finding count"):
        eg.graph_from_report(report)


def test_graph_rejects_duplicate_producer_coverage_capabilities(tmp_path: Path) -> None:
    report = json.loads(to_json(scan(tmp_path)))
    input_digest = report["scan"]["input_manifest_sha256"]
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed"),),
        findings=(),
        artifacts=(),
        input_identity=f"directory:sha256:{input_digest}",
        input_sha256=input_digest,
        execution_modes={"semgrep": "host"},
    )[0].to_dict()
    run["coverage"].append(dict(run["coverage"][0]))
    report["producer_federation"] = {
        "schema_version": "0.1",
        "profile": "standard",
        "plan_only": False,
        "routes": [],
        "runs": [run],
    }

    with pytest.raises(ValueError, match="Duplicate producer coverage capability"):
        eg.graph_from_report(report)


def test_graph_maps_rtl_security_signals_and_conservative_assignment_references() -> None:
    fixture = Path(__file__).parent / "fixtures" / "rtl" / "insecure"
    report = json.loads(to_json(scan(fixture, profile="rtl", rtl_parser="antlr")))

    graph_result = eg.graph_from_report(report)
    modules = {
        node["identity"][1]: node
        for node in graph_result.nodes.values()
        if node["type"] == "RTLModule"
    }
    signals = {
        node["identity"][2]: node
        for node in graph_result.nodes.values()
        if node["type"] == "RTLSignal"
    }

    assert "external_debug_enable" in modules
    assert signals["external_debug_enable"]["attributes"]["direction"] == "input"
    assert signals["debug_mux"]["attributes"]["direction"] == "output"
    module_id = next(
        node_id
        for node_id, node in graph_result.nodes.items()
        if node["type"] == "RTLModule" and node["identity"][1] == "external_debug_enable"
    )
    debug_input_id = next(
        node_id
        for node_id, node in graph_result.nodes.items()
        if node["type"] == "RTLSignal" and node["identity"][2] == "external_debug_enable"
    )
    debug_output_id = next(
        node_id
        for node_id, node in graph_result.nodes.items()
        if node["type"] == "RTLSignal" and node["identity"][2] == "debug_mux"
    )
    assert any(
        edge["source"] == module_id
        and edge["target"] == debug_input_id
        and edge["relation"] == "references"
        for edge in graph_result.edges.values()
    )
    assignments = [
        edge
        for edge in graph_result.edges.values()
        if edge["source"] == debug_input_id
        and edge["target"] == debug_output_id
        and edge["relation"] == "references"
    ]
    assert len(assignments) == 1
    assert assignments[0]["assertion"] == "INFERRED"
    assert any(
        "runtime reachability are not resolved" in item for item in assignments[0]["limitations"]
    )
    schema = (
        Path(__file__).parents[1]
        / "src"
        / "vigil_fuse"
        / "schemas"
        / "evidence-graph-1.1.schema.json"
    )
    Draft202012Validator(json.loads(schema.read_text(encoding="utf-8"))).validate(
        graph_result.to_dict()
    )


def test_graph_rejects_non_plan_only_selected_route_without_a_matching_run(
    tmp_path: Path,
) -> None:
    report = json.loads(to_json(scan(tmp_path)))
    route = ProducerRoute(
        "source.pattern",
        "semgrep",
        "selected",
        "low",
        reason="synthetic imported route",
        execution_mode="host",
        execution_status="executed",
    )
    report["producer_federation"] = {
        "schema_version": "0.1",
        "profile": "standard",
        "plan_only": False,
        "routes": [route.to_dict()],
        "runs": [],
    }

    with pytest.raises(ValueError, match="matching producer run"):
        eg.graph_from_report(report)


def test_graph_imports_non_plan_only_selected_route_with_a_matching_run(
    tmp_path: Path,
) -> None:
    report = json.loads(to_json(scan(tmp_path)))
    input_digest = report["scan"]["input_manifest_sha256"]
    route = ProducerRoute(
        "source.pattern",
        "semgrep",
        "selected",
        "low",
        reason="synthetic imported route",
        execution_mode="host",
        execution_status="executed",
    )
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed", version="1.2.3"),),
        findings=(),
        artifacts=(),
        input_identity=f"directory:sha256:{input_digest}",
        input_sha256=input_digest,
        execution_modes={"semgrep": "host"},
    )[0]
    report["producer_federation"] = {
        "schema_version": "0.1",
        "profile": "standard",
        "plan_only": False,
        "routes": [route.to_dict()],
        "runs": [run.to_dict()],
    }

    graph_result = eg.graph_from_report(report)

    assert any(
        node.get("type") == "Configuration"
        and node.get("attributes", {}).get("capability") == "source.pattern"
        and node.get("attributes", {}).get("plan_only") is False
        for node in graph_result.nodes.values()
    )


def test_graph_marks_imported_producer_artifacts_as_report_claims(tmp_path: Path) -> None:
    report = json.loads(to_json(scan(tmp_path)))
    input_digest = report["scan"]["input_manifest_sha256"]
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("syft", "completed", version="1.55.0"),),
        findings=(),
        artifacts=(
            AnalysisArtifact(
                "components.cdx.json",
                "application/vnd.cyclonedx+json",
                "a" * 64,
            ),
        ),
        input_identity=f"directory:sha256:{input_digest}",
        input_sha256=input_digest,
        execution_modes={"syft": "docker"},
    )[0].to_dict()
    run["artifacts"][0]["identity"] = "trivy-sca.json"
    run["artifacts"][0]["media_type"] = "application/json"
    report["producer_federation"] = {
        "schema_version": "0.1",
        "profile": "standard",
        "plan_only": False,
        "routes": [],
        "runs": [run],
    }

    graph_result = eg.graph_from_report(report)

    artifact = next(
        node
        for node in graph_result.nodes.values()
        if node["type"] == "EvidenceArtifact" and node["attributes"].get("path") == "trivy-sca.json"
    )
    edge = next(
        edge
        for edge in graph_result.edges.values()
        if edge["source"] == artifact["id"]
        and edge["method"] == "unverified-producer-artifact-claim"
    )
    assert edge["assertion"] == "ASSERTED"
    assert eg.identity("report", report) in edge["evidence_refs"]
    assert any("not verified" in item for item in edge["limitations"])


@pytest.mark.parametrize(
    "change",
    [
        "version",
        "extra",
        "dangling",
        "identity",
        "duplicate",
        "coverage",
        "producer",
        "confidence",
        "assertion",
    ],
)
def test_malformed_graph_rejected(change: str) -> None:
    row = copy.deepcopy(graph().to_dict())
    if change == "version":
        row["schema_version"] = "999"
    if change == "extra":
        row["surprise"] = True
    if change == "dangling":
        row["edges"][0]["source"] = "missing"
    if change == "identity":
        row["nodes"][0]["identity"] = "wrong"
    if change == "duplicate":
        row["nodes"].append(row["nodes"][0])
    if change == "coverage":
        row["coverage"] = {}
    if change == "producer":
        row["edges"][0]["producer"] = "missing"
    if change == "confidence":
        row["edges"][0]["confidence"] = float("nan")
    if change == "assertion":
        row["edges"][0]["assertion"] = "VALIDATED"
    with pytest.raises(ValueError):
        eg.EvidenceGraph.from_dict(row)


def test_limits_and_conflicts(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    g = graph()
    monkeypatch.setattr(eg, "MAX_NODES", len(g.nodes))
    with pytest.raises(ValueError):
        g.node("File", "extra")
    with pytest.raises(ValueError):
        g.node("Function", ["fixture", "entry"], different=True)
    monkeypatch.setattr(eg, "MAX_EDGES", 0)
    e = next(iter(g.edges.values()))
    with pytest.raises(ValueError):
        g.edge(
            e["source"],
            e["target"],
            "calls",
            producer=e["producer"],
            method="test",
            evidence_refs=["ref"],
        )
    for payload in ('{"a":1,"a":2}', '{"a":NaN}', "[" * 2000, "x" * 50):
        path = tmp_path / "invalid.json"
        path.write_text(payload)
        with pytest.raises(ValueError):
            eg.read_json(path, 100)


def test_report_backward_compatibility_schema_and_integration(tmp_path: Path) -> None:
    (tmp_path / "main.c").write_text("int main(void) { return 0; }\n")
    result = scan(tmp_path)
    baseline = to_json(result)
    report = json.loads(to_json(result, include_evidence_graph=True))
    assert "evidence_graph" not in json.loads(baseline)
    assert report["findings"] == json.loads(baseline)["findings"]
    assert to_json(result) == baseline
    g = eg.EvidenceGraph.from_dict(report["evidence_graph"])
    eg.import_sbom(
        g,
        {
            "bomFormat": "CycloneDX",
            "components": [
                {"purl": "pkg:pypi/demo@1", "version": "1", "bom-ref": "a"},
                {"purl": "pkg:pypi/other@2", "version": "2", "bom-ref": "b"},
            ],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}],
        },
    )
    eg.import_build(
        g,
        {
            "target": "product",
            "translation_units": [{"path": "main.c", "sha256": "a" * 64, "included": True}],
            "artifact": "build:1",
        },
    )
    firmware = g.node("FirmwareImage", "c" * 64)
    binary = g.node("Binary", "d" * 64)
    run = g.run("firmware-fixture", "completed")
    g.edge(
        firmware,
        binary,
        "contains",
        producer=run,
        method="fixture",
        evidence_refs=["fixture:firmware"],
    )
    from vigil_fuse.hardware_netlist import NetlistTopology, NetlistNet, NetlistEndpoint

    eg.import_netlist(
        g,
        NetlistTopology(
            status="completed",
            sha256="e" * 64,
            components=("J1",),
            nets=(NetlistNet("UART_TX", (NetlistEndpoint("J1", "1", True),)),),
        ),
    )
    eg.import_policy(g, {"policy": "review", "evidence_nodes": [binary], "artifact": "policy:1"})
    assert {
        "Package",
        "TranslationUnit",
        "FirmwareImage",
        "Binary",
        "HardwareComponent",
        "Net",
        "Pin",
        "Policy",
    } <= {n["type"] for n in g.nodes.values()}
    schemas = Path(__file__).parents[1] / "src/vigil_fuse/schemas"
    Draft202012Validator(
        json.loads((schemas / "evidence-graph-1.1.schema.json").read_text())
    ).validate(g.to_dict())
    Draft202012Validator(
        json.loads((schemas / "fuse-report-1.19.schema.json").read_text())
    ).validate(report)


def test_synthetic_hybrid_fixture_links_producer_evidence_to_build_and_hardware_context() -> None:
    fixture_root = Path(__file__).parent / "fixtures" / "producer-federation"
    source_path = fixture_root / "source" / "device_control.c"
    source_bytes = source_path.read_bytes()
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    assert (fixture_root / "binary" / "synthetic-elf-header.bin").is_file()
    assert (fixture_root / "firmware" / "synthetic-firmware.img").is_file()
    assert (fixture_root / "package.json").is_file()
    assert (fixture_root / "config" / "fixture.tf").is_file()

    finding = Finding(
        id="semgrep-finding-1",
        fingerprint="a" * 64,
        rule_id="local.fixture",
        rule_version="1",
        analyzer="semgrep",
        title="Synthetic source pattern",
        severity="low",
        confidence="low",
        category="fixture",
        file="source/device_control.c",
        start_line=3,
        end_line=3,
        evidence="bounded synthetic evidence",
        explanation="Synthetic fixture record only.",
        potential_impact="None established.",
        remediation="Review source context.",
    )
    producer_run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "partial", version="1.2.3", findings=1),),
        findings=(finding,),
        artifacts=(AnalysisArtifact("semgrep-findings.json", "application/json", "b" * 64),),
        input_identity="directory:sha256:" + source_sha256,
        input_sha256=source_sha256,
        execution_modes={"semgrep": "host"},
    )[0]
    blocked_route = ProducerRoute(
        "source.semantic-flow",
        "joern",
        "blocked_by_policy",
        "high",
        reason="No live FUSE runner is available.",
        execution_mode="host",
        execution_status="blocked",
    )
    report = {
        "schema_version": "1.19",
        "target": "synthetic-fixture",
        "scan": {"input_manifest_sha256": source_sha256},
        "coverage": {"analyzers": []},
        "findings": [finding.to_dict()],
        "project_context": {},
        "hardware_inventory": {},
        "hardware_bom": {"components": []},
        "hardware_netlist": {},
        "artifacts": [],
        "producer_federation": {
            "schema_version": "0.1",
            "profile": "deep-source",
            "plan_only": False,
            "routes": [blocked_route.to_dict()],
            "runs": [producer_run.to_dict()],
        },
    }

    graph_result = eg.graph_from_report(report)
    eg.import_build(
        graph_result,
        {
            "target": "synthetic-device",
            "translation_units": [
                {"path": "source/device_control.c", "sha256": source_sha256, "included": True}
            ],
            "artifact": "fixture:compile-commands",
        },
    )
    from vigil_fuse.hardware_netlist import read_netlist_topology

    eg.import_netlist(
        graph_result, read_netlist_topology(fixture_root, "hardware/debug-interface.net")
    )
    run_key, run_record = next(
        (key, value)
        for key, value in graph_result.producer_runs.items()
        if value["artifact"] == producer_run.run_id
    )
    assert run_record["status"] == "partial"
    assert graph_result.coverage[run_key] == "partial"
    assert any(
        edge["producer"] == run_key and edge["method"] == "normalized-producer-evidence"
        for edge in graph_result.edges.values()
    )
    source_node = graph_result.node("File", ["source/device_control.c", source_sha256])
    assert any(
        edge["relation"] == "includes" and edge["target"] == source_node
        for edge in graph_result.edges.values()
    )
    assert any(node["type"] == "HardwareComponent" for node in graph_result.nodes.values())
    assert any(node["type"] == "Net" for node in graph_result.nodes.values())
    route = next(
        node
        for node in graph_result.nodes.values()
        if node["type"] == "Configuration"
        and node["attributes"].get("route_status") == "blocked_by_policy"
    )
    assert route["attributes"]["capability"] == "source.semantic-flow"
    assert any(
        node["type"] == "EvidenceArtifact" and node["attributes"].get("artifact_sha256") == "b" * 64
        for node in graph_result.nodes.values()
    )


def test_existing_kicad_parser_status_is_normalized() -> None:
    from vigil_fuse.hardware_netlist import read_netlist_topology

    root = Path(__file__).parent / "fixtures/hardware"
    g = eg.EvidenceGraph("kicad-fixture")
    eg.import_netlist(g, read_netlist_topology(root, "debug-interface.net"))
    assert "completed" in g.coverage.values()
    assert any(e["relation"] == "connected_to" for e in g.edges.values())
    failed = eg.EvidenceGraph("invalid-kicad")
    eg.import_netlist(failed, read_netlist_topology(root, "missing.net"))
    assert list(failed.coverage.values()) == ["failed"]
