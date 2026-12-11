from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import jsonschema
import pytest

from vigil_fuse.baseline import _completion
from vigil_fuse.model import AnalysisArtifact, AnalyzerStatus, Finding, ScanResult
from vigil_fuse.producer_federation import (
    PROFILE_CAPABILITIES,
    PRODUCERS,
    PRODUCER_PROFILES,
    ProducerCoverage,
    ProducerRoute,
    ProducerRun,
    ProducerSandbox,
    producer_runs_from_analyzers,
    route_profile,
)
from vigil_fuse.reporting import to_json, to_text


def test_standard_profile_uses_available_nonduplicated_adapters() -> None:
    routes = route_profile(
        "standard",
        target_kind="directory",
        available={
            "semgrep": True,
            "trivy": True,
            "syft": True,
            "osv-scanner": True,
        },
        execution_mode="docker",
        execution_modes={
            "semgrep": "host",
            "syft": "host",
            "osv-scanner": "host",
            "trivy": "docker",
        },
        local_semgrep_rules=True,
    )

    assert [(item.capability_id, item.producer_id, item.status) for item in routes] == [
        ("source.pattern", "semgrep", "selected"),
        ("dependency.inventory", "trivy", "selected"),
        ("dependency.advisory", "trivy", "selected"),
        ("iac.configuration", "trivy", "selected"),
        ("secret.current-tree", "trivy", "selected"),
    ]
    assert routes[1].fallback is False
    assert routes[2].fallback is False
    assert routes[0].execution_mode == "host"
    assert routes[3].execution_mode == "docker"


def test_all_profiles_are_registered_and_full_avoids_high_cost_defaults() -> None:
    assert PRODUCER_PROFILES == (
        "standard",
        "deep-source",
        "binary",
        "firmware",
        "deep-firmware",
        "history",
        "full",
    )
    routes = route_profile(
        "full",
        target_kind="directory",
        available={
            name: True for name in ("semgrep", "trivy", "syft", "osv-scanner", "joern", "gitleaks")
        },
        execution_mode="docker",
        local_semgrep_rules=True,
        allow_high_cost=False,
    )

    assert tuple(item.capability_id for item in routes) == PROFILE_CAPABILITIES["standard"]
    assert "source.semantic-flow" not in {item.capability_id for item in routes}
    assert "secret.git-history" not in {item.capability_id for item in routes}


def test_full_profile_routes_applicable_capabilities_for_sbom_and_firmware() -> None:
    available = {name: False for name in PRODUCERS}
    sbom_routes = route_profile(
        "full",
        target_kind="sbom",
        available=available,
        execution_mode="docker",
    )
    firmware_routes = route_profile(
        "full",
        target_kind="firmware-image",
        available=available,
        execution_mode="docker",
    )

    assert {item.capability_id for item in sbom_routes} == {
        "dependency.inventory",
        "dependency.advisory",
    }
    assert {item.capability_id for item in firmware_routes} == {
        "firmware.signature",
        "binary.metadata",
        "binary.callgraph",
    }
    assert {item.capability_id: item.status for item in sbom_routes} == {
        "dependency.inventory": "unavailable",
        "dependency.advisory": "unavailable",
    }
    assert {item.capability_id: item.status for item in firmware_routes} == {
        "firmware.signature": "unavailable",
        "binary.metadata": "blocked_by_policy",
        "binary.callgraph": "blocked_by_policy",
    }
    assert all(item.reason for item in (*sbom_routes, *firmware_routes))


def test_deep_firmware_does_not_claim_unimplemented_emba_as_available() -> None:
    routes = route_profile(
        "deep-firmware",
        target_kind="firmware-image",
        available={"emba": True, "ghidra": True},
        execution_mode="host",
    )

    emba_routes = [item for item in routes if item.producer_id == "emba"]
    assert len(emba_routes) == 2
    assert all(item.status == "unsupported" for item in emba_routes)
    assert all("adapter" in item.reason.casefold() for item in emba_routes)


def test_joern_is_import_only_until_a_live_runner_exists() -> None:
    routes = route_profile(
        "deep-source",
        target_kind="directory",
        available={
            "semgrep": True,
            "syft": True,
            "osv-scanner": True,
            "trivy": True,
            "joern": True,
        },
        execution_mode="docker",
        local_semgrep_rules=True,
    )

    semantic = next(item for item in routes if item.capability_id == "source.semantic-flow")
    assert semantic.status == "unsupported"
    assert semantic.producer_id == "joern"
    assert "import" in semantic.reason.casefold()


def test_unavailable_adapters_remain_unavailable_and_never_clean() -> None:
    routes = route_profile(
        "standard",
        target_kind="directory",
        available={},
        execution_mode="docker",
        local_semgrep_rules=True,
    )

    assert all(
        item.status in {"unavailable", "unsupported", "blocked_by_policy"} for item in routes
    )
    assert all(item.status != "selected" for item in routes)


def test_unauthorized_producer_routes_are_blocked() -> None:
    routes = route_profile(
        "firmware",
        target_kind="firmware-image",
        available={"binwalk": True, "ghidra": True},
        execution_mode="docker",
        authorized=False,
    )

    assert routes
    assert all(item.status == "blocked_by_policy" for item in routes)


def test_trivy_iac_route_is_blocked_without_the_required_docker_sandbox() -> None:
    routes = route_profile(
        "standard",
        target_kind="directory",
        available={"semgrep": True, "syft": True, "osv-scanner": True, "trivy": True},
        execution_mode="host",
        local_semgrep_rules=True,
    )

    iac = next(item for item in routes if item.capability_id == "iac.configuration")
    assert iac.status == "blocked_by_policy"
    assert iac.producer_id == "trivy"
    assert "sandbox" in iac.reason.casefold()


def test_producer_envelope_preserves_status_and_redacts_secret_values() -> None:
    secret = "API_TOKEN=synthetic-secret-value"
    finding = Finding(
        id="trivy-secrets-1",
        fingerprint="a" * 64,
        rule_id="TRIVY-SECRET:test",
        rule_version="1",
        analyzer="trivy-secrets",
        title="Detected credential",
        severity="high",
        confidence="medium",
        category="secrets",
        file="config/local.env",
        start_line=4,
        end_line=4,
        evidence=secret,
        explanation="A secret-like value was detected.",
        potential_impact="Credential misuse.",
        remediation="Rotate the credential.",
    )
    status = AnalyzerStatus(
        "trivy-secrets",
        "partial",
        version="0.1.0",
        detail="The producer reported an incomplete file set.",
        findings=1,
        configuration_sha256="b" * 64,
    )
    artifact = AnalysisArtifact("trivy-secrets.json", "application/json", "c" * 64)

    runs = producer_runs_from_analyzers(
        analyzers=(status,),
        findings=(finding,),
        artifacts=(artifact,),
        input_identity="directory:sha256:" + "d" * 64,
        input_sha256="d" * 64,
        execution_modes={"trivy-secrets": "docker"},
    )

    assert len(runs) == 1
    envelope = runs[0].to_dict()
    assert envelope["status"] == "partial"
    assert envelope["producer_id"] == "trivy"
    assert envelope["evidence"][0]["path"] == "config/local.env"
    assert envelope["artifacts"][0]["sha256"] == "c" * 64
    assert envelope["sandbox"]["network"] == "none"
    assert secret not in str(envelope)


def test_producer_envelope_does_not_copy_untrusted_analyzer_diagnostics() -> None:
    secret = "API_TOKEN=synthetic-secret-from-stderr"
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "failed", detail=secret),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "5" * 64,
        input_sha256="5" * 64,
        execution_modes={"semgrep": "host"},
    )

    serialized = str(runs[0].to_dict())
    assert secret not in serialized
    assert "diagnostics were not copied" in serialized


def test_unavailable_analyzer_status_is_not_normalized_to_completed() -> None:
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "unavailable", detail="not installed"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "e" * 64,
        input_sha256="e" * 64,
        execution_modes={"semgrep": "host"},
    )

    assert runs[0].status == "unavailable"
    assert runs[0].coverage[0].status == "unavailable"


def test_blocked_analyzer_status_remains_blocked_and_unexecuted() -> None:
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "blocked", detail="policy denied execution"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "b" * 64,
        input_sha256="b" * 64,
        execution_modes={"semgrep": "host"},
    )

    assert runs[0].status == "blocked"
    assert runs[0].coverage[0].status == "blocked"
    assert runs[0].to_dict()["sandbox"] == {
        "mode": "host",
        "network": "not-applicable",
        "input_read_only": None,
        "scratch_only": None,
        "resource_limits": None,
        "detail": "Producer was not executed; sandbox restrictions were not applied.",
    }


def test_incompatible_analyzer_status_is_unsupported_and_unexecuted() -> None:
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "incompatible", detail="version mismatch"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "c" * 64,
        input_sha256="c" * 64,
        execution_modes={"semgrep": "host"},
    )

    assert len(runs) == 1
    assert runs[0].status == "unsupported"
    assert runs[0].to_dict()["sandbox"]["network"] == "not-applicable"


@pytest.mark.parametrize("analyzer_name", ["trivy-config", "trivy-secrets"])
def test_host_trivy_capability_outside_registry_is_not_normalized(analyzer_name: str) -> None:
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus(analyzer_name, "completed"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "d" * 64,
        input_sha256="d" * 64,
        execution_modes={analyzer_name: "host"},
    )

    assert runs == ()


def test_run_identity_changes_with_execution_mode_and_tool_digest() -> None:
    analyzer = AnalyzerStatus("gitleaks-history", "completed", version="1.2.3")
    common = {
        "analyzers": (analyzer,),
        "findings": (),
        "artifacts": (),
        "input_identity": "directory:sha256:" + "2" * 64,
        "input_sha256": "2" * 64,
    }
    docker_a = producer_runs_from_analyzers(
        **common,
        execution_modes={"gitleaks-history": "docker"},
        tool_digests={"gitleaks": "a" * 64},
    )[0]
    docker_b = producer_runs_from_analyzers(
        **common,
        execution_modes={"gitleaks-history": "docker"},
        tool_digests={"gitleaks": "b" * 64},
    )[0]
    host = producer_runs_from_analyzers(
        **common,
        execution_modes={"gitleaks-history": "host"},
    )[0]

    assert len({docker_a.run_id, docker_b.run_id, host.run_id}) == 3


def test_producer_run_deserialization_revalidates_bounded_provenance() -> None:
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "partial", version="1.2.3"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "3" * 64,
        input_sha256="3" * 64,
        execution_modes={"semgrep": "host"},
    )[0]

    assert ProducerRun.from_dict(json.loads(json.dumps(run.to_dict()))) == run
    malformed = run.to_dict()
    malformed["sandbox"]["resource_limits"] = "not-a-boolean"
    with pytest.raises(ValueError):
        ProducerRun.from_dict(malformed)
    inconsistent = run.to_dict()
    inconsistent["status"] = "unavailable"
    with pytest.raises(ValueError):
        ProducerRun.from_dict(inconsistent)


def test_producer_run_deserialization_rejects_reference_count_without_evidence() -> None:
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed", version="1.2.3"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "6" * 64,
        input_sha256="6" * 64,
        execution_modes={"semgrep": "host"},
    )[0]
    malformed = run.to_dict()
    malformed["coverage"][0]["findings_observed"] = 1
    malformed["coverage"][0]["findings_referenced"] = 1
    malformed["coverage"][0]["findings_omitted"] = 0

    with pytest.raises(ValueError, match="referenced finding count"):
        ProducerRun.from_dict(malformed)


def test_producer_run_deserialization_rejects_duplicate_coverage_capabilities() -> None:
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed", version="1.2.3"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "6" * 64,
        input_sha256="6" * 64,
        execution_modes={"semgrep": "host"},
    )[0]
    malformed = run.to_dict()
    malformed["coverage"].append(dict(malformed["coverage"][0]))

    with pytest.raises(ValueError, match="Duplicate producer coverage capability"):
        ProducerRun.from_dict(malformed)


def test_producer_run_rejects_execution_modes_outside_registry() -> None:
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed", version="1.2.3"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "7" * 64,
        input_sha256="7" * 64,
        execution_modes={"semgrep": "host"},
    )[0]

    with pytest.raises(ValueError, match="not supported for capability"):
        replace(
            run,
            producer_type="native",
            execution_mode="native",
            sandbox=ProducerSandbox.for_mode("native", executed=True),
        )

    malformed = run.to_dict()
    malformed["producer_id"] = "joern"
    malformed["tool_identity"] = "Joern"
    malformed["capability"] = "source.semantic-flow"
    malformed["coverage"][0]["capability"] = "source.semantic-flow"
    with pytest.raises(ValueError, match="not supported for capability"):
        ProducerRun.from_dict(malformed)

    malformed["producer_type"] = "import"
    malformed["execution_mode"] = "import"
    malformed["sandbox"] = ProducerSandbox.for_mode("import", executed=None).to_dict()
    assert ProducerRun.from_dict(malformed).producer_id == "joern"


def test_producer_coverage_requires_exact_counts_and_no_completed_omissions() -> None:
    with pytest.raises(ValueError, match="inconsistent"):
        ProducerCoverage("source.pattern", "completed", "local rules", 1, 0, 2)

    with pytest.raises(ValueError, match="omitted findings"):
        ProducerCoverage("source.pattern", "completed", "local rules", 1, 0, 1)


def test_producer_run_requires_coverage_and_matching_coverage_status() -> None:
    run = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed", version="1.2.3"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "8" * 64,
        input_sha256="8" * 64,
        execution_modes={"semgrep": "host"},
    )[0]

    without_coverage = run.to_dict()
    without_coverage["coverage"] = []
    with pytest.raises(ValueError, match="coverage record"):
        ProducerRun.from_dict(without_coverage)

    mismatched = run.to_dict()
    mismatched["coverage"][0]["status"] = "partial"
    with pytest.raises(ValueError, match="status does not match"):
        ProducerRun.from_dict(mismatched)

    completed_with_omissions = run.to_dict()
    completed_with_omissions["coverage"][0].update(
        findings_observed=1,
        findings_referenced=0,
        findings_omitted=1,
    )
    with pytest.raises(ValueError, match="omitted findings"):
        ProducerRun.from_dict(completed_with_omissions)


def test_producer_route_rejects_invalid_cost_and_non_boolean_fallback() -> None:
    with pytest.raises(ValueError):
        ProducerRoute("source.pattern", "semgrep", "selected", "unbounded")
    with pytest.raises(ValueError):
        ProducerRoute("source.pattern", "semgrep", "selected", "low", fallback="false")


def test_imported_producer_route_rejects_unregistered_capability() -> None:
    route = {
        "capability": "binary.callgraph",
        "producer": "semgrep",
        "status": "selected",
        "cost": "high",
        "fallback": False,
        "reason": "synthetic imported route",
        "execution_mode": "docker",
    }

    with pytest.raises(ValueError, match="capability is not registered"):
        ProducerRoute.from_dict(route)


def test_imported_producer_route_rejects_unsupported_capability_mode() -> None:
    route = {
        "capability": "source.pattern",
        "producer": "semgrep",
        "status": "selected",
        "cost": "low",
        "fallback": False,
        "reason": "synthetic imported route",
        "execution_mode": "native",
    }

    with pytest.raises(ValueError, match="execution mode is not supported"):
        ProducerRoute.from_dict(route)


def test_imported_producer_route_cannot_select_a_planned_capability() -> None:
    route = {
        "capability": "firmware.deep",
        "producer": "emba",
        "status": "selected",
        "cost": "high",
        "fallback": False,
        "reason": "synthetic imported route",
        "execution_mode": "docker",
    }

    with pytest.raises(ValueError, match="capability is not supported by execution mode"):
        ProducerRoute.from_dict(route)


def test_imported_producer_route_fallback_matches_capability_preference() -> None:
    route = {
        "capability": "dependency.inventory",
        "producer": "syft",
        "status": "selected",
        "cost": "medium",
        "fallback": False,
        "reason": "synthetic imported route",
        "execution_mode": "host",
    }

    with pytest.raises(ValueError, match="fallback flag does not match"):
        ProducerRoute.from_dict(route)

    route["fallback"] = True
    assert ProducerRoute.from_dict(route).fallback is True


def test_selected_producer_route_requires_an_execution_mode() -> None:
    route = {
        "capability": "source.pattern",
        "producer": "semgrep",
        "status": "selected",
        "cost": "low",
        "fallback": False,
        "reason": "synthetic imported route",
        "execution_mode": None,
    }

    with pytest.raises(ValueError, match="execution mode is required"):
        ProducerRoute.from_dict(route)


def test_unavailable_docker_producer_does_not_claim_sandbox_controls_were_applied() -> None:
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("trivy-config", "unavailable", detail="not installed"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "1" * 64,
        input_sha256="1" * 64,
        execution_modes={"trivy-config": "docker"},
    )

    sandbox = runs[0].to_dict()["sandbox"]
    assert sandbox["network"] == "not-applicable"
    assert sandbox["input_read_only"] is None
    assert sandbox["scratch_only"] is None
    assert sandbox["resource_limits"] is None
    assert "not executed" in sandbox["detail"]


def test_failed_docker_producer_does_not_claim_execution_or_sandbox_was_confirmed() -> None:
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("trivy-config", "failed", detail="exit status 2"),),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "4" * 64,
        input_sha256="4" * 64,
        execution_modes={"trivy-config": "docker"},
    )

    sandbox = runs[0].to_dict()["sandbox"]
    assert sandbox["network"] == "not-applicable"
    assert sandbox["input_read_only"] is None
    assert "unconfirmed" in sandbox["detail"]


def test_unsafe_finding_path_is_omitted_and_completed_coverage_becomes_partial() -> None:
    finding = Finding(
        id="semgrep-unsafe-path",
        fingerprint="f" * 64,
        rule_id="local.test",
        rule_version="1",
        analyzer="semgrep",
        title="Synthetic finding",
        severity="low",
        confidence="low",
        category="test",
        file="../outside.c",
        start_line=1,
        end_line=1,
        evidence="bounded synthetic evidence",
        explanation="Test-only record.",
        potential_impact="None.",
        remediation="None.",
    )
    runs = producer_runs_from_analyzers(
        analyzers=(AnalyzerStatus("semgrep", "completed", findings=1),),
        findings=(finding,),
        artifacts=(),
        input_identity="directory:sha256:" + "f" * 64,
        input_sha256="f" * 64,
        execution_modes={"semgrep": "host"},
    )

    assert runs[0].status == "partial"
    assert runs[0].coverage[0].findings_omitted == 1
    assert runs[0].evidence == ()


def test_trivy_producer_runs_separate_iac_and_image_findings() -> None:
    iac_finding = Finding(
        id="trivy-iac-finding",
        fingerprint="a" * 64,
        rule_id="TRIVY:AVD-DS-0002",
        rule_version="1",
        analyzer="trivy",
        title="Synthetic IaC finding",
        severity="medium",
        confidence="medium",
        category="test",
        file="Dockerfile",
        start_line=1,
        end_line=1,
        evidence="Synthetic IaC evidence.",
        explanation="Test-only finding.",
        potential_impact="None.",
        remediation="None.",
    )
    image_finding = Finding(
        id="trivy-image-finding",
        fingerprint="b" * 64,
        rule_id="TRIVY-CVE-2026-12345",
        rule_version="1",
        analyzer="trivy",
        title="Synthetic image finding",
        severity="medium",
        confidence="medium",
        category="test",
        file="container-image",
        start_line=None,
        end_line=None,
        evidence="Synthetic image evidence.",
        explanation="Test-only finding.",
        potential_impact="None.",
        remediation="None.",
    )

    runs = producer_runs_from_analyzers(
        analyzers=(
            AnalyzerStatus("trivy-config", "completed", findings=1),
            AnalyzerStatus("trivy-image", "completed", findings=1),
        ),
        findings=(iac_finding, image_finding),
        artifacts=(),
        input_identity="directory:sha256:" + "2" * 64,
        input_sha256="2" * 64,
        execution_modes={"trivy-config": "docker", "trivy-image": "host"},
    )

    by_capability = {run.capability_id: run for run in runs}
    assert [ref.finding_id for ref in by_capability["iac.configuration"].evidence] == [
        "trivy-iac-finding"
    ]
    assert [ref.finding_id for ref in by_capability["container.image"].evidence] == [
        "trivy-image-finding"
    ]


def test_invalid_producer_input_identity_is_rejected() -> None:
    try:
        producer_runs_from_analyzers(
            analyzers=(),
            findings=(),
            artifacts=(),
            input_identity="target\nsecret",
            input_sha256="1" * 64,
            execution_modes={},
        )
    except ValueError as error:
        assert "producer text" in str(error).casefold()
    else:
        raise AssertionError("Invalid producer identity should be rejected")


def test_scan_report_serializes_the_producer_contract_and_validates_schema() -> None:
    detail = ("diagnostic-" * 60) + "\n\u202eend"
    analyzer_status = AnalyzerStatus("semgrep", "completed", version="1.2.3", detail=detail)
    run = producer_runs_from_analyzers(
        analyzers=(analyzer_status,),
        findings=(),
        artifacts=(),
        input_identity="directory:sha256:" + "a" * 64,
        input_sha256="a" * 64,
        execution_modes={"semgrep": "host"},
    )[0]
    result = ScanResult(
        target="example",
        target_kind="directory",
        profile="generic",
        started_at="2026-12-04T00:00:00Z",
        completed_at="2026-12-04T00:00:01Z",
        input_manifest_sha256="a" * 64,
        files_discovered=1,
        files_selected=1,
        files_filtered=0,
        files_scanned=1,
        files_skipped_by_reason={},
        rules_available=(),
        rules_enabled=(),
        analyzers=(analyzer_status,),
        findings=(),
        producer_profile="standard",
        producer_routes=(
            ProducerRoute(
                "source.pattern",
                "semgrep",
                "selected",
                "low",
                reason="local rules",
                execution_mode="host",
                execution_status="executed",
            ),
        ),
        producer_runs=(run,),
    )

    report = json.loads(to_json(result))
    assert report["producer_federation"]["profile"] == "standard"
    assert report["producer_federation"]["routes"][0]["capability"] == "source.pattern"
    assert report["producer_federation"]["runs"][0]["producer_id"] == "semgrep"
    analyzer_detail = report["coverage"]["analyzers"][0]["detail"]
    assert len(analyzer_detail) == 512
    assert analyzer_detail.startswith("diagnostic-")
    assert "\n" not in analyzer_detail
    assert "\u202e" not in analyzer_detail
    schema_path = (
        Path(__file__).parents[1]
        / "src"
        / "vigil_fuse"
        / "schemas"
        / "fuse-report-1.19.schema.json"
    )
    jsonschema.validate(report, json.loads(schema_path.read_text(encoding="utf-8")))

    text_report = to_text(result)
    assert "Evidence producer federation:" in text_report
    assert "  Profile: standard" in text_report
    assert "  Route source.pattern: semgrep (selected; execution=executed; cost=low)" in text_report
    assert "  Run semgrep / source.pattern: completed (version 1.2.3; mode=host" in text_report
    analyzer_line = next(
        line for line in text_report.splitlines() if line.startswith("  semgrep: completed")
    )
    assert len(analyzer_line) < 550
    assert analyzer_line.endswith("…)")
    assert "\u202e" not in analyzer_line
    assert "Federation state: execution requested; route outcomes and runs follow." in text_report


def test_blocked_analyzer_report_is_schema_valid_and_incomplete(tmp_path: Path) -> None:
    result = ScanResult(
        target="example",
        target_kind="directory",
        profile="generic",
        started_at="2026-12-04T00:00:00Z",
        completed_at="2026-12-04T00:00:01Z",
        input_manifest_sha256="b" * 64,
        files_discovered=1,
        files_selected=1,
        files_filtered=0,
        files_scanned=0,
        files_skipped_by_reason={},
        rules_available=(),
        rules_enabled=(),
        analyzers=(AnalyzerStatus("semgrep", "blocked", detail="policy denied execution"),),
        findings=(),
    )
    report = json.loads(to_json(result))
    schema_path = (
        Path(__file__).parents[1]
        / "src"
        / "vigil_fuse"
        / "schemas"
        / "fuse-report-1.19.schema.json"
    )

    jsonschema.validate(report, json.loads(schema_path.read_text(encoding="utf-8")))
    assert report["software_security"]["lanes"]["semgrep"] == "blocked"
    complete, reasons = _completion(report)
    assert not complete
    assert "semgrep status is blocked." in reasons
