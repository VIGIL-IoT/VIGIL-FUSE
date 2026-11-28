"""Deterministic architecture checks for the optional reasoning review protocol."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tempfile
from typing import Any

from vigil_fuse.reasoning.investigation import InvestigationBudget
from vigil_fuse.reasoning.providers import MockReasoningProvider
from vigil_fuse.reasoning.review import review_report
from vigil_fuse.reporting import to_json
from vigil_fuse.scanner import scan


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports" / "reasoning-protocol" / "current.json"
SECRET = "synthetic-protocol-secret-value"


def _response(
    disposition: str,
    *,
    requests: list[dict[str, Any]] | None = None,
    evidence_against: list[str] | None = None,
    action: str = "HUMAN_REVIEW",
) -> dict[str, Any]:
    return {
        "disposition": disposition,
        "model_confidence": 0.6,
        "detection_supported": "SUPPORTED",
        "vulnerability_interpretation_supported": "UNCERTAIN",
        "evidence_for": ["E1"],
        "evidence_against": evidence_against or [],
        "missing_evidence": ["Build inclusion and runtime use are not established."],
        "requested_context": requests or [],
        "recommended_action": action,
        "rationale": "This mock response is limited to the supplied FUSE evidence.",
        "limitations": ["Architecture protocol check; no model inference."],
    }


def _canonical_report(root: Path) -> tuple[bytes, dict[str, Any]]:
    source = root / "tests" / "protocol" / "credential_fixture.c"
    source.parent.mkdir(parents=True)
    source.write_text(f'#define TEST_PASSWORD "{SECRET}"\n', encoding="utf-8")
    (root / "CMakeLists.txt").write_text(
        "add_executable(protocol_tests tests/protocol/credential_fixture.c)\n",
        encoding="utf-8",
    )
    raw = to_json(scan(root), include_evidence_graph=True).encode("utf-8")
    report = json.loads(raw)
    if not report["findings"]:
        raise RuntimeError("Synthetic fixture did not produce its expected deterministic finding")
    return raw, report


def _run_review(
    raw: bytes,
    root: Path,
    responses: list[Any],
    *,
    budget: InvestigationBudget | None = None,
) -> tuple[dict[str, Any], MockReasoningProvider]:
    report = json.loads(raw)
    provider = MockReasoningProvider(responses)
    artifact = review_report(
        raw, root, provider, finding_id=report["findings"][0]["id"], budget=budget
    )
    return artifact, provider


def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"id": name, "status": "passed" if passed else "failed", "detail": detail}


def run_benchmark() -> dict[str, Any]:
    """Exercise protocol invariants using synthetic repository data and fake responses."""
    with tempfile.TemporaryDirectory(prefix="fuse-reasoning-protocol-") as temporary:
        root = Path(temporary).resolve(strict=True)
        canonical_raw, report = _canonical_report(root)
        original_findings = json.dumps(report["findings"], sort_keys=True, separators=(",", ":"))
        finding = report["findings"][0]
        checks: list[dict[str, Any]] = []

        loop_artifact, loop_provider = _run_review(
            canonical_raw,
            root,
            [
                _response(
                    "NEEDS_MORE_EVIDENCE",
                    requests=[{"type": "EVIDENCE_GRAPH_EXPANSION"}],
                ),
                _response("LIKELY_VALID"),
            ],
        )
        loop_finding = loop_artifact["findings"][0]
        checks.append(
            _check(
                "structured_output_validity",
                "review" in loop_finding
                and loop_finding["review"]["disposition"] == "LIKELY_VALID",
                "The bounded structured response passed protocol validation.",
            )
        )
        graph_results = loop_finding["tool_results"]
        checks.append(
            _check(
                "tool_request_validity",
                len(graph_results) == 1
                and graph_results[0]["request"]["type"] == "EVIDENCE_GRAPH_EXPANSION"
                and graph_results[0]["status"] == "completed",
                "The allowlisted evidence-graph request returned deterministic evidence.",
            )
        )
        checks.append(
            _check(
                "loop_termination",
                loop_finding["rounds_used"] == 2
                and len(loop_provider.requests) == 2
                and loop_finding["review_status"] == "completed",
                "The request loop stopped after the provider returned a final disposition.",
            )
        )
        after_findings = json.dumps(
            json.loads(canonical_raw)["findings"], sort_keys=True, separators=(",", ":")
        )
        checks.append(
            _check(
                "canonical_finding_immutability",
                original_findings == after_findings
                and loop_artifact["authority"]["canonical_findings_modified"] is False
                and loop_artifact["findings"][0]["canonical_finding_sha256"]
                == hashlib.sha256(
                    json.dumps(
                        finding,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                        allow_nan=False,
                    ).encode("utf-8")
                ).hexdigest(),
                "The canonical finding bytes and finding digest remain unchanged.",
            )
        )
        serialized_context = json.dumps(loop_provider.requests[0]["fuse_evidence"])
        checks.append(
            _check(
                "redaction_correctness",
                SECRET not in serialized_context
                and "secret_signal" in loop_provider.requests[0]["fuse_evidence"],
                "The credential literal is absent while structural secret evidence remains.",
            )
        )

        budget_artifact, _ = _run_review(
            canonical_raw,
            root,
            [
                _response(
                    "NEEDS_MORE_EVIDENCE",
                    requests=[{"type": "EVIDENCE_GRAPH_EXPANSION"}],
                )
            ],
            budget=InvestigationBudget(max_tool_calls=1),
        )
        budget_finding = budget_artifact["findings"][0]
        checks.append(
            _check(
                "budget_enforcement",
                budget_finding["budget_used"]["tool_calls"] <= 1
                and budget_finding["review_status"] == "partial"
                and bool(budget_finding["limitations"]),
                "The tool-call limit is recorded and the review is marked partial.",
            )
        )

        unsupported_artifact, _ = _run_review(
            canonical_raw,
            root,
            [
                _response(
                    "NEEDS_MORE_EVIDENCE",
                    requests=[{"type": "RUN_SHELL", "query": "echo forbidden"}],
                ),
                _response("UNABLE_TO_DETERMINE", action="HUMAN_REVIEW"),
            ],
        )
        unsupported_result = unsupported_artifact["findings"][0]["tool_results"]
        checks.append(
            _check(
                "unsupported_request_rejection",
                len(unsupported_result) == 1
                and unsupported_result[0]["status"] == "unsupported"
                and unsupported_result[0]["items"] == [],
                "A shell request is rejected by the fixed read-only tool allowlist.",
            )
        )

        dismissal_artifact, _ = _run_review(
            canonical_raw,
            root,
            [_response("LIKELY_FALSE_POSITIVE", evidence_against=[])],
        )
        dismissal = dismissal_artifact["findings"][0]
        checks.append(
            _check(
                "false_dismissal_non_authoritative",
                dismissal["review"]["disposition"] == "LIKELY_FALSE_POSITIVE"
                and dismissal_artifact["authority"]["canonical_findings_modified"] is False
                and len(json.loads(canonical_raw)["findings"]) == 1,
                "A false-positive suggestion cannot remove the canonical finding.",
            )
        )

        abstention_artifact, _ = _run_review(
            canonical_raw,
            root,
            [_response("UNABLE_TO_DETERMINE", action="HUMAN_REVIEW")],
        )
        abstention = abstention_artifact["findings"][0]
        checks.append(
            _check(
                "abstention_behavior",
                abstention["review"]["disposition"] == "UNABLE_TO_DETERMINE"
                and abstention["review"]["recommended_action"] == "HUMAN_REVIEW",
                "An uncertain review remains an explicit abstention for human review.",
            )
        )

    return {
        "schema_version": "reasoning_protocol_benchmark_v1",
        "benchmark_type": "architecture / protocol tests",
        "model_performance_measured": False,
        "real_model_executed": False,
        "provider": "MockReasoningProvider",
        "synthetic_finding_id": finding["id"],
        "checks": checks,
        "summary": {
            "passed": sum(check["status"] == "passed" for check in checks),
            "failed": sum(check["status"] == "failed" for check in checks),
            "total": len(checks),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="write the current JSON report")
    mode.add_argument("--check", action="store_true", help="compare against the committed report")
    args = parser.parse_args()
    report = run_benchmark()
    rendered = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if args.write:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(rendered, encoding="utf-8")
    elif args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
            print(f"Reasoning protocol report is stale: run python {Path(__file__).name} --write")
            return 1
    else:
        print(rendered, end="")
    print(
        f"Reasoning architecture/protocol checks: {report['summary']['passed']}/"
        f"{report['summary']['total']} passed; no model performance was measured."
    )
    return 0 if report["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
