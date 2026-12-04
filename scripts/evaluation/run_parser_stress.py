from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import time
from collections import Counter
from pathlib import Path
from typing import Any

from vigil_fuse.reporting import to_json
from vigil_fuse.sarif import to_sarif
from vigil_fuse.scanner import scan


ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = (
    ROOT / "reports" / "evaluation-program" / "0.7-ground-truth" / "parser-stress-manifest-v1.json"
)
PARSE_STATES = (
    "fully_parsed_files",
    "partially_parsed_files",
    "unparseable_files",
    "unsupported_files",
    "failed_files",
    "not_processed_files",
)
GIT_COMMAND_TIMEOUT_SECONDS = 30


def _sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _git(checkout: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(checkout), *args],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise ValueError("Git metadata verification timed out") from None
    if result.returncode != 0:
        raise ValueError("Could not verify repository checkout metadata")
    return result.stdout.strip()


def verify_checkout(checkout: Path, commit_sha: str) -> None:
    if not checkout.is_dir():
        raise ValueError("A declared repository checkout is missing")
    if _git(checkout, "rev-parse", "HEAD") != commit_sha:
        raise ValueError("Repository checkout does not match its manifest SHA")
    if _git(checkout, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Repository checkout is not clean")


def _checkout_path(checkout_root: Path, repository: str) -> Path:
    if not isinstance(repository, str):
        raise ValueError("Manifest repository identifier is invalid")
    owner_and_repository = repository.split("/")
    if len(owner_and_repository) != 2 or any(
        not part or part in {".", ".."} or re.fullmatch(r"[A-Za-z0-9_.-]+", part) is None
        for part in owner_and_repository
    ):
        raise ValueError("Manifest repository identifier is invalid")

    resolved_root = checkout_root.expanduser().resolve()
    checkout = (resolved_root / owner_and_repository[1]).resolve()
    if checkout.parent != resolved_root:
        raise ValueError("Repository checkout must stay directly under the checkout root")
    return checkout


def _parse_coverage(analyzer: Any) -> dict[str, Any] | None:
    coverage = getattr(analyzer, "parse_coverage", None)
    if coverage is None:
        return None
    reason_counts = Counter(str(item.reason) for item in coverage.diagnostics)
    return {
        "selected_files": coverage.selected_files,
        "fully_parsed_files": coverage.fully_parsed_files,
        "partially_parsed_files": coverage.partially_parsed_files,
        "unparseable_files": coverage.unparseable_files,
        "unsupported_files": coverage.unsupported_files,
        "failed_files": coverage.failed_files,
        "not_processed_files": coverage.not_processed_files,
        "diagnostics_retained": len(coverage.diagnostics),
        "diagnostics_omitted": coverage.diagnostics_omitted,
        "diagnostic_reasons_retained": dict(sorted(reason_counts.items())),
    }


def _diagnostic_projection(result: Any) -> list[dict[str, Any]]:
    projection: list[dict[str, Any]] = []
    for analyzer in result.analyzers:
        coverage = getattr(analyzer, "parse_coverage", None)
        if coverage is None:
            continue
        for item in coverage.diagnostics:
            projection.append(
                {
                    "analyzer": analyzer.name,
                    "parser": item.parser,
                    "status": item.status,
                    "reason": item.reason,
                    "error_count": item.error_count,
                    "recovered_regions": item.recovered_regions,
                }
            )
    return projection


def _sarif_projection(result: Any) -> tuple[list[dict[str, Any]], int]:
    document = json.loads(to_sarif(result))
    results = document["runs"][0]["results"]
    projection = []
    for item in results:
        projection.append(
            {
                "rule_id": item.get("ruleId"),
                "level": item.get("level"),
                "partial_fingerprints": item.get("partialFingerprints", {}),
                "locations": [
                    {
                        "uri": location.get("physicalLocation", {})
                        .get("artifactLocation", {})
                        .get("uri"),
                        "start_line": location.get("physicalLocation", {})
                        .get("region", {})
                        .get("startLine"),
                    }
                    for location in item.get("locations", [])
                ],
            }
        )
    return projection, len(results)


def _identity_projection(report: dict[str, Any]) -> dict[str, Any]:
    identity = report.get("project_identity", {})
    keys = ("primary_type", "subtype", "confidence", "evidence_score", "domains", "complete")
    return {key: identity.get(key) for key in keys}


def _inventory_projection(report: dict[str, Any]) -> dict[str, Any]:
    inventory = report.get("project_inventory", {})
    languages = inventory.get("languages", [])
    if isinstance(languages, dict):
        language_summary = sorted((str(key), value) for key, value in languages.items())
    elif isinstance(languages, list):
        language_summary = []
        for item in languages:
            if isinstance(item, str):
                language_summary.append((item, None))
            elif isinstance(item, dict):
                name = item.get("language") or item.get("name") or item.get("id")
                count = item.get("files") or item.get("file_count") or item.get("bytes")
                if isinstance(name, str):
                    language_summary.append((name, count))
        language_summary.sort(key=lambda item: item[0])
    else:
        language_summary = []
    manifests = inventory.get("dependency_manifests", [])
    return {
        "files_observed": inventory.get("files_observed"),
        "complete": inventory.get("complete"),
        "languages": language_summary,
        "dependency_manifest_count": len(manifests) if isinstance(manifests, list) else None,
    }


def _detail_summary(detail: Any) -> dict[str, Any] | None:
    if not detail:
        return None
    text = str(detail)
    match = re.search(
        r"Evaluated (\d+) selected input\(s\).*?prefilter excluded (\d+) inputs.*?Other selected inputs were skipped or limited\.",
        text,
    )
    if match:
        return {
            "category": "prefiltered_with_other_inputs_skipped_or_limited",
            "evaluated_inputs": int(match.group(1)),
            "prefilter_excluded_inputs": int(match.group(2)),
        }
    if "One or more selected files were skipped" in text:
        return {"category": "one_or_more_selected_files_skipped"}
    return {"category": "other_detail", "detail_length": len(text)}


def _snapshot(result: Any) -> dict[str, Any]:
    report = json.loads(to_json(result))
    findings = [
        {
            "rule_id": item.get("rule_id"),
            "fingerprint": item.get("fingerprint"),
            "severity": item.get("severity"),
            "confidence": item.get("confidence"),
            "location": item.get("location"),
        }
        for item in report.get("findings", [])
    ]
    analyzer_summaries = []
    analyzer_digest_projection = []
    parse_inputs: Counter[str] = Counter()
    analyzer_statuses: Counter[str] = Counter()
    for analyzer in result.analyzers:
        coverage = _parse_coverage(analyzer)
        analyzer_statuses[str(analyzer.status)] += 1
        summary = {
            "name": analyzer.name,
            "status": str(analyzer.status),
            "findings": analyzer.findings,
            "parse_coverage": coverage,
            "detail_summary": _detail_summary(analyzer.detail),
        }
        analyzer_summaries.append(summary)
        analyzer_digest_projection.append(
            {key: summary[key] for key in ("name", "status", "findings", "parse_coverage")}
        )
        if coverage is not None:
            for key in PARSE_STATES:
                parse_inputs[key] += coverage[key]
    diagnostics = _diagnostic_projection(result)
    sarif, sarif_count = _sarif_projection(result)
    identity = _identity_projection(report)
    inventory = _inventory_projection(report)
    components = {
        "findings_ordered": _sha256(findings),
        "coverage": _sha256(analyzer_digest_projection),
        "parse_diagnostics_ordered": _sha256(diagnostics),
        "project_identity": _sha256(identity),
        "inventory": _sha256(inventory),
        "sarif_semantics": _sha256(sarif),
    }
    return {
        "status": "completed",
        "files_discovered": result.files_discovered,
        "files_selected": result.files_selected,
        "files_scanned": result.files_scanned,
        "source_bytes_read": result.source_bytes_read,
        "finding_count": len(findings),
        "finding_rule_counts": dict(
            sorted(Counter(item.get("rule_id", "unknown") for item in findings).items())
        ),
        "finding_severity_counts": dict(
            sorted(Counter(item.get("severity", "unknown") for item in findings).items())
        ),
        "sarif_result_count": sarif_count,
        "analyzer_status_counts": dict(sorted(analyzer_statuses.items())),
        "parse_analyzer_input_totals": dict(parse_inputs),
        "analyzer_summaries": analyzer_summaries,
        "parse_analyzers": [
            item for item in analyzer_summaries if item["parse_coverage"] is not None
        ],
        "diagnostic_count": len(diagnostics),
        "stable_component_sha256": components,
    }


def run_repository(
    repository: dict[str, Any], checkout: Path, passes: int, max_scan_seconds: int
) -> dict[str, Any]:
    commit_sha = repository["commit_sha"]
    verify_checkout(checkout, commit_sha)
    runs = []
    for pass_index in range(1, passes + 1):
        started = time.perf_counter()
        result = scan(
            checkout,
            profile="generic",
            target_label=repository["repository"],
            max_scan_seconds=max_scan_seconds,
        )
        elapsed = round(time.perf_counter() - started, 3)
        snapshot = _snapshot(result)
        snapshot["elapsed_seconds"] = elapsed
        runs.append(snapshot)
        print(f"SCANNED {repository['repository']} run={pass_index} seconds={elapsed}", flush=True)
    first = runs[0]["stable_component_sha256"]
    mismatch_names: set[str] = set()
    for run in runs[1:]:
        current = run["stable_component_sha256"]
        mismatch_names.update(
            name for name in first.keys() | current.keys() if first.get(name) != current.get(name)
        )
    mismatches = sorted(mismatch_names)
    return {
        "repository": repository["repository"],
        "commit_sha": commit_sha,
        "group": repository["group"],
        "status": "completed",
        "repeat_semantic_match": not mismatches,
        "mismatched_components": mismatches,
        "runs": runs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Repeat source-only FUSE scans on frozen parser-stress repositories."
    )
    parser.add_argument("--checkout-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repository", action="append", dest="repositories")
    parser.add_argument("--passes", type=int, default=2)
    parser.add_argument("--max-scan-seconds", type=int, default=120)
    arguments = parser.parse_args()
    if arguments.passes < 2 or arguments.max_scan_seconds <= 0:
        raise SystemExit("At least two passes and a positive scan timeout are required")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    declared = manifest["repositories"]
    requested = set(arguments.repositories or [])
    selected = [item for item in declared if not requested or item["repository"] in requested]
    if requested and {item["repository"] for item in selected} != requested:
        raise SystemExit("A requested repository is not present in the checked-in manifest")
    if not selected:
        raise SystemExit("No repositories were selected")
    records = []
    for repository in selected:
        checkout = _checkout_path(arguments.checkout_root, repository["repository"])
        records.append(
            run_repository(repository, checkout, arguments.passes, arguments.max_scan_seconds)
        )
    mismatches = sum(not item["repeat_semantic_match"] for item in records)
    payload = {
        "schema_version": "fuse_parser_stress_runs_v1",
        "scanner_version": "0.6.0",
        "manifest_version": manifest["dataset_version"],
        "profile": "generic",
        "network_during_scan": False,
        "target_code_executed": False,
        "public_builds_run": False,
        "passes": arguments.passes,
        "repositories_attempted": len(records),
        "repositories_completed": sum(item["status"] == "completed" for item in records),
        "semantic_mismatches": mismatches,
        "repositories": records,
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {"repositories": len(records), "semantic_mismatches": mismatches}, sort_keys=True
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
