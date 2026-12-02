from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any


RULE_DESCRIPTIONS = {
    "FUSE001": "A credential-like literal heuristic matched. Review context without copying the matched value.",
    "FUSE002": "A private-key material signal was reported.",
    "FUSE003": "A TLS verification bypass signal was reported.",
    "FUSE004": "A plaintext HTTP endpoint signal was reported.",
    "FUSE-SW001": "A Python subprocess shell-execution signal was reported.",
    "FUSE-SW002": "A mutable Docker image tag signal was reported.",
    "FUSE-GHA-002": "A GitHub Actions configuration signal was reported.",
}
SEVERITIES = {"critical", "high", "medium", "low", "info", "unknown"}
CONFIDENCES = {"critical", "high", "medium", "low", "unknown"}
HEX_256 = re.compile(r"[0-9a-f]{64}\Z")
REPOSITORY_ID = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
COMMIT_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z", re.IGNORECASE)
PRIMARY_CATEGORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+ /-]{0,127}\Z")
SUPPORT_STATE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}\Z")


def safe_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("Finding location must be a nonempty relative path")
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or ".." in path.parts or re.match(r"^[A-Za-z]:", normalized):
        raise ValueError("Finding location must not be absolute or traverse parents")
    return path.as_posix()


def path_role(relative_path: str) -> str:
    parts = {part.casefold() for part in PurePosixPath(relative_path).parts}
    if parts & {
        "test",
        "tests",
        "example",
        "examples",
        "demo",
        "docs",
        "doc",
        "fixture",
        "fixtures",
    }:
        return "test_example_or_documentation"
    if parts & {"vendor", "third_party", "third-party", "generated", "build", "dist"}:
        return "generated_or_vendor"
    return "repository_source_or_other"


def _safe_confidence(value: Any) -> str:
    if isinstance(value, str) and value.casefold() in CONFIDENCES:
        return value.casefold()
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1:
        return "numeric"
    return "unknown"


def make_packet(
    finding: dict[str, Any],
    repository: dict[str, Any],
    bundle_reference: str,
) -> dict[str, Any]:
    repository_id = repository.get("repository")
    commit_sha = repository.get("commit_sha")
    primary_category = repository.get("primary_category")
    coverage_support = repository.get("coverage_support", "unknown")
    if not isinstance(repository_id, str) or REPOSITORY_ID.fullmatch(repository_id) is None:
        raise ValueError("Packet metadata contains an invalid repository identity")
    if not isinstance(commit_sha, str) or COMMIT_SHA.fullmatch(commit_sha) is None:
        raise ValueError("Packet metadata contains an invalid commit digest")
    if (
        not isinstance(primary_category, str)
        or PRIMARY_CATEGORY.fullmatch(primary_category) is None
    ):
        raise ValueError("Packet metadata contains an invalid primary category")
    if not isinstance(coverage_support, str) or SUPPORT_STATE.fullmatch(coverage_support) is None:
        raise ValueError("Packet metadata contains an invalid coverage support state")
    try:
        safe_bundle_reference = safe_relative_path(bundle_reference)
    except ValueError as error:
        raise ValueError("Packet metadata must use a relative source bundle reference") from error

    rule_id = finding.get("rule_id")
    severity = finding.get("severity")
    location = finding.get("location")
    if not isinstance(rule_id, str) or rule_id not in RULE_DESCRIPTIONS:
        raise ValueError("Finding uses a rule outside the declared review cohort")
    if not isinstance(severity, str) or severity.casefold() not in SEVERITIES:
        raise ValueError("Finding has an unknown severity value")
    if not isinstance(location, dict):
        raise ValueError("Finding location is missing")
    relative_path = safe_relative_path(location.get("file"))
    fingerprint = finding.get("fingerprint")
    if not isinstance(fingerprint, str) or HEX_256.fullmatch(fingerprint) is None:
        raise ValueError("Finding fingerprint is not a SHA-256 digest")
    line = location.get("start_line")
    if not isinstance(line, int) or isinstance(line, bool) or line < 1:
        raise ValueError("Finding start line must be a positive integer")

    return {
        "packet_id": "FUSE-REVIEW-" + fingerprint[:16],
        "finding_fingerprint_sha256": fingerprint,
        "rule_id": rule_id,
        "rule_description": RULE_DESCRIPTIONS[rule_id],
        "severity": severity.casefold(),
        "confidence": _safe_confidence(finding.get("confidence")),
        "repository": repository_id,
        "commit_sha": commit_sha.casefold(),
        "primary_category": primary_category,
        "coverage_support_state": coverage_support.casefold(),
        "relative_path": relative_path,
        "line": line,
        "path_role_heuristic": path_role(relative_path),
        "source_bundle_reference": safe_bundle_reference,
        "context_summary": "Static signal only. The matched source excerpt and raw finding text are intentionally omitted.",
        "build_inclusion_evidence": "unknown",
        "validation_evidence": "FUSE 0.6.0 static scan report only; build, runtime, and deployment reachability are unverified.",
        "reason_for_uncertainty": "A human must inspect the pinned source context and establish applicability, sanitization, production inclusion, and reachability.",
        "adjudication": {"status": "PENDING", "label": None, "rationale": None},
    }


def _repository_index(
    rows: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    index: dict[str, dict[str, Any]] = {}
    by_repository: dict[str, dict[str, Any]] = {}
    for row in rows:
        repository = row.get("repository")
        if not isinstance(repository, str) or "/" not in repository:
            raise ValueError("Aggregate contains a malformed repository identity")
        by_repository[repository] = row
        for key in (
            repository.casefold(),
            repository.rsplit("/", 1)[-1].casefold(),
            str(row.get("id", "")).casefold(),
        ):
            if key:
                previous = index.get(key)
                if previous is not None and previous["repository"] != repository:
                    index.pop(key, None)
                elif previous is None:
                    index[key] = row
    return index, by_repository


def _load_scan_runs(campaign_dir: Path) -> dict[tuple[str, str], list[dict[str, Any]]]:
    runs: dict[tuple[str, str], list[dict[str, Any]]] = {}
    metadata_paths = sorted(
        set(campaign_dir.rglob("scan-runs.json")) | set(campaign_dir.rglob("scan-checkpoint.json"))
    )
    for path in metadata_paths:
        metadata = json.loads(path.read_text(encoding="utf-8"))
        for run in metadata.get("runs", []):
            repository = str(run.get("repository", "")).casefold()
            report_directory = str(run.get("report_directory", ""))
            directory_name = (
                report_directory.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
            )
            if repository and directory_name:
                runs.setdefault((repository, directory_name), []).append(run)
    return runs


def load_canonical_findings(campaign_dir: Path) -> tuple[list[dict[str, Any]], int, int]:
    aggregate_path = campaign_dir / "aggregate-100-repository-results.json"
    if not aggregate_path.is_file():
        raise ValueError("Field campaign aggregate is missing")
    aggregate = json.loads(aggregate_path.read_text(encoding="utf-8"))
    rows = aggregate.get("repositories")
    if not isinstance(rows, list) or len(rows) != 100:
        raise ValueError("Expected the versioned 100-repository field cohort")
    index, by_repository = _repository_index(rows)
    scan_runs = _load_scan_runs(campaign_dir)
    selected: dict[str, tuple[tuple[int, str], Path, dict[str, Any]]] = {}
    reports = sorted(campaign_dir.rglob("findings.json"))
    for path in reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        target_label = str(report.get("scan", {}).get("target_label", "")).casefold()
        target_path = str(report.get("target", ""))
        target_name = target_path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
        folder = path.parent.name.casefold().split("-attempt-", 1)[0]
        repository = index.get(target_label) or index.get(target_name) or index.get(folder)
        if repository is None:
            continue
        if report.get("scan", {}).get("target_label"):
            label = str(report["scan"]["target_label"]).casefold()
            if "/" in label and label != repository["repository"].casefold():
                raise ValueError("Report target label conflicts with aggregate repository identity")
        repo_key = repository["repository"]
        if report.get("provenance", {}).get("status") == "present" and report.get(
            "provenance", {}
        ).get("subject_name"):
            subject = str(report["provenance"]["subject_name"]).casefold()
            if subject not in {repo_key.casefold(), repo_key.rsplit("/", 1)[-1].casefold()}:
                raise ValueError(
                    "Report provenance subject conflicts with aggregate repository identity"
                )
        priority = (
            0 if "attempt-01" in path.parent.name.casefold() else 1,
            path.relative_to(campaign_dir).as_posix(),
        )
        previous = selected.get(repo_key)
        if previous is None or priority < previous[0]:
            selected[repo_key] = (priority, path, report)

    if len(selected) != 100:
        raise ValueError(
            f"Expected one canonical report for 100 repositories; found {len(selected)}"
        )
    records: list[dict[str, Any]] = []
    total = 0
    for repository_name, (_, path, report) in sorted(selected.items()):
        repository = by_repository[repository_name]
        run_metadata = scan_runs.get((repository_name.casefold(), path.parent.name.casefold()), [])
        matching_runs = [
            run
            for run in run_metadata
            if run.get("commit_sha") == repository.get("commit_sha")
            and run.get("actual_commit_sha") == repository.get("commit_sha")
            and run.get("target_code_executed") is False
        ]
        if not matching_runs:
            raise ValueError(
                f"No source-only run record matches the pinned SHA for {repository_name}"
            )
        findings = report.get("findings")
        if not isinstance(findings, list) or len(findings) != repository.get("finding_count"):
            raise ValueError(f"Canonical finding count disagrees for {repository_name}")
        bundle_reference = path.relative_to(campaign_dir).as_posix()
        records.extend(make_packet(finding, repository, bundle_reference) for finding in findings)
        total += len(findings)
    if total != 8650:
        raise ValueError(f"Expected 8,650 unique cohort signals; found {total}")
    return records, len(selected), total


def _rank(record: dict[str, Any], seed: str) -> str:
    value = "|".join(
        (seed, record["repository"], record["commit_sha"], record["finding_fingerprint_sha256"])
    )
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _take(
    records: list[dict[str, Any]],
    *,
    rule_id: str,
    severity: str,
    count: int,
    seed: str,
    role: str | None = None,
    stratum: str,
) -> list[dict[str, Any]]:
    candidates = [
        record
        for record in records
        if record["rule_id"] == rule_id
        and record["severity"] == severity
        and (role is None or record["path_role_heuristic"] == role)
    ]
    if len(candidates) < count:
        raise ValueError(
            f"Insufficient items for stratum {stratum}: need {count}, have {len(candidates)}"
        )
    selected = sorted(candidates, key=lambda record: _rank(record, seed))[:count]
    for record in selected:
        record["selection_stratum"] = stratum
    return selected


def select_sample(
    records: list[dict[str, Any]], seed: str
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    chosen: list[dict[str, Any]] = []
    high = [record for record in records if record["severity"] == "high"]
    if len(high) != 94:
        raise ValueError(f"Expected all 94 high-severity cohort findings; found {len(high)}")
    for record in high:
        record["selection_stratum"] = "all_high_severity"
    chosen.extend(high)
    strata = {"all_high_severity": len(high)}
    plans = [
        ("FUSE001", "medium", 12, "repository_source_or_other", "FUSE001_medium_source"),
        ("FUSE001", "medium", 6, "test_example_or_documentation", "FUSE001_medium_test_docs"),
        ("FUSE001", "medium", 2, "generated_or_vendor", "FUSE001_medium_generated_vendor"),
        ("FUSE-SW001", "medium", 9, "repository_source_or_other", "FUSE-SW001_medium_source"),
        ("FUSE-SW001", "medium", 1, "test_example_or_documentation", "FUSE-SW001_medium_test_docs"),
        ("FUSE004", "medium", 10, None, "FUSE004_medium"),
        ("FUSE-SW002", "low", 11, None, "all_FUSE-SW002_low"),
        ("FUSE-GHA-002", "info", 5, None, "FUSE-GHA-002_info"),
    ]
    for rule_id, severity, count, role, stratum in plans:
        selected = _take(
            records,
            rule_id=rule_id,
            severity=severity,
            count=count,
            seed=seed,
            role=role,
            stratum=stratum,
        )
        chosen.extend(selected)
        strata[stratum] = len(selected)
    identities = {
        (record["repository"], record["commit_sha"], record["finding_fingerprint_sha256"])
        for record in chosen
    }
    if len(chosen) != 150 or len(identities) != 150:
        raise ValueError("Review sample must contain 150 unique findings")
    chosen.sort(
        key=lambda record: (
            record["repository"],
            record["relative_path"],
            record["line"],
            record["finding_fingerprint_sha256"],
        )
    )
    for index, record in enumerate(chosen, start=1):
        record["packet_id"] = f"FUSE-REVIEW-{index:03d}"
    return chosen, strata


def build_output(campaign_dir: Path) -> dict[str, Any]:
    records, repositories, total = load_canonical_findings(campaign_dir)
    seed = "fuse-0.6.0-human-review-v1"
    sample, strata = select_sample(records, seed)
    return {
        "schema_version": "fuse_human_review_sample_v1",
        "dataset_version": "0.7-ground-truth-v1",
        "status": "pending_human_review",
        "source_campaign": "FUSE 0.6.0 post-release field validation",
        "source_repositories": repositories,
        "source_findings": total,
        "sample_size": len(sample),
        "sampling_design": "Deterministic, non-probability risk and rule stratification. All high-severity findings are included, rare and specialized rules are deliberately oversampled, and credential-like findings are represented without their matched values.",
        "selection_seed": seed,
        "selection_strata": strata,
        "not_an_accuracy_sample": True,
        "privacy": "No absolute local paths, raw finding titles, explanations, evidence strings, source excerpts, or credential values are stored.",
        "review_packets": sample,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a privacy-preserving, stratified FUSE finding review sample."
    )
    parser.add_argument("--field-campaign-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    output = build_output(arguments.field_campaign_dir)
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(
        json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    counts = Counter(packet["rule_id"] for packet in output["review_packets"])
    print(
        json.dumps(
            {
                "repositories": output["source_repositories"],
                "source_findings": output["source_findings"],
                "sample_size": output["sample_size"],
                "by_rule": dict(sorted(counts.items())),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
