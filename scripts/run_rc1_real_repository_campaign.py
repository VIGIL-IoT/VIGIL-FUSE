from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from importlib.metadata import version as distribution_version
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "reports" / "evaluation-program" / "rc1-real-repositories"
MANIFEST = HERE / "campaign-manifest.json"
RESULTS = HERE / "repository-results.json"
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def scan_runtime_from_log(path: Path) -> float | None:
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r"SCAN COMPLETE elapsed=([0-9]+(?:\.[0-9]+)?)s", content)
    return round(float(match.group(1)), 3) if match else None


def write_results(path: Path, document: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def git_environment(workspace: Path) -> tuple[dict[str, str], Path]:
    config = workspace / "empty.gitconfig"
    config.touch(exist_ok=True)
    template = workspace / "empty-git-template"
    template.mkdir(exist_ok=True)
    hooks = workspace / "empty-git-hooks"
    hooks.mkdir(exist_ok=True)
    env = os.environ.copy()
    for key in tuple(env):
        if key.startswith("GIT_CONFIG_"):
            env.pop(key)
    env.update(
        {
            "GIT_CONFIG_GLOBAL": str(config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "https",
            "GIT_TEMPLATE_DIR": str(template),
        }
    )
    return env, hooks


def git(checkout: Path, args: list[str], env: dict[str, str], hooks: Path) -> str:
    result = subprocess.run(
        ["git", "-c", f"core.hooksPath={hooks}", "-C", str(checkout), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
        env=env,
    )
    return result.stdout.strip()


def prepare_checkout(repository: dict, checkout: Path, workspace: Path) -> None:
    name = repository["repository"]
    commit = repository["commit_sha"]
    if not REPOSITORY_RE.fullmatch(name) or not SHA_RE.fullmatch(commit):
        raise ValueError("Invalid repository identity in frozen manifest")
    if not ID_RE.fullmatch(repository["id"]):
        raise ValueError("Invalid repository ID in frozen manifest")
    remote = f"https://github.com/{name}.git"
    env, hooks = git_environment(workspace)
    if not checkout.exists():
        checkout.mkdir(parents=True)
    if not (checkout / ".git").exists():
        if any(checkout.iterdir()):
            raise RuntimeError("Refusing to initialize a non-empty checkout directory")
        subprocess.run(
            ["git", "-c", f"core.hooksPath={hooks}", "init", "--quiet", str(checkout)],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
    origin = (
        git(checkout, ["remote", "get-url", "origin"], env, hooks)
        if git(checkout, ["remote"], env, hooks)
        else None
    )
    if origin is None:
        git(checkout, ["remote", "add", "origin", remote], env, hooks)
    elif origin != remote:
        raise RuntimeError("Existing checkout origin does not match the frozen public repository")
    git(
        checkout,
        ["fetch", "--no-tags", "--depth=1", "--filter=blob:none", "origin", commit],
        env,
        hooks,
    )
    git(checkout, ["checkout", "--detach", commit], env, hooks)
    if git(checkout, ["rev-parse", "HEAD"], env, hooks) != commit:
        raise RuntimeError("Fetched checkout does not match the frozen commit SHA")
    if git(checkout, ["status", "--porcelain", "--untracked-files=all"], env, hooks):
        raise RuntimeError("Pinned checkout is not clean after checkout")


def report_record(report: dict) -> dict:
    findings = report.get("findings", [])
    severity_counts = Counter(
        item.get("severity", "unknown") if isinstance(item, dict) else "unknown"
        for item in findings
    )
    rule_counts = Counter(
        item.get("rule_id", "unknown") if isinstance(item, dict) else "unknown" for item in findings
    )
    analyzer_counts = Counter(
        item.get("analyzer", "unknown") if isinstance(item, dict) else "unknown"
        for item in findings
    )
    identities = sorted(
        (str(item.get("id", "")), str(item.get("rule_id", "")))
        for item in findings
        if isinstance(item, dict)
    )
    identity_hash = hashlib.sha256(
        json.dumps(identities, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    summary = report.get("summary", {})
    coverage = report.get("coverage", {})
    identity = report.get("project_identity", {})
    inventory = report.get("project_inventory", {})
    analyzer_items = coverage.get("analyzers", []) if isinstance(coverage, dict) else []
    analyzer_status_counts = Counter(
        item.get("status", "unknown") for item in analyzer_items if isinstance(item, dict)
    )
    support = coverage.get("support") if isinstance(coverage, dict) else None
    scan = report.get("scan", {})
    scan_started = scan.get("started_at") if isinstance(scan, dict) else None
    scan_finished = scan.get("completed_at") if isinstance(scan, dict) else None
    scan_runtime = None
    if isinstance(scan_started, str) and isinstance(scan_finished, str):
        try:
            start_dt = datetime.fromisoformat(scan_started.replace("Z", "+00:00"))
            finish_dt = datetime.fromisoformat(scan_finished.replace("Z", "+00:00"))
            scan_runtime = round(max(0.0, (finish_dt - start_dt).total_seconds()), 3)
        except ValueError:
            pass
    languages = inventory.get("languages", []) if isinstance(inventory, dict) else []
    if isinstance(languages, dict):
        languages = sorted(str(language) for language in languages)
    elif isinstance(languages, list):
        languages = sorted(
            str(item.get("language", item.get("name", "unknown")))
            if isinstance(item, dict)
            else str(item)
            for item in languages
        )
    else:
        languages = []
    return {
        "scan_profile": scan.get("profile") if isinstance(scan, dict) else None,
        "scan_started_at_utc": scan_started,
        "scan_finished_at_utc": scan_finished,
        "scan_runtime_seconds": scan_runtime,
        "scan_runtime_source": "report timestamps" if scan_runtime is not None else None,
        "analysis_performed": summary.get("analysis_performed"),
        "files_discovered": summary.get("files_discovered"),
        "files_selected": summary.get("files_selected"),
        "files_scanned": summary.get("files_scanned"),
        "files_skipped": summary.get("files_skipped"),
        "source_bytes_read": summary.get("source_bytes_read"),
        "finding_count": summary.get("finding_count", len(findings)),
        "finding_counts_by_severity": {key: severity_counts.get(key, 0) for key in SEVERITIES},
        "finding_counts_by_rule": dict(sorted(rule_counts.items())),
        "finding_counts_by_analyzer": dict(sorted(analyzer_counts.items())),
        "finding_identity_sha256": identity_hash,
        "discovery_complete": coverage.get("discovery_complete")
        if isinstance(coverage, dict)
        else None,
        "limits_reached": coverage.get("limits_reached", []) if isinstance(coverage, dict) else [],
        "support": support,
        "project_identity": {
            key: identity.get(key)
            for key in ("primary_type", "subtype", "confidence", "evidence_score", "complete")
        }
        if isinstance(identity, dict)
        else None,
        "detected_languages": languages,
        "analyzer_status_counts": dict(sorted(analyzer_status_counts.items())),
        "analyzers": [
            {key: item.get(key) for key in ("name", "status", "version", "findings")}
            for item in analyzer_items
            if isinstance(item, dict)
        ],
    }


def validate_reports(output: Path, schema_path: Path) -> tuple[dict | None, dict]:
    validity = {
        "json_parses": False,
        "json_schema_valid": False,
        "sarif_parses": False,
        "sarif_structure_valid": False,
        "text_valid": False,
        "provenance_parses": False,
        "schema_error_count": None,
        "schema_error_paths": [],
    }
    report = None
    try:
        report = json.loads((output / "findings.json").read_text(encoding="utf-8"))
        validity["json_parses"] = isinstance(report, dict)
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        validator = Draft202012Validator(schema)
        errors = list(validator.iter_errors(report))
        validity["schema_error_count"] = len(errors)
        validity["schema_error_paths"] = [
            "/" + "/".join(str(part) for part in error.absolute_path) for error in errors[:10]
        ]
        validity["json_schema_valid"] = not errors
    except (OSError, UnicodeError, ValueError, TypeError):
        pass
    try:
        sarif = json.loads((output / "findings.sarif").read_text(encoding="utf-8"))
        validity["sarif_parses"] = isinstance(sarif, dict)
        runs = sarif.get("runs") if isinstance(sarif, dict) else None
        validity["sarif_structure_valid"] = (
            sarif.get("version") == "2.1.0"
            and isinstance(runs, list)
            and bool(runs)
            and all(
                isinstance(run, dict)
                and isinstance(run.get("tool"), dict)
                and isinstance(run["tool"].get("driver"), dict)
                and isinstance(run["tool"]["driver"].get("name"), str)
                and isinstance(run.get("results"), list)
                for run in runs
            )
        )
    except (OSError, UnicodeError, ValueError):
        pass
    try:
        text = (output / "findings.txt").read_text(encoding="utf-8")
        validity["text_valid"] = bool(text.strip())
    except (OSError, UnicodeError):
        pass
    try:
        json.loads((output / "FUSE_SCAN_PROVENANCE.json").read_text(encoding="utf-8"))
        validity["provenance_parses"] = True
    except (OSError, UnicodeError, ValueError):
        pass
    return report, validity


def main() -> int:
    parser = argparse.ArgumentParser(description="Run pinned, passive FUSE repository scans.")
    parser.add_argument(
        "--workspace",
        required=True,
        type=Path,
        help="external directory for target checkouts and raw reports",
    )
    parser.add_argument(
        "--fuse-cli",
        required=True,
        type=Path,
        help="vigil-fuse executable for the selected isolated build",
    )
    parser.add_argument(
        "--report-schema",
        required=True,
        type=Path,
        help="fuse-report schema bundled with the selected build",
    )
    parser.add_argument(
        "--manifest-file",
        type=Path,
        default=MANIFEST,
        help="frozen repository manifest (defaults to the original RC1 cohort)",
    )
    parser.add_argument("--ids", nargs="*", help="optional repository IDs to run")
    parser.add_argument("--limit", type=int, help="maximum new repositories to attempt")
    parser.add_argument(
        "--max-scan-seconds",
        type=int,
        help="override the manifest scan-time limit for a supplemental run",
    )
    parser.add_argument(
        "--process-timeout-seconds", type=int, help="override the outer CLI process timeout"
    )
    parser.add_argument(
        "--rerun",
        action="store_true",
        help="append another attempt even when the latest scan completed",
    )
    parser.add_argument(
        "--results-file",
        type=Path,
        help="result ledger path; defaults to the immutable RC1 baseline ledger",
    )
    parser.add_argument(
        "--reports-subdir",
        default="reports",
        help="relative report directory under the external workspace (default: reports)",
    )
    parser.add_argument(
        "--build-id",
        default="RC1",
        help="explicit build identity recorded with every attempt (default: RC1)",
    )
    parser.add_argument(
        "--expected-version",
        help="version expected from the selected CLI; defaults to published RC1",
    )
    parser.add_argument(
        "--source-commit",
        help="40-character source commit for the selected build; defaults to RC1",
    )
    parser.add_argument(
        "--artifact-sha256",
        help="SHA-256 of the selected CLI artifact; defaults to public RC1 wheel",
    )
    parser.add_argument(
        "--artifact-kind",
        choices=("public-pypi-wheel", "local-wheel", "source-checkout"),
        default="public-pypi-wheel",
        help="distribution form of the selected CLI",
    )
    parser.add_argument(
        "--expected-schema-sha256",
        help="expected report schema SHA-256; defaults to the RC1 schema",
    )
    args = parser.parse_args()

    workspace = args.workspace.expanduser().resolve()
    root = ROOT.resolve()
    if workspace == root or workspace.is_relative_to(root) or root.is_relative_to(workspace):
        parser.error("--workspace must be separate from the VIGIL-FUSE repository")
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    workspace.mkdir(parents=True, exist_ok=True)
    reports_subdir = Path(args.reports_subdir)
    if (
        not args.reports_subdir
        or reports_subdir.is_absolute()
        or ".." in reports_subdir.parts
        or reports_subdir == Path(".")
    ):
        parser.error("--reports-subdir must be a non-empty relative path without parent segments")
    reports_workspace = (workspace / reports_subdir).resolve()
    if not reports_workspace.is_relative_to(workspace):
        parser.error("--reports-subdir must stay within the external workspace")
    reports_workspace.mkdir(parents=True, exist_ok=True)
    manifest_path = args.manifest_file.expanduser().resolve()
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        parser.error(f"unable to read campaign manifest: {error}")
    repositories = manifest.get("repositories")
    target_count = manifest.get("selection_protocol", {}).get("target_repository_count")
    if (
        not isinstance(repositories, list)
        or not isinstance(target_count, int)
        or isinstance(target_count, bool)
        or len(repositories) != target_count
    ):
        parser.error("campaign manifest repository count must match its frozen target count")
    repository_ids = [
        repository.get("id") for repository in repositories if isinstance(repository, dict)
    ]
    if len(repository_ids) != len(repositories) or len(set(repository_ids)) != len(repository_ids):
        parser.error("campaign manifest repository IDs must be present and unique")
    release = manifest["release_candidate"]
    expected_version = args.expected_version or release["pypi_version"]
    source_commit = args.source_commit or release["source_commit"]
    artifact_sha256 = args.artifact_sha256 or release["wheel_sha256"]
    expected_schema_sha256 = args.expected_schema_sha256 or release["report_schema_sha256"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", args.build_id):
        parser.error("--build-id must contain 1-64 simple ASCII letters, digits, '.', '_' or '-'")
    if not SHA_RE.fullmatch(source_commit):
        parser.error("--source-commit must be a 40-character lowercase hexadecimal SHA")
    if not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
        parser.error("--artifact-sha256 must be a 64-character lowercase hexadecimal SHA-256")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_schema_sha256):
        parser.error(
            "--expected-schema-sha256 must be a 64-character lowercase hexadecimal SHA-256"
        )
    result_path = (
        args.results_file.expanduser().resolve() if args.results_file else RESULTS.resolve()
    )
    if args.build_id != "RC1" and result_path == RESULTS.resolve():
        parser.error(
            "non-RC1 builds must use a separate --results-file to protect the RC1 baseline"
        )
    result_path.parent.mkdir(parents=True, exist_ok=True)
    max_scan_seconds = (
        manifest["scan_profile"]["max_scan_seconds"]
        if args.max_scan_seconds is None
        else args.max_scan_seconds
    )
    if not 1 <= max_scan_seconds <= 3600:
        parser.error("--max-scan-seconds must be between 1 and 3600")
    process_timeout_seconds = (
        max(manifest["scan_profile"]["outer_process_timeout_seconds"], max_scan_seconds + 60)
        if args.process_timeout_seconds is None
        else args.process_timeout_seconds
    )
    if process_timeout_seconds < max_scan_seconds:
        parser.error("--process-timeout-seconds must be at least --max-scan-seconds")
    schema_path = args.report_schema.expanduser().resolve()
    schema_hash = hashlib.sha256(schema_path.read_bytes()).hexdigest()
    if schema_hash != expected_schema_sha256:
        parser.error("report schema hash does not match the expected build schema")
    Draft202012Validator.check_schema(json.loads(schema_path.read_text(encoding="utf-8")))
    version = subprocess.run(
        [str(args.fuse_cli), "--version"], capture_output=True, text=True, timeout=15
    )
    if version.returncode != 0 or expected_version not in version.stdout + version.stderr:
        parser.error(f"the selected FUSE CLI does not identify itself as {expected_version}")

    if result_path.exists():
        results = json.loads(result_path.read_text(encoding="utf-8"))
    else:
        schema_version = (
            "rc1_real_repository_results_v1"
            if result_path == RESULTS.resolve()
            else "fuse_build_repository_results_v1"
        )
        results = {"schema_version": schema_version, "records": {}}
    records = results.setdefault("records", {})
    selected = set(args.ids or [])
    known_ids = {repo["id"] for repo in repositories}
    if selected - known_ids:
        parser.error(f"unknown repository IDs: {', '.join(sorted(selected - known_ids))}")
    attempted = 0

    for repository in repositories:
        repo_id = repository["id"]
        if selected and repo_id not in selected:
            continue
        prior = records.get(repo_id, {}).get("attempts", [])
        if prior and prior[-1].get("status") == "COMPLETED" and not args.rerun:
            continue
        if args.limit is not None and attempted >= args.limit:
            break
        attempted += 1
        attempt_number = len(prior) + 1
        checkout = workspace / "checkouts" / repo_id
        output_base = reports_workspace / f"{repo_id}-attempt-{attempt_number:02d}"
        suffix = 1
        while output_base.exists():
            suffix += 1
            output_base = workspace / "reports" / f"{repo_id}-attempt-{attempt_number:02d}-{suffix}"
        output_base.mkdir(parents=True)
        started = utc_now()
        start_clock = time.perf_counter()
        outcome = "FAILED"
        failure_kind = None
        return_code = None
        timed_out = False
        timeout_stage = None
        cli_process_seconds = None
        report = None
        validity = {
            "json_parses": False,
            "json_schema_valid": False,
            "sarif_parses": False,
            "sarif_structure_valid": False,
            "text_valid": False,
            "provenance_parses": False,
        }
        command_template = (
            "vigil-fuse scan <checkout> --target-label <owner/repo> --profile generic "
            "--no-sbom --no-vulnerabilities --no-firmware --no-ghidra --no-git-history "
            f"--no-offline-vulnerabilities --no-network --max-scan-seconds {max_scan_seconds} "
            "--output-dir <external-output>"
        )
        stage = "git_checkout"
        try:
            prepare_checkout(repository, checkout, workspace)
            stage = "fuse_scan"
            command = [
                str(args.fuse_cli),
                "scan",
                str(checkout),
                "--target-label",
                repository["repository"],
                "--profile",
                repository.get("profile", "generic"),
                "--no-sbom",
                "--no-vulnerabilities",
                "--no-firmware",
                "--no-ghidra",
                "--no-git-history",
                "--no-offline-vulnerabilities",
                "--no-network",
                "--max-scan-seconds",
                str(max_scan_seconds),
                "--output-dir",
                str(output_base),
            ]
            cli_start_clock = time.perf_counter()
            completed = subprocess.run(
                command,
                cwd=workspace,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=process_timeout_seconds,
                check=False,
            )
            cli_process_seconds = round(time.perf_counter() - cli_start_clock, 3)
            return_code = completed.returncode
            (output_base / "scan.log").write_text(
                completed.stdout + completed.stderr, encoding="utf-8"
            )
            report, validity = validate_reports(output_base, schema_path)
            reports_valid = all(
                validity[key]
                for key in (
                    "json_parses",
                    "json_schema_valid",
                    "sarif_parses",
                    "sarif_structure_valid",
                    "text_valid",
                    "provenance_parses",
                )
            )
            if reports_valid and return_code == 0:
                outcome = "COMPLETED"
            elif reports_valid and return_code == 2 and isinstance(report, dict):
                coverage = report.get("coverage", {})
                analyzers = coverage.get("analyzers", []) if isinstance(coverage, dict) else []
                partial = (
                    report.get("summary", {}).get("files_skipped", 0) > 0
                    or not coverage.get("discovery_complete", True)
                    or bool(coverage.get("limits_reached", []))
                    or any(
                        isinstance(item, dict)
                        and item.get("status") in {"partial", "unavailable", "failed", "timeout"}
                        for item in analyzers
                    )
                )
                outcome = "COMPLETED_PARTIAL" if partial else "FAILED_WITH_VALID_REPORT"
                if not partial:
                    failure_kind = "nonzero_cli_exit_without_partial_coverage"
            elif return_code is not None:
                outcome = (
                    "INVALID_REPORT"
                    if report is not None and not reports_valid
                    else "FAILED_WITH_VALID_REPORT"
                )
                failure_kind = (
                    "report_validation_failed" if not reports_valid else "nonzero_cli_exit"
                )
        except subprocess.TimeoutExpired as error:
            timed_out = True
            outcome = "TIMED_OUT"
            timeout_stage = stage
            failure_kind = f"{stage}_timeout"
            if stage == "fuse_scan":
                cli_process_seconds = round(time.perf_counter() - cli_start_clock, 3)
            stdout = error.stdout or ""
            stderr = error.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            (output_base / "scan.log").write_text(stdout + stderr, encoding="utf-8")
        except Exception as error:  # record a resumable per-repository failure and continue
            failure_kind = type(error).__name__
            outcome = "FAILED"
            detail = str(error).replace(str(workspace), "<campaign-workspace>")
            detail = detail.replace(str(root), "<repository>")[:1000]
            (output_base / "scan.log").write_text(f"{failure_kind}: {detail}\n", encoding="utf-8")
        finished = utc_now()
        metrics = report_record(report) if isinstance(report, dict) else None
        log_scan_runtime = scan_runtime_from_log(output_base / "scan.log")
        if metrics and log_scan_runtime is not None:
            metrics["scan_runtime_seconds"] = log_scan_runtime
            metrics["scan_runtime_source"] = "FUSE console elapsed timer"
        attempt_elapsed = round(time.perf_counter() - start_clock, 3)
        scan_runtime = metrics.get("scan_runtime_seconds") if metrics else None
        record = {
            "attempt": attempt_number,
            "status": outcome,
            "failure_kind": failure_kind,
            "timed_out": timed_out,
            "timeout_stage": timeout_stage,
            "scan_invoked": stage == "fuse_scan",
            "repository": repository["repository"],
            "commit_sha": repository["commit_sha"],
            "fuse_build_id": args.build_id,
            "fuse_artifact_kind": args.artifact_kind,
            "fuse_version": expected_version,
            "fuse_source_commit": source_commit,
            "fuse_wheel_sha256": artifact_sha256,
            "report_schema_sha256": schema_hash,
            "host_platform": platform.platform(),
            "python_version": platform.python_version(),
            "jsonschema_version": distribution_version("jsonschema"),
            "command_template": command_template,
            "attempt_started_at_utc": started,
            "attempt_finished_at_utc": finished,
            "scan_started_at_utc": metrics.get("scan_started_at_utc") if metrics else None,
            "scan_finished_at_utc": metrics.get("scan_finished_at_utc") if metrics else None,
            "runtime_seconds": scan_runtime if scan_runtime is not None else cli_process_seconds,
            "cli_process_seconds": cli_process_seconds,
            "attempt_elapsed_seconds": attempt_elapsed,
            "preparation_seconds": round(
                max(0.0, attempt_elapsed - (cli_process_seconds or 0.0)), 3
            ),
            "max_scan_seconds": max_scan_seconds,
            "outer_process_timeout_seconds": process_timeout_seconds,
            "exit_code": return_code,
            "cli_exit_reason": "incomplete_coverage" if outcome == "COMPLETED_PARTIAL" else None,
            "output_directory": output_base.relative_to(workspace).as_posix(),
            "report_paths": {
                "json": "findings.json",
                "sarif": "findings.sarif",
                "text": "findings.txt",
                "provenance": "FUSE_SCAN_PROVENANCE.json",
                "log": "scan.log",
            },
            "report_validity": validity,
            "scan_metrics": metrics,
        }
        records.setdefault(repo_id, {"repository": repository["repository"], "attempts": []})
        records[repo_id]["attempts"].append(record)
        write_results(result_path, results)
        print(
            f"{repo_id}: {outcome}; exit={return_code}; "
            f"runtime={record['runtime_seconds']}s; output={record['output_directory']}",
            flush=True,
        )

    print(f"Attempted {attempted} repositories; results saved to {result_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
