"""Archive a verified project benchmark and publish a compatibility-aware index."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_project_benchmark import ROOT, validate_project_report  # noqa: E402


INDEX_SCHEMA_VERSION = "fuse_project_benchmark_index_v1"
DEFAULT_REPORTS = ROOT / "reports" / "project-benchmark"


def _read_object(path: Path, label: str) -> dict[str, Any]:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f"{label} must be a regular file")
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"could not read {label}") from error
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _assert_regular_tree(root: Path) -> None:
    """Reject links and special files before reading or publishing benchmark artifacts."""
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise ValueError("project benchmark artifact root must be a real directory")
        pending = [root]
        while pending:
            directory = pending.pop()
            for child in directory.iterdir():
                metadata = child.lstat()
                mode = metadata.st_mode
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                file_attributes = getattr(metadata, "st_file_attributes", 0)
                if stat.S_ISLNK(mode) or (reparse_flag and file_attributes & reparse_flag):
                    raise ValueError(
                        "project benchmark artifacts cannot contain symbolic links or reparse points"
                    )
                if stat.S_ISDIR(mode):
                    pending.append(child)
                elif not stat.S_ISREG(mode):
                    raise ValueError(
                        "project benchmark artifacts must be regular files and directories"
                    )
    except OSError as error:
        raise ValueError("could not inspect project benchmark artifact tree") from error


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(f"{json.dumps(value, indent=2, ensure_ascii=False)}\n", encoding="utf-8")


def _identity(report: dict[str, Any]) -> dict[str, Any]:
    benchmark = report["benchmark"]
    generated_at = datetime.fromisoformat(benchmark["generated_at_utc"].replace("Z", "+00:00"))
    generated_at = generated_at.astimezone(timezone.utc)
    fuse_version = str(benchmark["fuse_version"])
    fuse_sha = benchmark["fuse_sha"]
    method_version = str(benchmark["method_version"])
    if not re.fullmatch(r"[0-9a-f]{40}", fuse_sha or ""):
        raise ValueError("snapshot requires a full FUSE source revision")
    for value in (fuse_version, method_version):
        if not re.fullmatch(r"[A-Za-z0-9.-]+", value):
            raise ValueError("snapshot version contains unsupported characters")
    snapshot_id = (
        f"fuse-{fuse_version}-{fuse_sha[:7]}-method-{method_version}-"
        f"{generated_at.strftime('%Y%m%dT%H%M%SZ')}"
    )
    return {
        "snapshot_id": snapshot_id,
        "fuse_version": fuse_version,
        "fuse_sha": fuse_sha,
        "schema_version": report["schema_version"],
        "method_version": method_version,
        "corpus_sha256": benchmark["corpus"]["sha256"],
        "generated_at_utc": generated_at.isoformat().replace("+00:00", "Z"),
    }


def _is_compatible(snapshot: dict[str, Any], current: dict[str, Any]) -> tuple[bool, str | None]:
    fields = (
        ("schema_version", "schema"),
        ("method_version", "method"),
        ("corpus_sha256", "corpus"),
    )
    differences = [label for field, label in fields if snapshot.get(field) != current.get(field)]
    if not differences:
        return True, None
    return False, "Incompatible " + ", ".join(differences) + "; direct comparison is disabled."


def _snapshot_entry(
    identity: dict[str, Any], *, current: bool, compatible_to: dict[str, Any]
) -> dict[str, Any]:
    compatible, reason = _is_compatible(identity, compatible_to)
    snapshot_id = identity["snapshot_id"]
    prefix = "" if current else f"snapshots/{snapshot_id}/"
    return {
        **identity,
        "id": snapshot_id,
        "current": current,
        "compatible": compatible,
        "compatibility_reason": reason,
        "benchmark_path": f"{prefix}current.json",
        "analysis_path": f"{prefix}analysis-summary.json",
        "markdown_path": f"{prefix}current.md",
    }


def _archived_identities(snapshots_dir: Path) -> list[dict[str, Any]]:
    identities: list[dict[str, Any]] = []
    for directory in sorted(snapshots_dir.iterdir()):
        report_path = directory / "current.json"
        if not directory.is_dir() or not report_path.is_file():
            continue
        try:
            report = _read_object(report_path, "archived benchmark")
            benchmark = report.get("benchmark", {})
            corpus = benchmark.get("corpus", {})
            generated_at = benchmark.get("generated_at_utc") or benchmark.get("benchmark_date")
            method_version = benchmark.get("method_version")
            if not generated_at:
                generated_at = ""
            if not method_version:
                method_version = benchmark.get("method", {}).get("version", "")
            identities.append(
                {
                    "snapshot_id": directory.name,
                    "fuse_version": str(benchmark.get("fuse_version", "unknown")),
                    "fuse_sha": benchmark.get("fuse_sha") or benchmark.get("candidate_commit"),
                    "schema_version": report.get("schema_version", "unknown"),
                    "method_version": str(method_version),
                    "corpus_sha256": corpus.get("sha256", ""),
                    "generated_at_utc": generated_at,
                }
            )
        except (OSError, ValueError, TypeError):
            continue
    return identities


def validate_project_benchmark_index(output_dir: Path = DEFAULT_REPORTS) -> dict[str, Any]:
    output_dir = output_dir.resolve()
    _assert_regular_tree(output_dir)
    current_report = _read_object(output_dir / "current.json", "canonical project benchmark")
    validate_project_report(current_report)
    current_identity = _identity(current_report)
    index = _read_object(output_dir / "index.json", "project benchmark history index")
    if index.get("schema_version") != INDEX_SCHEMA_VERSION:
        raise ValueError("project benchmark history index schema is unsupported")
    expected_basis = {
        "schema_version": current_identity["schema_version"],
        "method_version": current_identity["method_version"],
        "corpus_sha256": current_identity["corpus_sha256"],
    }
    if index.get("compatibility_basis") != expected_basis:
        raise ValueError("history index compatibility basis does not match current.json")
    entries = index.get("snapshots")
    if not isinstance(entries, list) or not entries:
        raise ValueError("project benchmark history index has no snapshots")
    current_entries = [
        entry for entry in entries if isinstance(entry, dict) and entry.get("current") is True
    ]
    if len(current_entries) != 1 or current_entries[0].get("id") != current_identity["snapshot_id"]:
        raise ValueError("project benchmark history does not identify exactly one current snapshot")

    entry_ids: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("project benchmark history contains an invalid entry")
        snapshot_id = entry.get("id")
        if (
            not isinstance(snapshot_id, str)
            or not re.fullmatch(r"[A-Za-z0-9._-]+", snapshot_id)
            or snapshot_id in {".", ".."}
            or snapshot_id in entry_ids
        ):
            raise ValueError(
                "project benchmark history has an unsafe, missing, or duplicate snapshot ID"
            )
        entry_ids.add(snapshot_id)
        is_current = entry.get("current") is True
        if is_current:
            source_dir = output_dir
            expected_prefix = ""
        else:
            source_dir = output_dir / "snapshots" / snapshot_id
            expected_prefix = f"snapshots/{snapshot_id}/"
        if entry.get("benchmark_path") != f"{expected_prefix}current.json":
            raise ValueError(f"snapshot benchmark path is invalid: {snapshot_id}")
        if entry.get("analysis_path") != f"{expected_prefix}analysis-summary.json":
            raise ValueError(f"snapshot analysis path is invalid: {snapshot_id}")
        if entry.get("markdown_path") != f"{expected_prefix}current.md":
            raise ValueError(f"snapshot Markdown path is invalid: {snapshot_id}")
        snapshot_report = (
            current_report
            if is_current
            else _read_object(source_dir / "current.json", "archived benchmark")
        )
        benchmark = snapshot_report.get("benchmark", {})
        corpus = benchmark.get("corpus", {})
        identity_fields = {
            "fuse_version": str(benchmark.get("fuse_version", "unknown")),
            "fuse_sha": benchmark.get("fuse_sha") or benchmark.get("candidate_commit"),
            "schema_version": snapshot_report.get("schema_version", "unknown"),
            "method_version": str(
                benchmark.get("method_version") or benchmark.get("method", {}).get("version", "")
            ),
            "corpus_sha256": corpus.get("sha256", ""),
        }
        for field, value in identity_fields.items():
            if entry.get(field) != value:
                raise ValueError(
                    f"snapshot metadata does not match its report: {snapshot_id}/{field}"
                )
        if (
            not (source_dir / "analysis-summary.json").is_file()
            or not (source_dir / "current.md").is_file()
        ):
            raise ValueError(f"snapshot is missing a generated report: {snapshot_id}")
        if not (source_dir / "charts").is_dir() or not list((source_dir / "charts").glob("*.svg")):
            raise ValueError(f"snapshot is missing generated charts: {snapshot_id}")
        compatible, reason = _is_compatible(identity_fields, current_identity)
        if entry.get("compatible") is not compatible or entry.get("compatibility_reason") != reason:
            raise ValueError(f"snapshot compatibility metadata is stale: {snapshot_id}")

    expected_history_ids = {
        directory.name
        for directory in (output_dir / "snapshots").iterdir()
        if directory.is_dir()
        and (directory / "current.json").is_file()
        and directory.name != current_identity["snapshot_id"]
    }
    if entry_ids - {current_identity["snapshot_id"]} != expected_history_ids:
        raise ValueError("history index does not list the archived snapshots exactly once")
    analysis = _read_object(output_dir / "analysis-summary.json", "R analysis summary")
    if analysis.get("analysis") != current_report.get("analysis_summary"):
        raise ValueError("R analysis summary does not match current.json")
    return index


def archive_project_benchmark(
    output_dir: Path = DEFAULT_REPORTS, *, refresh_existing: bool = False
) -> dict[str, Any]:
    output_dir = output_dir.resolve()
    _assert_regular_tree(output_dir)
    report_path = output_dir / "current.json"
    report = _read_object(report_path, "canonical project benchmark")
    validate_project_report(report)
    identity = _identity(report)

    analysis = _read_object(output_dir / "analysis-summary.json", "R analysis summary")
    if analysis.get("analysis") != report.get("analysis_summary"):
        raise ValueError("R analysis summary does not match the canonical benchmark")
    for name in ("current.md",):
        if not (output_dir / name).is_file():
            raise ValueError(f"generated benchmark artifact is missing: {name}")
    charts_dir = output_dir / "charts"
    charts = sorted(charts_dir.glob("*.svg")) if charts_dir.is_dir() else []
    if not charts:
        raise ValueError("no R-generated SVG charts are available to archive")

    snapshots_dir = output_dir / "snapshots"
    snapshots_dir.mkdir(parents=True, exist_ok=True)
    snapshot_dir = snapshots_dir / identity["snapshot_id"]
    if snapshot_dir.exists():
        if not refresh_existing:
            raise FileExistsError(f"benchmark snapshot already exists: {snapshot_dir.name}")
        archived_report = snapshot_dir / "current.json"
        if (
            not archived_report.is_file()
            or archived_report.read_bytes() != report_path.read_bytes()
        ):
            raise FileExistsError("an existing snapshot with this ID has different benchmark data")
        for name in ("analysis-summary.json", "current.md"):
            shutil.copy2(output_dir / name, snapshot_dir / name)
        archived_charts = snapshot_dir / "charts"
        archived_charts.mkdir(exist_ok=True)
        current_chart_names = {chart.name for chart in charts}
        for old_chart in archived_charts.glob("*.svg"):
            if old_chart.name not in current_chart_names:
                old_chart.unlink()
        for chart in charts:
            shutil.copy2(chart, archived_charts / chart.name)
        _write_json(snapshot_dir / "snapshot.json", identity)
    else:
        with tempfile.TemporaryDirectory(
            prefix=".project-benchmark-archive-", dir=snapshots_dir
        ) as temporary:
            staged = Path(temporary) / identity["snapshot_id"]
            staged.mkdir()
            for name in ("current.json", "analysis-summary.json", "current.md"):
                shutil.copy2(output_dir / name, staged / name)
            shutil.copytree(charts_dir, staged / "charts")
            _write_json(staged / "snapshot.json", identity)
            staged.replace(snapshot_dir)

    identities = _archived_identities(snapshots_dir)
    identities = [item for item in identities if item["snapshot_id"] != identity["snapshot_id"]]
    entries = [_snapshot_entry(identity, current=True, compatible_to=identity)]
    entries.extend(
        _snapshot_entry(item, current=False, compatible_to=identity)
        for item in sorted(
            identities, key=lambda item: item.get("generated_at_utc", ""), reverse=True
        )
    )
    index = {
        "schema_version": INDEX_SCHEMA_VERSION,
        "current_snapshot_id": identity["snapshot_id"],
        "compatibility_basis": {
            "schema_version": identity["schema_version"],
            "method_version": identity["method_version"],
            "corpus_sha256": identity["corpus_sha256"],
        },
        "snapshots": entries,
    }
    temporary_index = output_dir / ".index.json.tmp"
    _write_json(temporary_index, index)
    temporary_index.replace(output_dir / "index.json")
    return {
        "snapshot_id": identity["snapshot_id"],
        "index": str(output_dir / "index.json"),
        "snapshots": len(entries),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_REPORTS)
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate the committed index and archived artifacts without changing them",
    )
    parser.add_argument(
        "--refresh-existing",
        action="store_true",
        help="refresh generated outputs only when the archived canonical JSON is byte-identical",
    )
    arguments = parser.parse_args()
    if arguments.check and arguments.refresh_existing:
        parser.error("--check cannot be combined with --refresh-existing")
    if arguments.check:
        index = validate_project_benchmark_index(arguments.output_dir)
        result = {
            "status": "PASS",
            "index": str(arguments.output_dir / "index.json"),
            "snapshots": len(index["snapshots"]),
        }
    else:
        result = archive_project_benchmark(
            arguments.output_dir, refresh_existing=arguments.refresh_existing
        )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
