from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from vulnerable_corpus_support import (  # noqa: E402
    DEFAULT_CORPUS_BRANCH,
    compare_inventory,
    current_inventory,
    load_corpus,
    open_corpus_snapshot,
)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare the live FUSE rule and capability inventory with the protected corpus."
    )
    parser.add_argument(
        "--corpus-path", type=Path, help="existing corpus checkout; avoids fetching"
    )
    parser.add_argument("--corpus-branch", default=DEFAULT_CORPUS_BRANCH)
    parser.add_argument("--output", type=Path, help="write the JSON drift report to this path")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    return parser.parse_args()


def _report(
    manifest: dict[str, Any], manifest_sha: str, corpus_commit: str | None
) -> dict[str, Any]:
    inventory = current_inventory()
    drift = compare_inventory(manifest, inventory)
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "corpus_version": manifest["corpus_version"],
        "corpus_commit": corpus_commit,
        "manifest_sha256": manifest_sha,
        "support_matrix_sha256": inventory["support_matrix_sha256"],
        **drift,
    }


def main() -> int:
    args = _parse_args()
    try:
        with open_corpus_snapshot(args.corpus_path, branch=args.corpus_branch) as snapshot:
            manifest, manifest_sha = load_corpus(snapshot.root)
            report = _report(manifest, manifest_sha, snapshot.commit)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"Corpus drift check could not run: {type(error).__name__}: {error}", file=sys.stderr)
        return 2

    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized, encoding="utf-8")
    if args.json:
        print(serialized, end="")
    else:
        print(report["status"])
        print(
            f"Rules: {report['rules_represented']}/{report['rules_discovered']}; "
            f"capabilities: {report['capabilities_dispositioned']}/"
            f"{report['capabilities_discovered']}; "
            f"optional analyzers: {report['external_analyzers_discovered']}; "
            f"producer capabilities: {report['producer_capabilities_discovered']}"
        )
        for category in ("updates", "reviews"):
            for item in report[category]:
                print(item)
    return 0 if report["status"] == "CORPUS_CURRENT" else 1


if __name__ == "__main__":
    raise SystemExit(main())
