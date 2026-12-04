from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts.compare_repository_scan_snapshots import compare_snapshots


class CompareRepositoryScanSnapshotsTests(unittest.TestCase):
    def _write_json(self, path: Path, value: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_comparison_reports_counts_without_copying_finding_values(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline_manifest = root / "baseline.json"
            candidate_manifest = root / "candidate.json"
            manifest = {
                "cohort": "baseline",
                "repositories": [
                    {
                        "id": "example",
                        "name": "example/project",
                        "commit": "a" * 40,
                        "profile": "generic",
                        "scans": [{"id": "example", "scope": "source", "includes": ["src/**"]}],
                    }
                ],
            }
            self._write_json(baseline_manifest, manifest)
            self._write_json(candidate_manifest, {**manifest, "cohort": "candidate"})
            self._write_json(
                root / "baseline-reports" / "example" / "findings.json",
                {
                    "schema_version": "1.0",
                    "findings": [
                        {
                            "id": "FUSE001:src/a.c:2",
                            "rule_id": "FUSE001",
                            "rule_version": "1.0.0",
                            "evidence": {"value": "baseline-secret"},
                        },
                        {"id": "FUSE002:src/b.c:5", "rule_id": "FUSE002"},
                    ],
                },
            )
            self._write_json(
                root / "candidate-reports" / "example" / "findings.json",
                {
                    "schema_version": "1.0",
                    "findings": [
                        {
                            "id": "FUSE001:src/a.c:2",
                            "rule_id": "FUSE001",
                            "rule_version": "1.1.0",
                            "evidence": {"value": "candidate-secret"},
                        },
                        {"id": "FUSE007:src/c.c:9", "rule_id": "FUSE007"},
                    ],
                },
            )

            result = compare_snapshots(
                baseline_manifest,
                root / "baseline-reports",
                candidate_manifest,
                root / "candidate-reports",
            )
            serialized = json.dumps(result)

        scan = result["scans"][0]
        self.assertEqual(
            {
                "baseline_findings": 2,
                "candidate_findings": 2,
                "retained": 1,
                "added": 1,
                "added_ids": ["FUSE007:src/c.c:9"],
                "removed": 1,
                "removed_ids": ["FUSE002:src/b.c:5"],
                "changed": 1,
                "changed_ids": ["FUSE001:src/a.c:2"],
                "changed_fields": {"evidence": 1, "rule_version": 1},
            },
            {
                key: scan[key]
                for key in (
                    "baseline_findings",
                    "candidate_findings",
                    "retained",
                    "added",
                    "added_ids",
                    "removed",
                    "removed_ids",
                    "changed",
                    "changed_ids",
                    "changed_fields",
                )
            },
        )
        self.assertNotIn("baseline-secret", serialized)
        self.assertNotIn("candidate-secret", serialized)

    def test_comparison_rejects_different_pinned_repository_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline_manifest = root / "baseline.json"
            candidate_manifest = root / "candidate.json"
            base = {"cohort": "baseline", "repositories": []}
            candidate = {
                "cohort": "candidate",
                "repositories": [{"id": "example", "commit": "a" * 40, "scans": []}],
            }
            self._write_json(baseline_manifest, base)
            self._write_json(candidate_manifest, candidate)

            with self.assertRaisesRegex(ValueError, "targets or scan scopes differ"):
                compare_snapshots(baseline_manifest, root, candidate_manifest, root)

    def test_comparison_rejects_report_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline_manifest = root / "baseline.json"
            candidate_manifest = root / "candidate.json"
            manifest = {
                "cohort": "baseline",
                "repositories": [
                    {
                        "id": "example",
                        "commit": "a" * 40,
                        "scans": [{"id": "../escape"}],
                    }
                ],
            }
            self._write_json(baseline_manifest, manifest)
            self._write_json(candidate_manifest, {**manifest, "cohort": "candidate"})

            with self.assertRaisesRegex(ValueError, "invalid scan ID"):
                compare_snapshots(baseline_manifest, root, candidate_manifest, root)

    def test_comparison_reads_retained_cohort_run_layout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest_path = root / "manifest.json"
            manifest = {
                "cohort": "cohort-v1",
                "repositories": [
                    {"id": "repo", "scans": [{"id": "repo"}]},
                ],
            }
            self._write_json(manifest_path, manifest)
            for label, finding_id in (
                ("before", "FUSE001:file.c:1"),
                ("after", "FUSE002:file.c:2"),
            ):
                self._write_json(
                    root / label / "repo" / "repo" / "run-00" / "findings.json",
                    {
                        "schema_version": "1.0",
                        "findings": [{"id": finding_id, "rule_id": finding_id.split(":")[0]}],
                    },
                )
            result = compare_snapshots(
                manifest_path,
                root / "before",
                manifest_path,
                root / "after",
            )
        self.assertEqual(1, result["totals"]["added"])
        self.assertEqual(1, result["totals"]["removed"])

    def test_snapshot_manifest_preserves_analyzer_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline_manifest = root / "baseline.json"
            candidate_manifest = root / "candidate.json"
            manifest = {
                "cohort": "cohort-v1",
                "repositories": [],
                "fuse": {
                    "version": "0.5.0",
                    "commit": "a" * 40,
                    "source_tree_sha256": None,
                    "source_tree_dirty": True,
                    "analyzer_fingerprint": "b" * 64,
                },
            }
            self._write_json(baseline_manifest, manifest)
            self._write_json(candidate_manifest, manifest)

            result = compare_snapshots(
                baseline_manifest,
                root / "baseline-reports",
                candidate_manifest,
                root / "candidate-reports",
            )

        self.assertEqual("0.5.0", result["baseline_fuse"]["version"])
        self.assertEqual("a" * 40, result["baseline_fuse"]["commit"])
        self.assertEqual("b" * 64, result["baseline_fuse"]["analyzer_fingerprint"])

    def test_comparison_rejects_repository_id_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest_path = root / "manifest.json"
            manifest = {
                "cohort": "cohort-v1",
                "repositories": [{"id": "../outside", "scans": []}],
            }
            self._write_json(manifest_path, manifest)
            with self.assertRaisesRegex(ValueError, "safe, non-empty ID"):
                compare_snapshots(manifest_path, root, manifest_path, root)

    def test_comparison_rejects_incompatible_report_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline_manifest = root / "baseline.json"
            candidate_manifest = root / "candidate.json"
            manifest = {
                "cohort": "baseline",
                "repositories": [
                    {
                        "id": "example",
                        "commit": "a" * 40,
                        "scans": [{"id": "example"}],
                    }
                ],
            }
            self._write_json(baseline_manifest, manifest)
            self._write_json(candidate_manifest, {**manifest, "cohort": "candidate"})
            self._write_json(
                root / "baseline-reports" / "example" / "findings.json",
                {"schema_version": "1.0", "findings": []},
            )
            self._write_json(
                root / "candidate-reports" / "example" / "findings.json",
                {"schema_version": "2.0", "findings": []},
            )

            with self.assertRaisesRegex(ValueError, "Report schemas differ"):
                compare_snapshots(
                    baseline_manifest,
                    root / "baseline-reports",
                    candidate_manifest,
                    root / "candidate-reports",
                )

    def test_cross_schema_comparison_uses_only_shared_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline_manifest = root / "baseline.json"
            candidate_manifest = root / "candidate.json"
            manifest = {
                "cohort": "baseline",
                "repositories": [
                    {
                        "id": "example",
                        "commit": "a" * 40,
                        "scans": [{"id": "example"}],
                    }
                ],
            }
            self._write_json(baseline_manifest, manifest)
            self._write_json(candidate_manifest, {**manifest, "cohort": "candidate"})
            self._write_json(
                root / "baseline-reports" / "example" / "findings.json",
                {
                    "schema_version": "1.6",
                    "findings": [
                        {
                            "id": "FUSE001:src/a.c:2",
                            "rule_id": "FUSE001",
                            "rule_version": "1.0.0",
                            "severity": "medium",
                            "old_only": "baseline-private-value",
                        }
                    ],
                },
            )
            self._write_json(
                root / "candidate-reports" / "example" / "findings.json",
                {
                    "schema_version": "1.10",
                    "findings": [
                        {
                            "id": "FUSE001:src/a.c:2",
                            "rule_id": "FUSE001",
                            "rule_version": "1.1.0",
                            "severity": "medium",
                            "new_only": "candidate-private-value",
                        },
                        {"id": "FUSE-GHA-002:wf.yml:5", "rule_id": "FUSE-GHA-002"},
                    ],
                },
            )

            result = compare_snapshots(
                baseline_manifest,
                root / "baseline-reports",
                candidate_manifest,
                root / "candidate-reports",
                allow_schema_mismatch=True,
            )
            serialized = json.dumps(result)

        scan = result["scans"][0]
        self.assertFalse(scan["schemas_match"])
        self.assertEqual("shared-fields", scan["field_comparison_mode"])
        self.assertEqual(1, scan["added"])
        self.assertEqual(0, scan["removed"])
        self.assertEqual({"rule_version": 1}, scan["changed_fields"])
        self.assertNotIn("baseline-private-value", serialized)
        self.assertNotIn("candidate-private-value", serialized)


if __name__ == "__main__":
    unittest.main()
