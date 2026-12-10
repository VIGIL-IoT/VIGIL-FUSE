from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vigil_fuse.analyzer_sandbox import AnalyzerSandbox, build_create_command
from vigil_fuse.software_trivy_sca import parse_trivy_sca_report, run_trivy_sca


def _report(target: str = "package-lock.json") -> str:
    purl = "pkg:npm/left-pad@1.3.0"
    return json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactType": "filesystem",
            "Results": [
                {
                    "Target": target,
                    "Type": "npm",
                    "Packages": [
                        {
                            "Name": "left-pad",
                            "Version": "1.3.0",
                            "Identifier": {"PURL": purl},
                            "Relationship": "direct",
                        }
                    ],
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-33503",
                            "PkgName": "left-pad",
                            "PkgIdentifier": {"PURL": purl},
                            "InstalledVersion": "1.3.0",
                            "FixedVersion": "1.3.1",
                            "Severity": "HIGH",
                            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-33503",
                        }
                    ],
                }
            ],
        }
    )


class TrivyFilesystemScaTests(unittest.TestCase):
    def test_valid_report_yields_inventory_and_advisory_evidence(self) -> None:
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "package-lock.json").write_text("{}", encoding="utf-8")
            report = parse_trivy_sca_report(
                _report(), target, input_sha256="a" * 64, version="0.67.0"
            )

        self.assertTrue(report.inventory_complete)
        self.assertTrue(report.advisory_complete)
        self.assertEqual(len(report.components), 1)
        self.assertEqual(report.components[0].name, "left-pad")
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].analyzer, "trivy-sca")
        self.assertEqual(report.findings[0].file, "package-lock.json")
        self.assertEqual(report.findings[0].applicability, "unknown")
        self.assertIn("reachability is not established", report.findings[0].explanation)

    def test_duplicate_json_keys_and_unsafe_paths_fail_closed(self) -> None:
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "package-lock.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                parse_trivy_sca_report(
                    '{"SchemaVersion":2,"SchemaVersion":2,"ArtifactType":"filesystem","Results":[]}',
                    target,
                    input_sha256="a" * 64,
                    version=None,
                )
            for path in ("../outside.json", "C:/private/lock.json", "//server/share/lock.json"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    parse_trivy_sca_report(
                        _report(path),
                        target,
                        input_sha256="a" * 64,
                        version=None,
                    )

    def test_empty_results_are_not_reported_as_complete(self) -> None:
        with TemporaryDirectory() as temporary:
            report = json.dumps({"SchemaVersion": 2, "ArtifactType": "filesystem", "Results": []})
            parsed = parse_trivy_sca_report(
                report, Path(temporary), input_sha256="a" * 64, version=None
            )
        self.assertFalse(parsed.inventory_complete)
        self.assertFalse(parsed.advisory_complete)
        self.assertEqual(parsed.findings, ())
        self.assertEqual(parsed.components, ())

    def test_valid_filesystem_report_without_results_is_an_empty_advisory_result(self) -> None:
        with TemporaryDirectory() as temporary:
            report = json.dumps(
                {
                    "SchemaVersion": 2,
                    "CreatedAt": "2026-12-10T12:00:00Z",
                    "ArtifactName": "/fuse/input",
                    "ArtifactType": "filesystem",
                    "Metadata": {"ImageConfig": {}},
                }
            )
            parsed = parse_trivy_sca_report(
                report, Path(temporary), input_sha256="a" * 64, version="0.69.0"
            )

        self.assertFalse(parsed.inventory_complete)
        self.assertTrue(parsed.advisory_complete)
        self.assertEqual(parsed.findings, ())
        self.assertEqual(parsed.components, ())

    def test_report_without_results_still_requires_valid_trivy_identity(self) -> None:
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            malformed_reports = (
                {"SchemaVersion": 2, "ArtifactType": "filesystem"},
                {
                    "SchemaVersion": 2,
                    "ArtifactName": "/fuse/input",
                    "ArtifactType": "filesystem",
                    "Metadata": [],
                },
                {
                    "SchemaVersion": "2",
                    "ArtifactName": "/fuse/input",
                    "ArtifactType": "filesystem",
                },
            )
            for document in malformed_reports:
                with (
                    self.subTest(document=document),
                    self.assertRaisesRegex(ValueError, "Invalid Trivy"),
                ):
                    parse_trivy_sca_report(
                        json.dumps(document), target, input_sha256="a" * 64, version=None
                    )

    def test_inventory_without_matches_does_not_claim_complete_advisory_coverage(self) -> None:
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "package-lock.json").write_text("{}", encoding="utf-8")
            document = json.loads(_report())
            document["Results"][0]["Vulnerabilities"] = []
            report = parse_trivy_sca_report(
                json.dumps(document), target, input_sha256="a" * 64, version=None
            )
        self.assertTrue(report.inventory_complete)
        self.assertTrue(report.advisory_complete)
        self.assertEqual(report.findings, ())

    def test_result_symlink_and_control_path_fail_closed(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.mkdir()
            outside = root / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            try:
                (target / "linked.json").symlink_to(outside)
            except OSError as error:
                self.skipTest(
                    f"Symlink creation is unavailable in the sandbox: {type(error).__name__}"
                )
            for path in ("linked.json", "bad\u202e.json", "bad\u0001.json"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    parse_trivy_sca_report(
                        _report(path),
                        target,
                        input_sha256="a" * 64,
                        version=None,
                    )

    def test_oversized_report_and_excessive_results_fail_closed(self) -> None:
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            oversized = '{"padding":"' + "x" * (10 * 1024 * 1024) + '"}'
            with self.assertRaisesRegex(ValueError, "byte limit"):
                parse_trivy_sca_report(oversized, target, input_sha256="a" * 64, version=None)
            too_many = json.dumps(
                {
                    "SchemaVersion": 2,
                    "ArtifactType": "filesystem",
                    "Results": [
                        {
                            "Target": f"manifest-{index}.json",
                            "Packages": [],
                            "Vulnerabilities": [],
                        }
                        for index in range(10_001)
                    ],
                }
            )
            with self.assertRaisesRegex(ValueError, "Invalid Trivy"):
                parse_trivy_sca_report(too_many, target, input_sha256="a" * 64, version=None)

    def test_live_adapter_uses_explicit_read_only_cache_and_writes_raw_report(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.mkdir()
            (target / "package-lock.json").write_text("{}", encoding="utf-8")
            cache = root / "trivy-cache"
            cache.mkdir()
            cache = cache.resolve()
            output = root / "output"
            completed = type("Completed", (), {"returncode": 0, "stdout": _report()})()
            with (
                patch("vigil_fuse.software_trivy_sca.analyzer_sandbox_active", return_value=True),
                patch(
                    "vigil_fuse.software_trivy_sca.resolve_analyzer_executable",
                    return_value="trivy",
                ),
                patch("vigil_fuse.software_trivy_sca._tool_version", return_value="0.67.0"),
                patch("vigil_fuse.software_trivy_sca._run", return_value=completed) as run,
            ):
                result = run_trivy_sca(
                    target,
                    cache_dir=cache,
                    output_dir=output,
                    input_sha256="a" * 64,
                )
            stored_report = (output / "trivy-sca.json").read_text(encoding="utf-8")

        self.assertIn(result.status.status, {"completed", "partial"})
        self.assertEqual(result.status.name, "trivy-sca-inventory")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.software_components), 1)
        self.assertEqual(result.capability_statuses[0].name, "trivy-sca-advisory")
        self.assertEqual(result.capability_statuses[0].status, "partial")
        self.assertIn(
            "freshness is not independently verified",
            result.capability_statuses[0].detail or "",
        )
        command = run.call_args.args[0]
        self.assertIn("--offline-scan", command)
        self.assertIn("--skip-db-update", command)
        self.assertIn("--list-all-pkgs", command)
        self.assertEqual(run.call_args.kwargs["readonly_mounts"], (cache,))
        self.assertEqual(result.artifacts[0].path, "trivy-sca.json")
        self.assertEqual(stored_report, _report())

    def test_sandbox_command_mounts_cache_read_only_and_keeps_network_off(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            cache = root / "cache"
            output = root / "output"
            target.mkdir()
            cache.mkdir()
            image = "registry.example/trivy@sha256:" + "a" * 64
            sandbox = AnalyzerSandbox(
                runtime="docker",
                images={"trivy": image},
                target=target,
                output_dir=output,
            )
            command = build_create_command(
                sandbox,
                analyzer="trivy",
                command=[
                    "/usr/local/bin/trivy",
                    "fs",
                    "--cache-dir",
                    str(cache),
                    str(target),
                ],
                container_name="vigil-fuse-test",
                extra_readonly_mounts=(cache,),
            )

        self.assertIn("none", command)
        self.assertIn("--read-only", command)
        self.assertIn("--cap-drop=ALL", command)
        self.assertIn("--security-opt=no-new-privileges=true", command)
        self.assertIn("/fuse/readonly-0", command)
        self.assertTrue(any(item.endswith("target=/fuse/readonly-0,readonly") for item in command))


if __name__ == "__main__":
    unittest.main()
