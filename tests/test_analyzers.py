from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from vigil_fuse.analyzers import (
    generate_sbom,
    identify_firmware,
    osv_findings,
    scan_git_history,
    scan_vulnerabilities,
)
from vigil_fuse.analyzer_runtime import (
    AnalyzerOutputLimitError,
    _analyzer_environment,
    _macos_temp_directory_parent,
    _run,
    analyzer_sandbox_context,
    inspect_tool_version,
    process_heartbeat_callback,
    process_execution_policy,
    resolve_analyzer_executable,
    analyzer_sandbox_active,
)
from vigil_fuse.analyzer_sandbox import AnalyzerSandbox
from vigil_fuse.dependency_analyzers import _cvss_v3_score, _source_location
from vigil_fuse.history_analyzer import _git_command


class OSVNormalizationTests(unittest.TestCase):
    def test_relative_osv_paths_resolve_from_scan_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            nested = target / "sub"
            nested.mkdir()
            (nested / "Cargo.lock").touch()

            location = _source_location("sub/Cargo.lock", target)

        self.assertEqual("sub/Cargo.lock", location)

    def test_cvss_v31_vector_scores_map_to_severity_without_guessing(self) -> None:
        critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        medium = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
        self.assertEqual(9.8, _cvss_v3_score(critical))
        self.assertEqual(6.5, _cvss_v3_score(medium))

    def test_matches_dependency_and_deduplicates_alias_group(self) -> None:
        document = {
            "results": [
                {
                    "source": {"path": "/project/Cargo.lock", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {
                                "name": "example-crate",
                                "version": "1.2.3",
                                "ecosystem": "crates.io",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-aaaa-bbbb-cccc",
                                    "aliases": ["CVE-2026-12345"],
                                    "summary": "Example vulnerability",
                                    "severity": [{"type": "CVSS_V3", "score": "8.1"}],
                                    "references": [
                                        {"type": "WEB", "url": "https://example.org/advisory"}
                                    ],
                                },
                                {
                                    "id": "CVE-2026-12345",
                                    "aliases": ["GHSA-aaaa-bbbb-cccc"],
                                    "summary": "Same advisory under its alias",
                                },
                            ],
                            "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc", "CVE-2026-12345"]}],
                        }
                    ],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "Cargo.lock").touch()
            findings = osv_findings(document, target, "osv-scanner 2.3.0")

        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("CVE-2026-12345", finding.rule_id.removeprefix("OSV-"))
        self.assertEqual("high", finding.severity)
        self.assertEqual("high", finding.confidence)
        self.assertEqual("Cargo.lock", finding.file)
        self.assertIsNone(finding.start_line)
        self.assertEqual("osv-scanner 2.3.0", finding.rule_version)
        self.assertIn("https://osv.dev/vulnerability/CVE-2026-12345", finding.references)
        self.assertIn("https://example.org/advisory", finding.references)

    def test_unknown_advisory_severity_is_not_guessed(self) -> None:
        document = {
            "results": [
                {
                    "source": {"path": "package-lock.json", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "p", "version": "1", "ecosystem": "npm"},
                            "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc"}],
                        }
                    ],
                }
            ]
        }
        finding = osv_findings(document, Path.cwd(), None)[0]
        self.assertEqual("unknown", finding.severity)
        self.assertIn("no advisory severity score was supplied", finding.evidence)

    def test_cvss_v4_vector_is_preserved_without_v3_score_mapping(self) -> None:
        vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        document = {
            "results": [
                {
                    "source": {"path": "package-lock.json", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "p", "version": "1", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-aaaa-bbbb-cccc",
                                    "severity": [{"type": "CVSS_V4", "score": vector}],
                                }
                            ],
                        }
                    ],
                }
            ]
        }

        finding = osv_findings(document, Path.cwd(), None)[0]

        self.assertEqual("unknown", finding.severity)
        self.assertEqual("cvss-vector", finding.severity_basis)
        self.assertIsNone(finding.severity_score)
        self.assertEqual(vector, finding.severity_vector)
        self.assertEqual("4.0", finding.severity_version)


class OptionalAnalyzerTests(unittest.TestCase):
    def test_inspect_tool_version_redacts_untrusted_output(self) -> None:
        fake_result = subprocess.CompletedProcess(
            args=["scanner"], returncode=0, stdout="scanner token=version-secret\n", stderr=""
        )
        with patch("vigil_fuse.analyzer_runtime._run", return_value=fake_result):
            version = inspect_tool_version("scanner")

        self.assertEqual("scanner token=[REDACTED]", version)

    def test_inspect_tool_version_accepts_bounded_timeout_and_environment(self) -> None:
        fake_result = subprocess.CompletedProcess(
            args=["sby"], returncode=0, stdout="SBY test-version\n", stderr=""
        )
        environment = {"PATH": "C:/formal/bin;C:/formal/lib"}
        with patch("vigil_fuse.analyzer_runtime._run", return_value=fake_result) as run:
            version = inspect_tool_version(
                "sby", environment_overrides=environment, timeout_seconds=15
            )

        self.assertEqual("SBY test-version", version)
        self.assertEqual(15, run.call_args.kwargs["timeout"])
        self.assertEqual(environment, run.call_args.kwargs["environment_overrides"])

    def test_inspect_tool_version_rejects_unbounded_timeout(self) -> None:
        for timeout in (0, 31, True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                inspect_tool_version("sby", timeout_seconds=timeout)

    def test_macos_temp_directory_uses_the_physical_var_prefix(self) -> None:
        self.assertEqual(
            Path("/private/var/folders/session/T"),
            _macos_temp_directory_parent(Path("/var/folders/session/T"), Path("/private/var")),
        )
        self.assertIsNone(_macos_temp_directory_parent(Path("/tmp/fuse"), Path("/private/var")))
        self.assertIsNone(
            _macos_temp_directory_parent(Path("/var/folders/session/T"), Path("/other"))
        )

    def test_missing_syft_is_reported_as_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch(
                    "vigil_fuse.dependency_analyzers.resolve_analyzer_executable", return_value=None
                ),
                patch("vigil_fuse.dependency_analyzers._run") as run,
            ):
                result = generate_sbom(root, root / "reports")

        self.assertEqual("unavailable", result.status.status)
        self.assertIn("Syft", result.status.detail)
        run.assert_not_called()

    def test_missing_osv_scanner_is_reported_as_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch(
                    "vigil_fuse.dependency_analyzers.resolve_analyzer_executable", return_value=None
                ),
                patch("vigil_fuse.dependency_analyzers._run") as run,
            ):
                result = scan_vulnerabilities(root, root / "reports")

        self.assertEqual("unavailable", result.status.status)
        self.assertIn("OSV-Scanner", result.status.detail)
        run.assert_not_called()

    def test_missing_binwalk_is_reported_as_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            firmware = root / "firmware.bin"
            firmware.write_bytes(b"firmware")
            with (
                patch(
                    "vigil_fuse.firmware_analyzer.resolve_analyzer_executable", return_value=None
                ),
                patch("vigil_fuse.firmware_analyzer._run") as run,
            ):
                result = identify_firmware(firmware, root / "reports")

        self.assertEqual("unavailable", result.status.status)
        self.assertIn("Binwalk", result.status.detail)
        run.assert_not_called()

    def test_subprocess_uses_temporary_user_config_cache_and_working_directories(self) -> None:
        keys = (
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "TMPDIR",
            "TEMP",
            "TMP",
        )
        code = (
            "import json, os; keys = "
            + repr(keys)
            + "; values = {key: os.getenv(key) for key in keys}; "
            + "values['directories_exist'] = {key: os.path.isdir(values[key]) for key in keys}; "
            + "values['HOMEDRIVE'] = os.getenv('HOMEDRIVE'); "
            + "values['HOMEPATH'] = os.getenv('HOMEPATH'); "
            + "values['cwd'] = os.getcwd(); print(json.dumps(values))"
        )

        completed = _run([sys.executable, "-c", code], timeout=5)

        result = json.loads(completed.stdout)
        root = Path(result["HOME"]).parent
        self.assertTrue(root.name.startswith("vigil-fuse-analyzer-"))
        self.assertEqual(root.resolve(), Path(result["cwd"]).resolve())
        if os.name == "nt":
            windows_home = Path(result["HOMEDRIVE"] + result["HOMEPATH"])
            self.assertEqual(Path(result["HOME"]).resolve(), windows_home.resolve())
        for key in keys:
            with self.subTest(key=key):
                self.assertTrue(result["directories_exist"][key])
        self.assertFalse(root.exists(), "per-run analyzer directories should be removed")

    def test_explicit_analyzer_working_directory_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            completed = _run(
                [sys.executable, "-c", "import os; print(os.getcwd())"],
                timeout=5,
                cwd=target,
            )

        self.assertEqual(target.resolve(), Path(completed.stdout.strip()).resolve())

    def test_subprocess_path_omits_relative_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            allowed_directory = str(Path(temporary).resolve())
            path = os.pathsep.join((".", "relative-tools", allowed_directory))
            with patch.dict(os.environ, {"PATH": path}, clear=False):
                completed = _run(
                    [sys.executable, "-c", "import os; print(os.environ['PATH'])"], timeout=5
                )

        self.assertEqual(allowed_directory, completed.stdout.strip())

    def test_subprocess_environment_omits_common_credential_variables(self) -> None:
        keys = (
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
            "DB_PASSWORD",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "SSH_AUTH_SOCK",
            "FUSE_ANALYZER_ENV_ALLOWLIST",
            "FUSE_TEST_SAFE_SETTING",
        )
        code = (
            "import json, os; print(json.dumps({key: os.getenv(key) for key in "
            + repr(keys)
            + "}))"
        )
        injected = {
            "GITHUB_TOKEN": "test-token",
            "AWS_SECRET_ACCESS_KEY": "test-secret",
            "AWS_ACCESS_KEY_ID": "test-access-key",
            "DB_PASSWORD": "test-password",
            "GOOGLE_APPLICATION_CREDENTIALS": "test-credentials-path",
            "SSH_AUTH_SOCK": "test-agent-socket",
            "FUSE_ANALYZER_ENV_ALLOWLIST": "",
            "FUSE_TEST_SAFE_SETTING": "preserved",
        }

        with patch.dict(os.environ, injected, clear=False):
            completed = _run([sys.executable, "-c", code], timeout=5)

        result = json.loads(completed.stdout)
        for key in keys[:-2]:
            with self.subTest(key=key):
                self.assertIsNone(result[key])
        self.assertIsNone(result["FUSE_ANALYZER_ENV_ALLOWLIST"])
        self.assertEqual("preserved", result["FUSE_TEST_SAFE_SETTING"])

    def test_subprocess_credential_allowlist_is_explicit_and_not_forwarded(self) -> None:
        code = (
            "import json, os; print(json.dumps({"
            "'GITHUB_TOKEN': os.getenv('GITHUB_TOKEN'), "
            "'FUSE_ANALYZER_ENV_ALLOWLIST': os.getenv('FUSE_ANALYZER_ENV_ALLOWLIST')}))"
        )

        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "explicit-test-token",
                "FUSE_ANALYZER_ENV_ALLOWLIST": f"{Path(sys.executable).stem}:GITHUB_TOKEN",
            },
            clear=False,
        ):
            completed = _run([sys.executable, "-c", code], timeout=5)

        self.assertEqual(
            {"GITHUB_TOKEN": "explicit-test-token", "FUSE_ANALYZER_ENV_ALLOWLIST": None},
            json.loads(completed.stdout),
        )

    def test_subprocess_allowlist_does_not_forward_credentials_to_other_tools(self) -> None:
        code = "import os; print(os.getenv('GITHUB_TOKEN', 'missing'))"

        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "explicit-test-token",
                "FUSE_ANALYZER_ENV_ALLOWLIST": "syft:GITHUB_TOKEN",
            },
            clear=False,
        ):
            completed = _run([sys.executable, "-c", code], timeout=5)

        self.assertEqual("missing", completed.stdout.strip())

    def test_subprocess_environment_removes_git_config_overrides(self) -> None:
        code = (
            "import json, os; print(json.dumps({key: os.getenv(key) for key in "
            + repr(("GIT_CONFIG_COUNT", "GIT_CONFIG_VALUE_0"))
            + "}))"
        )
        with patch.dict(
            os.environ,
            {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_VALUE_0": "invalid-without-key"},
            clear=False,
        ):
            completed = _run([sys.executable, "-c", code], timeout=5)

        self.assertEqual(
            {"GIT_CONFIG_COUNT": None, "GIT_CONFIG_VALUE_0": None}, json.loads(completed.stdout)
        )

    def test_scanner_policy_blocks_allowlisted_credentials_without_approval(self) -> None:
        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "explicit-test-token",
                "FUSE_ANALYZER_ENV_ALLOWLIST": f"{Path(sys.executable).stem}:GITHUB_TOKEN",
            },
            clear=False,
        ):
            with process_execution_policy("safe", allow_sensitive_environment=False):
                environment = _analyzer_environment([sys.executable])

        self.assertNotIn("GITHUB_TOKEN", environment)

    def test_sandbox_image_inspection_does_not_receive_allowlisted_credentials(self) -> None:
        fake_result = subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout='sha256:abc|["/usr/bin/syft"]\n',
            stderr="",
        )
        sandbox = AnalyzerSandbox(
            runtime="docker",
            images={"syft": "registry.example/syft@sha256:" + "a" * 64},
        )
        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "image-inspection-token",
                "FUSE_ANALYZER_ENV_ALLOWLIST": "docker:GITHUB_TOKEN",
            },
            clear=False,
        ):
            with analyzer_sandbox_context(sandbox, target=Path.cwd()):
                with patch(
                    "vigil_fuse.analyzer_runtime.subprocess.run", return_value=fake_result
                ) as inspect_image:
                    executable = resolve_analyzer_executable("syft")

        self.assertEqual("/usr/bin/syft", executable)
        self.assertNotIn("GITHUB_TOKEN", inspect_image.call_args.kwargs["env"])

    def test_subprocess_input_is_closed_to_prevent_interactive_waits(self) -> None:
        completed = _run(
            [sys.executable, "-c", "import sys; print(sys.stdin.read())"],
            timeout=5,
        )

        self.assertEqual(0, completed.returncode)
        self.assertEqual("", completed.stdout.strip())

    def test_finished_process_does_not_wait_for_child_that_inherited_output_pipes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "descendant-survived.txt"
            child_code = (
                "import time; from pathlib import Path; time.sleep(3); "
                f"Path({str(marker)!r}).write_text('survived', encoding='utf-8')"
            )
            parent_code = (
                "import subprocess, sys; "
                f"subprocess.Popen([sys.executable, '-c', {child_code!r}], "
                "stdout=sys.stdout, stderr=sys.stderr)"
            )
            started = time.monotonic()
            completed = _run([sys.executable, "-c", parent_code], timeout=2)
            elapsed = time.monotonic() - started

            self.assertEqual(0, completed.returncode)
            self.assertLess(elapsed, 2.8, "output capture exceeded the analyzer deadline")
            time.sleep(3.2)
            self.assertFalse(marker.exists(), "analyzer descendant survived process cleanup")

    def test_timeout_terminates_descendant_processes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "descendant-survived.txt"
            child_code = (
                "import time; from pathlib import Path; time.sleep(1.5); "
                f"Path({str(marker)!r}).write_text('survived', encoding='utf-8')"
            )
            parent_code = (
                "import subprocess, sys, time; "
                f"subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
                "time.sleep(30)"
            )

            with self.assertRaises(subprocess.TimeoutExpired):
                _run([sys.executable, "-c", parent_code], timeout=0.5)
            time.sleep(1.8)

            self.assertFalse(marker.exists(), "analyzer descendant survived its timeout")

    def test_subprocess_output_is_capped_while_streaming(self) -> None:
        with self.assertRaises(AnalyzerOutputLimitError):
            _run(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 12000000)"],
                timeout=10,
            )

    def test_output_limit_terminates_descendant_processes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "descendant-survived.txt"
            child_code = (
                "import time; from pathlib import Path; time.sleep(2); "
                f"Path({str(marker)!r}).write_text('survived', encoding='utf-8')"
            )
            parent_code = (
                "import subprocess, sys, time; "
                f"subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
                "sys.stdout.write('x' * 131072); sys.stdout.flush(); time.sleep(30)"
            )
            with self.assertRaises(AnalyzerOutputLimitError):
                _run(
                    [sys.executable, "-c", parent_code],
                    timeout=10,
                    output_limit_bytes=1024,
                )
            time.sleep(2.3)

            self.assertFalse(marker.exists(), "analyzer descendant survived the output limit")

    def test_shared_process_runner_emits_bounded_running_heartbeats(self) -> None:
        heartbeats: list[tuple[float, float]] = []
        with (
            patch("vigil_fuse.analyzer_runtime.PROCESS_HEARTBEAT_INTERVAL_SECONDS", 0.01),
            process_heartbeat_callback(
                lambda elapsed, timeout: heartbeats.append((elapsed, timeout))
            ),
        ):
            completed = _run([sys.executable, "-c", "import time; time.sleep(0.08)"], timeout=1)

        self.assertEqual(0, completed.returncode)
        self.assertTrue(heartbeats)
        self.assertTrue(all(0 < elapsed < timeout for elapsed, timeout in heartbeats))
        self.assertTrue(all(timeout == 1 for _, timeout in heartbeats))

    def test_syft_generates_hashed_cyclonedx_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "project"
            target.mkdir()
            output = target / "reports"

            def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
                document = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "x"}]})
                return subprocess.CompletedProcess(command, 0, document, "")

            with (
                patch(
                    "vigil_fuse.dependency_analyzers.resolve_analyzer_executable",
                    return_value="syft",
                ),
                patch("vigil_fuse.dependency_analyzers._tool_version", return_value="syft 1.54.0"),
                patch("vigil_fuse.dependency_analyzers._run", side_effect=run) as mocked_run,
            ):
                result = generate_sbom(target, output)
            artifact_hash = hashlib.sha256(
                (output / "components.cdx.json").read_bytes()
            ).hexdigest()

        self.assertEqual("completed", result.status.status)
        self.assertEqual("syft 1.54.0", result.status.version)
        self.assertEqual("components.cdx.json", result.artifacts[0].path)
        self.assertEqual(artifact_hash, result.artifacts[0].sha256)
        self.assertIn(f"dir:{target.resolve()}", mocked_run.call_args.args[0])
        self.assertIn("--exclude", mocked_run.call_args.args[0])
        self.assertIn("./reports/**", mocked_run.call_args.args[0])
        self.assertEqual(["--output", "cyclonedx-json"], mocked_run.call_args.args[0][-2:])

    def test_syft_uses_configured_timeout_and_reports_timeout_status(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "project"
            target.mkdir()
            with (
                patch(
                    "vigil_fuse.dependency_analyzers.resolve_analyzer_executable",
                    return_value="syft",
                ),
                patch("vigil_fuse.dependency_analyzers._tool_version", return_value="syft 1.54.0"),
                patch(
                    "vigil_fuse.dependency_analyzers._run",
                    side_effect=subprocess.TimeoutExpired(["syft"], timeout=240),
                ) as mocked_run,
            ):
                result = generate_sbom(target, root / "reports", timeout_seconds=240)

        self.assertEqual("timeout", result.status.status)
        self.assertIn("240-second", result.status.detail)
        self.assertEqual(240, mocked_run.call_args.kwargs["timeout"])

    def test_osv_exit_code_one_is_valid_when_findings_are_returned(self) -> None:
        document = {
            "results": [
                {
                    "source": {"path": "/target/package-lock.json", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "demo", "version": "1.0", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-aaaa-bbbb-cccc",
                                    "database_specific": {"severity": "HIGH"},
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "target"
            target.mkdir()
            (target / "package-lock.json").touch()
            output = target / "reports"
            completed = subprocess.CompletedProcess(
                [], 1, json.dumps(document), "found vulnerability"
            )
            with (
                patch(
                    "vigil_fuse.dependency_analyzers.resolve_analyzer_executable",
                    return_value="osv-scanner",
                ),
                patch(
                    "vigil_fuse.dependency_analyzers._tool_version",
                    return_value="osv-scanner 2.3.0",
                ),
                patch("vigil_fuse.dependency_analyzers._run", return_value=completed) as mocked_run,
            ):
                result = scan_vulnerabilities(target, output)
            output_exists = (output / "osv-results.json").is_file()
            osv_command = mocked_run.call_args.args[0]

        self.assertEqual("completed", result.status.status)
        self.assertEqual(1, result.status.findings)
        self.assertEqual("high", result.findings[0].severity)
        self.assertTrue(output_exists)
        self.assertEqual("osv-results.json", result.artifacts[0].path)
        self.assertIn("--x-exclude", osv_command)
        self.assertIn("g:reports/**", osv_command)

    def test_osv_no_package_sources_is_partial_without_a_fake_results_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.mkdir()
            output = root / "reports"
            completed = subprocess.CompletedProcess(
                [],
                128,
                "",
                "No package sources found, --help for usage information.",
            )
            with (
                patch(
                    "vigil_fuse.dependency_analyzers.resolve_analyzer_executable",
                    return_value="osv-scanner",
                ),
                patch(
                    "vigil_fuse.dependency_analyzers._tool_version",
                    return_value="osv-scanner version: 2.7.0",
                ),
                patch("vigil_fuse.dependency_analyzers._run", return_value=completed),
            ):
                result = scan_vulnerabilities(target, output)

        self.assertEqual("partial", result.status.status)
        self.assertEqual(0, result.status.findings)
        self.assertIn("matching was not performed", result.status.detail or "")
        self.assertEqual((), result.findings)
        self.assertEqual((), result.artifacts)
        self.assertFalse((output / "osv-results.json").exists())

    def test_strict_no_network_mode_uses_osv_offline_flag(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.mkdir()
            (target / "package-lock.json").touch()
            completed = subprocess.CompletedProcess([], 0, '{"results":[]}', "")
            with (
                patch(
                    "vigil_fuse.dependency_analyzers.resolve_analyzer_executable",
                    return_value="osv-scanner",
                ),
                patch(
                    "vigil_fuse.dependency_analyzers._tool_version",
                    return_value="OSV-Scanner 2.3.0",
                ),
                patch("vigil_fuse.dependency_analyzers._run", return_value=completed) as mocked_run,
            ):
                result = scan_vulnerabilities(target, root / "reports", no_network=True)
            command = mocked_run.call_args.args[0]

        self.assertEqual("completed", result.status.status)
        self.assertIn("--offline", command)
        self.assertNotIn("--offline-vulnerabilities", command)

    def test_binwalk_identifies_only_and_never_receives_extraction_flag(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            firmware = root / "image.bin"
            firmware.write_bytes(b"image")
            output = root / "reports"
            completed = subprocess.CompletedProcess([], 0, "offset | signature\n", "")
            with (
                patch(
                    "vigil_fuse.firmware_analyzer.resolve_analyzer_executable",
                    return_value="binwalk",
                ),
                patch("vigil_fuse.firmware_analyzer._tool_version", return_value="Binwalk v3"),
                patch("vigil_fuse.firmware_analyzer._run", return_value=completed) as mocked_run,
            ):
                result = identify_firmware(firmware, output)

        self.assertEqual("completed", result.status.status)
        self.assertEqual("Binwalk v3", result.status.version)
        command = mocked_run.call_args.args[0]
        self.assertEqual(["binwalk", str(firmware.resolve())], command)
        self.assertFalse(any(argument in {"-e", "--extract", "-Me"} for argument in command))
        self.assertIn("no extraction", result.status.detail.lower())

    def test_binwalk_legacy_help_banner_provides_version_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            firmware = root / "image.bin"
            firmware.write_bytes(b"image")
            output = root / "reports"
            version_error = subprocess.CompletedProcess(
                [], 1, "", "General Error: Cannot open file --version"
            )
            help_output = subprocess.CompletedProcess([], 0, "Binwalk v2.3.3\nUsage: binwalk", "")
            scan_output = subprocess.CompletedProcess([], 0, "gzip compressed data\n", "")
            with (
                patch(
                    "vigil_fuse.firmware_analyzer.resolve_analyzer_executable",
                    return_value="binwalk",
                ),
                patch(
                    "vigil_fuse.analyzer_runtime._run", return_value=version_error
                ) as version_run,
                patch(
                    "vigil_fuse.firmware_analyzer._run",
                    side_effect=[help_output, scan_output],
                ) as mocked_run,
            ):
                result = identify_firmware(firmware, output)

        self.assertEqual("completed", result.status.status)
        self.assertEqual("Binwalk v2.3.3", result.status.version)
        commands = [call.args[0] for call in mocked_run.call_args_list]
        self.assertEqual("--version", version_run.call_args.args[0][1])
        self.assertEqual("--help", commands[0][1])
        self.assertEqual(str(firmware.resolve()), commands[1][1])

    def test_binwalk_report_truncation_is_reported_as_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            firmware = root / "image.bin"
            firmware.write_bytes(b"image")
            output = root / "reports"
            completed = subprocess.CompletedProcess([], 0, "0123456789", "")
            with (
                patch(
                    "vigil_fuse.firmware_analyzer.resolve_analyzer_executable",
                    return_value="binwalk",
                ),
                patch("vigil_fuse.firmware_analyzer._tool_version", return_value="Binwalk v3"),
                patch("vigil_fuse.firmware_analyzer.MAX_BINWALK_REPORT_BYTES", 8),
                patch("vigil_fuse.firmware_analyzer._run", return_value=completed),
            ):
                result = identify_firmware(firmware, output)
            saved_report = (output / "firmware-identification.txt").read_bytes()

        self.assertEqual("partial", result.status.status)
        self.assertEqual("Binwalk v3", result.status.version)
        self.assertEqual(b"01234567", saved_report)
        self.assertIn("truncated", result.status.detail.lower())


class GitHistoryAnalyzerTests(unittest.TestCase):
    @staticmethod
    def _git_metadata(root: Path, *, shallow: str = "false"):
        commit = "b" * 40

        def command(_target: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
            values = {
                ("rev-parse", "--show-toplevel"): str(root),
                ("rev-parse", "HEAD"): commit,
                ("rev-list", "--count", "HEAD"): "3",
                ("rev-parse", "--is-shallow-repository"): shallow,
            }
            return subprocess.CompletedProcess([], 0, values[arguments], "")

        return command

    def test_git_metadata_commands_run_on_host_inside_docker_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            sandbox = AnalyzerSandbox(
                runtime="docker",
                images={"gitleaks": f"sha256:{'a' * 64}"},
                target=target,
            )
            completed = subprocess.CompletedProcess([], 0, str(target), "")
            with (
                patch.dict(
                    os.environ,
                    {
                        "GIT_CONFIG_COUNT": "1",
                        "GIT_CONFIG_KEY_0": "core.fsmonitor",
                        "GIT_CONFIG_VALUE_0": "true",
                        "GIT_DIR": "injected-repository",
                        "GIT_PAGER": "injected-pager",
                    },
                ),
                patch("vigil_fuse.history_analyzer.resolve_host_executable", return_value="git"),
                patch(
                    "vigil_fuse.analyzer_runtime._run_with_environment",
                    return_value=completed,
                ) as run_host,
                analyzer_sandbox_context(sandbox, target=target),
            ):
                result = _git_command(target, "rev-parse", "--show-toplevel")
                self.assertTrue(analyzer_sandbox_active())

        self.assertIsNotNone(result)
        run_host.assert_called_once()
        command = run_host.call_args.args[0]
        environment = run_host.call_args.kwargs["environment"]
        self.assertEqual(["-c", "core.fsmonitor=false"], command[1:3])
        self.assertFalse(any(name.casefold().startswith("git_") for name in environment))

    def test_history_report_omits_secret_and_commit_author_fields(self) -> None:
        secret = "s3cr3t-history-value-123456"
        report = [
            {
                "RuleID": "aws-access-token",
                "File": "src/config.h",
                "StartLine": 17,
                "Commit": "a" * 40,
                "Date": "2025-06-01T12:30:00Z",
                "Secret": secret,
                "Match": f"TOKEN={secret}",
                "Author": "Private Author",
                "Email": "person@example.invalid",
                "Message": "contains private information",
            }
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch(
                    "vigil_fuse.history_analyzer.resolve_host_executable",
                    side_effect=lambda name, *, target=None: f"{name}.exe",
                ),
                patch(
                    "vigil_fuse.history_analyzer.resolve_analyzer_executable",
                    return_value="gitleaks.exe",
                ),
                patch("vigil_fuse.history_analyzer._tool_version", return_value="gitleaks 8.30.0"),
                patch(
                    "vigil_fuse.history_analyzer._git_command", side_effect=self._git_metadata(root)
                ),
                patch(
                    "vigil_fuse.history_analyzer._run",
                    return_value=subprocess.CompletedProcess([], 0, json.dumps(report), ""),
                ) as run,
            ):
                result = scan_git_history(root, root / "reports")
            saved = (root / "reports" / "git-history-findings.json").read_text(encoding="utf-8")
            finding = json.dumps(result.findings[0].to_dict())
            command = run.call_args.args[0]

        self.assertEqual("completed", result.status.status)
        self.assertEqual(1, result.status.findings)
        self.assertEqual("historical-secret-exposure", result.findings[0].category)
        self.assertEqual("unknown", result.findings[0].severity)
        self.assertEqual("medium", result.findings[0].confidence)
        for sensitive in (
            secret,
            "Private Author",
            "person@example.invalid",
            "contains private information",
        ):
            self.assertNotIn(sensitive, saved)
            self.assertNotIn(sensitive, finding)
        self.assertIn("--redact=100", command)
        self.assertIn("--report-path=-", command)
        self.assertEqual("git-history-findings.json", result.artifacts[0].path)

    def test_gitleaks_uses_configured_timeout_and_reports_timeout_status(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch(
                    "vigil_fuse.history_analyzer.resolve_host_executable",
                    side_effect=lambda name, *, target=None: f"{name}.exe",
                ),
                patch(
                    "vigil_fuse.history_analyzer.resolve_analyzer_executable",
                    return_value="gitleaks.exe",
                ),
                patch("vigil_fuse.history_analyzer._tool_version", return_value="gitleaks 8.30.0"),
                patch(
                    "vigil_fuse.history_analyzer._git_command", side_effect=self._git_metadata(root)
                ),
                patch(
                    "vigil_fuse.history_analyzer._run",
                    side_effect=subprocess.TimeoutExpired(["gitleaks"], timeout=240),
                ) as run,
            ):
                result = scan_git_history(root, root / "reports", timeout_seconds=240)
                command = run.call_args.args[0]

        self.assertEqual("timeout", result.status.status)
        self.assertIn("240-second", result.status.detail)
        self.assertEqual("240", command[command.index("--timeout") + 1])
        self.assertEqual(240, run.call_args.kwargs["timeout"])

    def test_shallow_history_is_partial_and_says_history_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch(
                    "vigil_fuse.history_analyzer.resolve_host_executable",
                    side_effect=lambda name, *, target=None: f"{name}.exe",
                ),
                patch(
                    "vigil_fuse.history_analyzer.resolve_analyzer_executable",
                    return_value="gitleaks.exe",
                ),
                patch("vigil_fuse.history_analyzer._tool_version", return_value="gitleaks 8.30.0"),
                patch(
                    "vigil_fuse.history_analyzer._git_command",
                    side_effect=self._git_metadata(root, shallow="true"),
                ),
                patch(
                    "vigil_fuse.history_analyzer._run",
                    return_value=subprocess.CompletedProcess([], 0, "[]", ""),
                ),
            ):
                result = scan_git_history(root, root / "reports")
            saved = json.loads(
                (root / "reports" / "git-history-findings.json").read_text(encoding="utf-8")
            )

        self.assertEqual("partial", result.status.status)
        self.assertIn("shallow", result.status.detail)
        self.assertEqual("shallow", saved["history_completeness"])
        self.assertTrue(saved["secrets_redacted"])

    def test_history_scan_rejects_a_repository_subdirectory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            nested = root / "nested"
            nested.mkdir()
            with (
                patch(
                    "vigil_fuse.history_analyzer.resolve_host_executable",
                    side_effect=lambda name, *, target=None: f"{name}.exe",
                ),
                patch(
                    "vigil_fuse.history_analyzer.resolve_analyzer_executable",
                    return_value="gitleaks.exe",
                ),
                patch("vigil_fuse.history_analyzer._tool_version", return_value="gitleaks 8.30.0"),
                patch(
                    "vigil_fuse.history_analyzer._git_command",
                    return_value=subprocess.CompletedProcess([], 0, str(root), ""),
                ),
                patch("vigil_fuse.history_analyzer._run") as run,
            ):
                result = scan_git_history(nested, root / "reports")

        self.assertEqual("skipped", result.status.status)
        self.assertIn("repository root", result.status.detail)
        run.assert_not_called()

    def test_missing_gitleaks_is_reported_as_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def which(name: str, *, target: Path | None = None) -> str | None:
                return "git.exe" if name == "git" else None

            with (
                patch("vigil_fuse.history_analyzer.resolve_host_executable", side_effect=which),
                patch("vigil_fuse.history_analyzer.resolve_analyzer_executable", return_value=None),
                patch("vigil_fuse.history_analyzer._run") as run,
            ):
                result = scan_git_history(root, root / "reports")

        self.assertEqual("unavailable", result.status.status)
        self.assertIn("Gitleaks", result.status.detail)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
