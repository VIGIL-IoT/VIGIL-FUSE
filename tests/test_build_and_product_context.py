from __future__ import annotations

import ctypes
import hashlib
import json
import ntpath
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import vigil_fuse.build_context as build_context_module
from vigil_fuse.build_context import inspect_compilation_database, inspect_platformio
from vigil_fuse.cli import main
from vigil_fuse.hardware_bom import hardware_bom_document, inspect_hardware_bom
from vigil_fuse.model import DependencyComponent, Finding
from vigil_fuse.product_context import (
    import_vex,
    inspect_provenance,
    package_purl,
    validate_package_purl,
)
from vigil_fuse.reporting import to_json
from vigil_fuse.scanner import scan


def _dependency_finding() -> Finding:
    return Finding(
        id="OSV:CVE-2026-1000:sample@1.0.0:package-lock.json",
        fingerprint="a" * 64,
        rule_id="OSV-CVE-2026-1000",
        rule_version="osv-scanner 2.5.0",
        analyzer="osv-scanner",
        title="Known vulnerable dependency: sample@1.0.0 (CVE-2026-1000)",
        severity="high",
        confidence="high",
        category="dependency-vulnerability",
        file="package-lock.json",
        start_line=None,
        end_line=None,
        evidence="npm package sample@1.0.0; advisory CVE-2026-1000; source package-lock.json",
        explanation="An inventory matched an advisory.",
        potential_impact="The impact depends on deployed use and reachability.",
        remediation="Review the advisory and update the package.",
        component=DependencyComponent(
            name="sample",
            version="1.0.0",
            ecosystem="npm",
            purl="pkg:npm/sample@1.0.0",
        ),
    )


class PlatformIOInventoryTests(unittest.TestCase):
    def test_platformio_environment_matrix_resolves_shared_and_extended_settings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            (root / "platformio.ini").write_text(
                "[platformio]\n"
                "default_envs = release\n"
                "[env]\n"
                "platform = espressif32\n"
                "framework = arduino\n"
                "upload_protocol = esptool\n"
                "upload_password = should-not-be-reported\n"
                "[env:base]\n"
                "board = esp32dev\n"
                "[env:release]\n"
                "extends = env:base\n"
                "build_type = release\n"
                "framework = espidf\n",
                encoding="utf-8",
            )
            inventory = inspect_platformio(root)
            report = json.loads(to_json(scan(root)))

        self.assertEqual("parsed", inventory.status)
        self.assertEqual(("release",), inventory.selected_environments)
        release = next(item for item in inventory.environments if item.name == "release")
        self.assertEqual("espressif32", release.platform)
        self.assertEqual("esp32dev", release.board)
        self.assertEqual(("espidf",), release.frameworks)
        self.assertEqual("release", release.build_type)
        self.assertNotIn("should-not-be-reported", json.dumps(report))
        self.assertEqual(
            "release", report["build_context"]["platformio"]["selected_environments"][0]
        )

    def test_platformio_selection_rejects_unknown_environment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "platformio.ini").write_text(
                "[env:board]\nboard = esp32dev\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "Unknown PlatformIO"):
                inspect_platformio(root, selected_environments=("missing",))

    def test_platformio_without_default_keeps_multiple_environments_ambiguous(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "platformio.ini").write_text(
                "[env:release]\nboard = esp32dev\n[env:debug]\nboard = esp32dev\n",
                encoding="utf-8",
            )
            inventory = inspect_platformio(root)

        self.assertEqual("partial", inventory.status)
        self.assertEqual((), inventory.selected_environments)
        self.assertEqual("ambiguous", inventory.selection_source)

    def test_platformio_metadata_removes_terminal_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "platformio.ini").write_text(
                "[env:release\x1b[31m]\nplatform = espressif\x1b[31m32\nboard = esp32dev\n",
                encoding="utf-8",
            )
            inventory = inspect_platformio(root)

        environment = inventory.environments[0]
        self.assertNotIn("\x1b", environment.name)
        self.assertNotIn("\x1b", environment.platform)

    def test_cli_plan_shows_platformio_and_compile_database_without_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "platformio.ini").write_text(
                "[env:esp32dev]\nplatform = espressif32\nboard = esp32dev\nframework = arduino\n",
                encoding="utf-8",
            )
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": "main.c",
                            "arguments": ["xtensa-esp32-elf-gcc", "-c", "main.c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            stdout = StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    [
                        "scan",
                        str(root),
                        "--plan",
                        "--format",
                        "json",
                        "--platformio-env",
                        "esp32dev",
                    ]
                )
            plan = json.loads(stdout.getvalue())

        stages = {item["name"]: item for item in plan["stages"]}
        self.assertEqual(0, exit_code)
        self.assertFalse(plan["executed"])
        self.assertEqual(["esp32dev"], plan["build_context"]["platformio"]["selected_environments"])
        self.assertEqual(
            1, plan["build_context"]["compilation_database"]["unique_translation_units"]
        )
        self.assertIn("never executed", stages["compilation-database-index"]["reason"])


class CompilationDatabaseTests(unittest.TestCase):
    def test_compilation_database_is_indexed_as_data_without_running_commands(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            (root / "build").mkdir()
            marker = root / "command-was-run.txt"
            outside_source = root.parent / "outside-project" / "lib.c"
            database = [
                {
                    "directory": str(root / "build"),
                    "file": "../src/main.c",
                    "arguments": ["xtensa-esp32-elf-gcc", "-c", "../src/main.c"],
                },
                {
                    "directory": str(root / "build"),
                    "file": str(outside_source),
                    "command": f"python -c \"from pathlib import Path; Path(r'{marker}').write_text('ran')\"",
                },
                {"file": "missing-directory.c"},
            ]
            (root / "compile_commands.json").write_text(json.dumps(database), encoding="utf-8")
            result = scan(root)
            report = json.loads(to_json(result))

        inventory = report["build_context"]["compilation_database"]
        self.assertEqual("partial", inventory["status"])
        self.assertEqual(3, inventory["entry_count"])
        self.assertEqual(2, inventory["unique_translation_units"])
        self.assertEqual(1, inventory["in_target_source_count"])
        self.assertEqual(1, inventory["external_source_count"])
        self.assertEqual(1, inventory["malformed_entries"])
        self.assertEqual(1, inventory["compiler_families"]["gcc-compatible"])
        self.assertEqual("conventional-default", inventory["selection_source"])
        self.assertEqual(64, len(inventory["context_id"]))
        self.assertEqual([{"path": "src/main.c", "entry_count": 1}], inventory["sources"])
        self.assertFalse(inventory["source_membership_complete"])
        self.assertFalse(marker.exists())
        self.assertNotIn(str(root / "build"), json.dumps(report))
        self.assertNotIn(str(outside_source), json.dumps(report))

    def test_compilation_database_paths_are_lexical_and_duplicate_keys_are_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": "~/literal.c",
                            "arguments": ["clang", "-c", "~/literal.c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root, database_path="compile_commands.json")
            self.assertEqual("explicit", inventory.selection_source)
            self.assertEqual(("~/literal.c",), tuple(item.path for item in inventory.sources))

            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": "src/a  b.c",
                            "arguments": ["clang", "-c", "src/a  b.c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            spaced = inspect_compilation_database(root)
            self.assertEqual(("src/a  b.c",), tuple(item.path for item in spaced.sources))

            (root / "compile_commands.json").write_text(
                '[{"directory":".","file":"a.c","file":"b.c","arguments":["clang"]}]',
                encoding="utf-8",
            )
            invalid = inspect_compilation_database(root)

        self.assertEqual("invalid", invalid.status)
        self.assertEqual((), invalid.sources)

    def test_compilation_database_preserves_unknown_filesystem_case_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [{"directory": str(root), "file": "src/Main.c", "arguments": ["clang"]}]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertIsNone(inventory.path_case_sensitive)
        self.assertEqual(
            hashlib.sha256(
                f"compile-database\0compile_commands.json\0{inventory.sha256}\0None".encode("utf-8")
            ).hexdigest(),
            inventory.context_id,
        )

    def test_case_only_project_root_alias_keeps_source_membership_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "Project"
            root.mkdir()
            case_alias = str(root).swapcase()
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": case_alias,
                            "file": "src/main.c",
                            "arguments": ["clang", "-c", "src/main.c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertEqual((), inventory.sources)
        self.assertTrue(any("case" in item.casefold() for item in inventory.limitations))

    def test_joined_compilation_source_path_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory_value = str(root / ("d" * 16_500))
            source_name = "s" * 16_500 + ".c"
            self.assertLess(
                len(directory_value), build_context_module.MAX_COMPILATION_DATABASE_PATH_LENGTH
            )
            self.assertLess(
                len(source_name), build_context_module.MAX_COMPILATION_DATABASE_PATH_LENGTH
            )
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": directory_value,
                            "file": source_name,
                            "arguments": ["clang", "-c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertEqual(1, inventory.malformed_entries)
        self.assertEqual((), inventory.sources)

    def test_extended_windows_path_namespaces_are_normalized_or_marked_ambiguous(self) -> None:
        drive_path, drive_ambiguous = build_context_module._normalize_windows_path_namespace(
            "\\\\?\\C:\\repo\\src\\vuln.c"
        )
        unc_path, unc_ambiguous = build_context_module._normalize_windows_path_namespace(
            "\\\\?\\UNC\\server\\share\\repo\\src\\vuln.c"
        )
        volume_path, volume_ambiguous = build_context_module._normalize_windows_path_namespace(
            "\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}\\repo\\src\\vuln.c"
        )

        self.assertEqual("C:\\repo\\src\\vuln.c", drive_path)
        self.assertFalse(drive_ambiguous)
        self.assertEqual("\\\\server\\share\\repo\\src\\vuln.c", unc_path)
        self.assertFalse(unc_ambiguous)
        self.assertTrue(volume_ambiguous)
        self.assertIn("\\\\?\\Volume", volume_path)

    def test_windows_trailing_dot_or_space_components_are_ambiguous(self) -> None:
        for suffix in (".", " "):
            with self.subTest(suffix=suffix):
                with (
                    patch.object(build_context_module.os, "name", "nt"),
                    patch.object(build_context_module.os, "path", ntpath),
                    patch.object(
                        build_context_module,
                        "Path",
                        build_context_module.PureWindowsPath,
                    ),
                ):
                    result = build_context_module._metadata_source_path(
                        build_context_module.PureWindowsPath(r"C:\repo"),
                        build_context_module.PureWindowsPath(r"C:\repo\compile_commands.json"),
                        r"C:\repo",
                        r"C:\repo\src\vuln.c" + suffix,
                    )

                self.assertEqual((None, False, True), result)

    def test_windows_drive_and_unc_source_spellings_are_ambiguous(self) -> None:
        cases = (
            (
                r"C:\repo",
                r"C:\repo",
                r"\\server\share\repo\src\vuln.c",
            ),
            (
                r"\\server\share\repo",
                r"\\server\share\repo",
                r"D:\repo\src\vuln.c",
            ),
            (
                r"C:\repo",
                r"C:\repo",
                r"D:\repo\src\vuln.c",
            ),
        )
        for root_value, directory_value, source_value in cases:
            with self.subTest(root=root_value, source=source_value):
                with (
                    patch.object(build_context_module.os, "name", "nt"),
                    patch.object(build_context_module.os, "path", ntpath),
                    patch.object(
                        build_context_module,
                        "Path",
                        build_context_module.PureWindowsPath,
                    ),
                ):
                    root = build_context_module.PureWindowsPath(root_value)
                    result = build_context_module._metadata_source_path(
                        root,
                        root / "compile_commands.json",
                        directory_value,
                        source_value,
                    )

                self.assertEqual((None, False, True), result)

    def test_short_name_relative_check_skips_components_without_alias_shape(self) -> None:
        root_parts = ("root",)
        source_parts = ("root",) + (("nested~x", "nested~x.", "nested~x ") * 667)
        with patch.object(
            build_context_module,
            "_is_possible_windows_short_name_alias",
            wraps=build_context_module._is_possible_windows_short_name_alias,
        ) as check_alias:
            found_alias = build_context_module._has_possible_windows_short_name_relative_alias(
                root_parts, source_parts
            )

        self.assertFalse(found_alias)
        check_alias.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows namespace paths are Windows-only")
    def test_extended_drive_path_is_indexed_inside_project_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "Project"
            root.mkdir()
            extended_source = "\\\\?\\" + str(root / "src" / "vuln.c")
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(root / "src" / "other.c"),
                            "arguments": ["clang", "-c"],
                        },
                        {
                            "directory": str(root),
                            "file": extended_source,
                            "arguments": ["clang", "-c"],
                        },
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("indexed", inventory.status)
        self.assertTrue(inventory.source_membership_complete)
        self.assertEqual(2, inventory.in_target_source_count)
        self.assertIn("src/vuln.c", {item.path for item in inventory.sources})

    @unittest.skipUnless(os.name == "nt", "Windows short paths are Windows-only")
    def test_short_path_project_root_alias_keeps_source_membership_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "Project"
            root.mkdir()
            buffer = ctypes.create_unicode_buffer(32768)
            short_path_length = ctypes.windll.kernel32.GetShortPathNameW(
                str(root), buffer, len(buffer)
            )
            if not short_path_length:
                self.skipTest("Windows did not provide a short path for the temporary project")
            short_root = buffer.value
            if os.path.samefile(short_root, root) and os.path.normcase(
                short_root
            ) == os.path.normcase(str(root)):
                self.skipTest("The temporary project has no distinct Windows short-path alias")
            self.assertTrue(os.path.samefile(short_root, root))
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": short_root,
                            "file": "src/main.c",
                            "arguments": ["clang", "-c", "src/main.c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertEqual((), inventory.sources)
        self.assertTrue(any("short" in item.casefold() for item in inventory.limitations))

    @unittest.skipUnless(os.name == "nt", "Windows short paths are Windows-only")
    def test_short_path_subdirectory_alias_keeps_source_membership_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "Project"
            source_directory = root / "LongSourceDirectoryName"
            source_directory.mkdir(parents=True)
            source = source_directory / "main.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            buffer = ctypes.create_unicode_buffer(32768)
            short_path_length = ctypes.windll.kernel32.GetShortPathNameW(
                str(source_directory), buffer, len(buffer)
            )
            if not short_path_length:
                self.skipTest("Windows did not provide a short path for the source directory")
            short_name = Path(buffer.value).name
            if os.path.normcase(short_name) == os.path.normcase(source_directory.name):
                self.skipTest("The source directory has no distinct Windows short-path alias")
            short_source = root / short_name / source.name
            self.assertTrue(os.path.samefile(short_source, source))
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(short_source),
                            "arguments": ["clang", "-c", str(short_source)],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertEqual((), inventory.sources)
        self.assertTrue(any("short" in item.casefold() for item in inventory.limitations))

    @unittest.skipUnless(os.name == "nt", "Windows short paths are Windows-only")
    def test_short_path_source_filename_alias_keeps_source_membership_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "Project"
            source_directory = root / "source"
            source_directory.mkdir(parents=True)
            source = source_directory / "LongSourceFilename.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            buffer = ctypes.create_unicode_buffer(32768)
            short_path_length = ctypes.windll.kernel32.GetShortPathNameW(
                str(source), buffer, len(buffer)
            )
            if not short_path_length:
                self.skipTest("Windows did not provide a short path for the source file")
            short_name = Path(buffer.value).name
            if os.path.normcase(short_name) == os.path.normcase(source.name):
                self.skipTest("The source file has no distinct Windows short-path alias")
            short_source = source_directory / short_name
            self.assertTrue(os.path.samefile(short_source, source))
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(short_source),
                            "arguments": ["clang", "-c", str(short_source)],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertEqual((), inventory.sources)
        self.assertTrue(any("short" in item.casefold() for item in inventory.limitations))

    def test_compile_database_complexity_limit_runs_before_json_materialization(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "compile_commands.json").write_text("[[]]", encoding="utf-8")
            with (
                patch(
                    "vigil_fuse.build_context.MAX_COMPILATION_DATABASE_JSON_STRUCTURAL_TOKENS",
                    2,
                    create=True,
                ),
                patch("vigil_fuse.build_context.json.loads", wraps=json.loads) as loads,
            ):
                inventory = inspect_compilation_database(root)

        self.assertEqual("invalid", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertTrue(any("structural" in item.casefold() for item in inventory.limitations))
        loads.assert_not_called()

    def test_compile_database_nesting_limit_runs_before_json_materialization(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "compile_commands.json").write_text("[[0]]", encoding="utf-8")
            with (
                patch(
                    "vigil_fuse.build_context.MAX_COMPILATION_DATABASE_JSON_NESTING",
                    1,
                    create=True,
                ),
                patch("vigil_fuse.build_context.json.loads", wraps=json.loads) as loads,
            ):
                inventory = inspect_compilation_database(root)

        self.assertEqual("invalid", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertTrue(any("nest" in item.casefold() for item in inventory.limitations))
        loads.assert_not_called()

    def test_utf16_and_utf32_compilation_databases_are_rejected_before_json_materialization(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            nested = "[" * 140 + "0" + "]" * 140
            payload = json.dumps(
                [
                    {
                        "file": "src/main.c",
                        "arguments": ["clang"],
                        "directory": f"{root}Ģ",
                        "nested": nested,
                    }
                ],
                ensure_ascii=False,
            )
            database = root / "compile_commands.json"
            for encoding in ("utf-16", "utf-32"):
                for limit_name, limit_value in (
                    ("MAX_COMPILATION_DATABASE_JSON_NESTING", 3),
                    ("MAX_COMPILATION_DATABASE_JSON_STRUCTURAL_TOKENS", 7),
                ):
                    with self.subTest(encoding=encoding, limit_name=limit_name):
                        database.write_bytes(payload.encode(encoding))
                        with (
                            patch(
                                f"vigil_fuse.build_context.{limit_name}",
                                limit_value,
                            ),
                            patch("vigil_fuse.build_context.json.loads", wraps=json.loads) as loads,
                        ):
                            inventory = inspect_compilation_database(root)

                        self.assertEqual("invalid", inventory.status)
                        self.assertFalse(inventory.source_membership_complete)
                        self.assertTrue(any("UTF-8" in item for item in inventory.limitations))
                        loads.assert_not_called()

    def test_utf8_compilation_database_preflight_handles_non_ascii_text(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "projectĢ"
            root.mkdir()
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": "src/main.c",
                            "arguments": ["clang"],
                        }
                    ],
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("indexed", inventory.status)
        self.assertTrue(inventory.source_membership_complete)
        self.assertEqual(("src/main.c",), tuple(source.path for source in inventory.sources))

    @unittest.skipUnless(os.name == "nt", "POSIX-rooted paths are foreign only on Windows")
    def test_posix_absolute_compile_database_paths_are_not_reinterpreted_on_windows(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            windows_root = root.resolve().as_posix()
            drive, rooted_suffix = windows_root.split(":", 1)
            self.assertTrue(drive)
            self.assertTrue(rooted_suffix.startswith("/"))
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": rooted_suffix,
                            "file": "src/main.c",
                            "arguments": ["clang", "-c", "src/main.c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertFalse(inventory.source_membership_complete)
        self.assertEqual((), inventory.sources)

    @unittest.skipUnless(os.name == "nt", "drive-relative paths are Windows-only")
    def test_drive_relative_compile_database_directory_is_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": f"{root.drive}relative-build",
                            "file": "src/main.c",
                            "arguments": ["clang", "-c", "src/main.c"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertEqual(1, inventory.malformed_entries)
        self.assertFalse(inventory.source_membership_complete)
        self.assertEqual((), inventory.sources)

    @unittest.skipUnless(os.name == "nt", "drive-less rooted paths are Windows-only")
    def test_drive_less_rooted_directory_and_file_are_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "compile_commands.json"
            cases = (
                {"directory": f"\\{root.name}", "file": "src/main.c"},
                {"directory": str(root), "file": f"\\{root.name}\\src\\main.c"},
            )
            for case in cases:
                with self.subTest(case=case):
                    database.write_text(
                        json.dumps(
                            [
                                {
                                    **case,
                                    "arguments": ["clang", "-c", "src/main.c"],
                                }
                            ]
                        ),
                        encoding="utf-8",
                    )
                    inventory = inspect_compilation_database(root)
                    self.assertEqual("partial", inventory.status)
                    self.assertEqual(1, inventory.malformed_entries)
                    self.assertFalse(inventory.source_membership_complete)
                    self.assertEqual((), inventory.sources)

    def test_compilation_database_source_list_limit_marks_membership_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {"directory": ".", "file": name, "arguments": ["clang"]}
                        for name in ("a.c", "b.c")
                    ]
                ),
                encoding="utf-8",
            )
            with patch("vigil_fuse.build_context.MAX_COMPILATION_DATABASE_SOURCES", 1):
                inventory = inspect_compilation_database(root)

        self.assertEqual(2, inventory.unique_translation_units)
        self.assertEqual(1, len(inventory.sources))
        self.assertEqual(1, inventory.omitted_source_count)
        self.assertFalse(inventory.source_membership_complete)

    def test_oversized_compile_command_is_partial_without_tokenizing_unbounded_text(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": "main.c",
                            "command": "clang " + ("x" * 128),
                        }
                    ]
                ),
                encoding="utf-8",
            )
            with patch("vigil_fuse.build_context.MAX_COMPILATION_DATABASE_COMMAND_LENGTH", 64):
                inventory = inspect_compilation_database(root)

        self.assertEqual("partial", inventory.status)
        self.assertEqual(1, inventory.malformed_entries)
        self.assertEqual((), inventory.sources)

    def test_compile_argument_count_and_item_length_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "compile_commands.json"
            for arguments, patch_target, limit in (
                (
                    ["clang", "-c"],
                    "vigil_fuse.build_context.MAX_COMPILATION_DATABASE_ARGUMENTS",
                    1,
                ),
                (
                    ["clang", "-c"],
                    "vigil_fuse.build_context.MAX_COMPILATION_DATABASE_ARGUMENT_LENGTH",
                    4,
                ),
            ):
                with self.subTest(patch_target=patch_target):
                    database.write_text(
                        json.dumps(
                            [
                                {
                                    "directory": str(root),
                                    "file": "src/main.c",
                                    "arguments": arguments,
                                }
                            ]
                        ),
                        encoding="utf-8",
                    )
                    with patch(patch_target, limit):
                        inventory = inspect_compilation_database(root)
                    self.assertEqual("partial", inventory.status)
                    self.assertEqual(1, inventory.malformed_entries)
                    self.assertEqual((), inventory.sources)

    def test_explicit_compilation_database_cannot_escape_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            outside = Path(temporary) / "compile_commands.json"
            outside.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "inside the scan target"):
                inspect_compilation_database(root, database_path=outside)


class HardwareBOMTests(unittest.TestCase):
    def test_csv_bom_normalizes_components_and_emits_cyclonedx_hbom(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "board-bom.csv"
            source.write_text(
                "Reference,Value,Footprint,Manufacturer,MPN,Revision\n"
                "R1,R 10k,0603,Acme,RES-10K\n"
                "C1; C2,100nF,0402,Parts Inc,CAP-100N,rev 2.0\n",
                encoding="utf-8",
            )
            inventory = inspect_hardware_bom(root, source.name)
            document = json.loads(hardware_bom_document(inventory, product_name="lab/controller"))
            result = scan(root, hardware_bom=source.name)
            report = json.loads(to_json(result))

        self.assertEqual("imported", inventory.status)
        self.assertEqual(2, inventory.component_count)
        self.assertEqual(3, inventory.quantity_total)
        self.assertEqual("rev 2.0", inventory.components[1].revision)
        self.assertEqual("CycloneDX", document["bomFormat"])
        self.assertEqual("1.6", document["specVersion"])
        self.assertEqual("device", document["metadata"]["component"]["type"])
        self.assertEqual(
            ["R1", "C1; C2"], [item["properties"][0]["value"] for item in document["components"]]
        )
        self.assertIn(
            {"name": "fuse:silicon-revision", "value": "rev 2.0"},
            document["components"][1]["properties"],
        )
        self.assertEqual(2, report["hardware_bom"]["component_count"])

    def test_invalid_hardware_bom_is_reported_without_inventing_components(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "bom.csv"
            source.write_text("Part,Color\nconnector,blue\n", encoding="utf-8")
            inventory = inspect_hardware_bom(root, source.name)

        self.assertEqual("invalid", inventory.status)
        self.assertEqual(0, inventory.component_count)
        self.assertIn("reference/designator", inventory.limitations[0])

    def test_cli_writes_hbom_artifact_and_links_its_digest_in_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            (root / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            (root / "bom.csv").write_text(
                "Reference,Value,Footprint\nR1,10k,0603\n", encoding="utf-8"
            )
            stdout = StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    ["scan", str(root), "--hardware-bom", "bom.csv", "--format", "json"]
                )
            report = json.loads(
                (root.parent / ".fuse-results" / root.name / "findings.json").read_text(
                    encoding="utf-8"
                )
            )
            hbom_path = root.parent / ".fuse-results" / root.name / "hardware-bom.cdx.json"
            digest = hashlib.sha256(hbom_path.read_bytes()).hexdigest()

        self.assertEqual(0, exit_code)
        self.assertEqual("1.18", report["schema_version"])
        self.assertEqual(digest, report["artifacts"][0]["sha256"])
        self.assertEqual("hardware-bom.cdx.json", report["artifacts"][0]["path"])


class ProductContextTests(unittest.TestCase):
    def test_common_osv_ecosystems_get_package_urls(self) -> None:
        self.assertEqual("pkg:pypi/requests@2.32.0", package_purl("PyPI", "Requests", "2.32.0"))
        self.assertEqual(
            "pkg:npm/%40scope/package@1.2.3", package_purl("npm", "@scope/package", "1.2.3")
        )
        self.assertEqual(
            "pkg:maven/org.example/demo@1.0",
            package_purl("Maven", "org.example:demo", "1.0"),
        )
        self.assertIsNone(package_purl("custom", "package", "1"))

    def test_product_package_url_requires_a_type_and_name(self) -> None:
        self.assertEqual("pkg:generic/device@1.0", validate_package_purl("pkg:generic/device@1.0"))
        for invalid in ("pkg:", "pkg:generic", "pkg:generic/", "pkg:generic/device%GG"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_package_purl(invalid)

    def test_vex_review_matches_product_purl_package_purl_and_advisory_exactly(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "review.vex.json").write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "metadata": {
                            "component": {
                                "type": "application",
                                "name": "device",
                                "purl": "pkg:generic/device@1.0",
                            }
                        },
                        "vulnerabilities": [
                            {
                                "id": "CVE-2026-1000",
                                "analysis": {
                                    "state": "not_affected",
                                    "justification": "code_not_present",
                                    "detail": "The affected feature is not included in this build.\x1b[2J",
                                },
                                "affects": [{"ref": "pkg:npm/sample@1.0.0"}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            finding = _dependency_finding()
            findings, vex_import = import_vex(
                root,
                "review.vex.json",
                product_purl="pkg:generic/device@1.0",
                findings=(finding,),
            )

        self.assertEqual("imported", vex_import.status)
        self.assertEqual(1, vex_import.matched_findings)
        self.assertEqual("not_affected", findings[0].vex_review.state)
        self.assertEqual("high", findings[0].severity)
        self.assertNotIn("\x1b", findings[0].vex_review.detail)

    def test_vex_product_mismatch_does_not_apply_review(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "review.vex.json").write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        "metadata": {"component": {"purl": "pkg:generic/other@1"}},
                        "vulnerabilities": [],
                    }
                ),
                encoding="utf-8",
            )
            findings, vex_import = import_vex(
                root,
                "review.vex.json",
                product_purl="pkg:generic/device@1",
                findings=(_dependency_finding(),),
            )

        self.assertEqual("invalid", vex_import.status)
        self.assertIsNone(findings[0].vex_review)

    def test_provenance_only_reports_subject_digest_match_not_authentication(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            firmware = root / "firmware.bin"
            firmware.write_bytes(b"signed firmware placeholder")
            digest = hashlib.sha256(firmware.read_bytes()).hexdigest()
            (root / "firmware.intoto.json").write_text(
                json.dumps(
                    {
                        "_type": "https://in-toto.io/Statement/v1",
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "subject": [{"name": "dist/firmware.bin", "digest": {"sha256": digest}}],
                        "predicate": {
                            "buildDefinition": {"buildType": "https://example.invalid/build"},
                            "runDetails": {"builder": {"id": "https://example.invalid/builder"}},
                        },
                    }
                ),
                encoding="utf-8",
            )
            record = inspect_provenance(
                root,
                "firmware.intoto.json",
                firmware_path=firmware,
                max_firmware_bytes=1024,
            )

        self.assertEqual("subject-match", record.status)
        self.assertEqual("firmware.bin", record.subject_name)
        self.assertFalse(record.signature_verified)
        self.assertIn("does not authenticate", record.limitations[0])

    def test_provenance_malformed_types_return_invalid_instead_of_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            firmware = root / "firmware.bin"
            firmware.write_bytes(b"firmware")
            (root / "bad.intoto.json").write_text(
                json.dumps({"_type": [], "predicateType": {}, "subject": [], "predicate": []}),
                encoding="utf-8",
            )
            record = inspect_provenance(
                root,
                "bad.intoto.json",
                firmware_path=firmware,
                max_firmware_bytes=1024,
            )

        self.assertEqual("invalid", record.status)
