from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

from vigil_fuse.analyzer_runtime import resolve_analyzer_executable, resolve_host_executable


class HostExecutableResolutionTests(unittest.TestCase):
    def test_explicit_path_accepts_trusted_executable_and_rejects_caller_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            caller = root / "target"
            trusted_tools = root / "trusted-tools"
            caller.mkdir()
            trusted_tools.mkdir()
            caller_executable = caller / "fuse-path-probe"
            trusted_executable = trusted_tools / "fuse-path-probe"
            caller_executable.write_text("not executed", encoding="ascii")
            trusted_executable.write_text("not executed", encoding="ascii")
            if os.name != "nt":
                caller_executable.chmod(0o755)
                trusted_executable.chmod(0o755)

            with chdir(caller):
                self.assertIsNone(resolve_host_executable(str(caller_executable)))
                self.assertEqual(
                    trusted_executable.resolve(),
                    Path(resolve_host_executable(str(trusted_executable))).resolve(),
                )

    def test_resolution_skips_caller_directory_and_uses_trusted_path_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            caller = root / "target"
            trusted_tools = root / "trusted-tools"
            caller.mkdir()
            trusted_tools.mkdir()
            suffix = ".exe" if os.name == "nt" else ""
            marker_name = f"fuse-path-probe{suffix}"
            caller_executable = caller / marker_name
            caller_executable.write_text("not executed", encoding="ascii")
            trusted_executable = trusted_tools / marker_name
            trusted_executable.write_text("not executed", encoding="ascii")
            if os.name != "nt":
                caller_executable.chmod(0o755)
                trusted_executable.chmod(0o755)

            with (
                chdir(caller),
                patch.dict(
                    os.environ,
                    {"PATH": os.pathsep.join((str(caller), str(trusted_tools)))},
                ),
            ):
                executable = resolve_analyzer_executable("fuse-path-probe")

            self.assertIsNotNone(executable)
            self.assertEqual(trusted_executable.resolve(), Path(executable).resolve())

    def test_resolution_skips_relative_path_entry_that_reaches_parent_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            caller = root / "repository" / "subdir"
            caller.mkdir(parents=True)
            target_executable = caller.parent / "fuse-path-probe"
            target_executable.write_text("not executed", encoding="ascii")
            if os.name != "nt":
                target_executable.chmod(0o755)

            with chdir(caller), patch.dict(os.environ, {"PATH": ".."}):
                executable = resolve_host_executable("fuse-path-probe")

            self.assertIsNone(executable)

    def test_resolution_skips_absolute_parent_path_entry_for_nested_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "repository"
            caller = target / "subdir"
            caller.mkdir(parents=True)
            target_executable = target / "fuse-path-probe"
            target_executable.write_text("not executed", encoding="ascii")
            if os.name != "nt":
                target_executable.chmod(0o755)

            with chdir(caller), patch.dict(os.environ, {"PATH": str(target)}):
                executable = resolve_host_executable("fuse-path-probe", target=target)

            self.assertIsNone(executable)

    @unittest.skipUnless(os.name == "nt", "Windows adds the caller directory to executable lookup")
    def test_windows_resolution_ignores_implicit_caller_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            caller = root / "target"
            trusted_tools = root / "trusted-tools"
            caller.mkdir()
            trusted_tools.mkdir()
            marker_name = "fuse-path-probe.exe"
            (caller / marker_name).write_text("not executed", encoding="ascii")
            trusted_executable = trusted_tools / marker_name
            trusted_executable.write_text("not executed", encoding="ascii")

            with (
                chdir(caller),
                patch.dict(os.environ, {"PATH": str(trusted_tools)}),
            ):
                executable = resolve_analyzer_executable("fuse-path-probe")

            self.assertIsNotNone(executable)
            self.assertEqual(trusted_executable.resolve(), Path(executable).resolve())
