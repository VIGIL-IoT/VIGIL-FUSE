from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import re
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vigil_fuse import user_state
from vigil_fuse.branding import (
    CLI_FOOTER_TEXT,
    ORGANIZATION,
    PRODUCT_FULL_NAME,
    PRODUCT_NAME,
    REPORT_FOOTER_TEXT,
    TAGLINE,
    get_version,
)
from vigil_fuse.cli import main
from vigil_fuse.terminal import read_command, show_banner, show_first_run_welcome
from vigil_fuse.text_safety import safe_terminal_text


class TTYBuffer(StringIO):
    def __init__(self, encoding="utf-8"):
        super().__init__()
        self._encoding = encoding

    @property
    def encoding(self):
        return self._encoding

    def isatty(self):
        return True


class TerminalBannerTests(unittest.TestCase):
    def render(self, width=80, encoding="utf-8", no_color=False):
        output = TTYBuffer(encoding)
        environment = {"TERM": "xterm-256color"}
        if no_color:
            environment["NO_COLOR"] = ""
        with (
            patch.dict(os.environ, environment, clear=True),
            patch(
                "vigil_fuse.terminal.shutil.get_terminal_size",
                return_value=os.terminal_size((width, 24)),
            ),
            redirect_stdout(TTYBuffer()),
            redirect_stderr(output),
        ):
            show_banner()
        return output.getvalue()

    def render_welcome(self, width=80, encoding="utf-8", no_color=False):
        output = TTYBuffer(encoding)
        environment = {"TERM": "xterm-256color"}
        if no_color:
            environment["NO_COLOR"] = ""
        with (
            patch.dict(os.environ, environment, clear=True),
            patch(
                "vigil_fuse.terminal.shutil.get_terminal_size",
                return_value=os.terminal_size((width, 24)),
            ),
            redirect_stdout(TTYBuffer()),
            redirect_stderr(output),
        ):
            show_first_run_welcome()
        return output.getvalue()

    def test_read_command_uses_shell_prompt(self):
        with patch("builtins.input", return_value="/scan") as prompt:
            self.assertEqual("/scan", read_command())
        prompt.assert_called_once_with("fuse > ")

    def test_unicode_color_identity(self):
        banner = self.render()
        plain = re.sub(r"\x1b\[[0-9;]*m", "", banner)
        self.assertIn("███████", plain)
        self.assertIn(PRODUCT_FULL_NAME, plain)
        self.assertIn(ORGANIZATION, plain)
        self.assertIn(f"v{get_version()}", plain)
        self.assertIn(TAGLINE, plain)
        self.assertIn(CLI_FOOTER_TEXT, plain)
        self.assertNotIn(REPORT_FOOTER_TEXT, plain)
        self.assertIn("\x1b[38;2;", banner)
        self.assertNotIn("\x1b[48;", banner)

    def test_banner_contents_are_centered(self):
        banner = self.render(width=80, no_color=True)
        for label in (PRODUCT_FULL_NAME, f"by {ORGANIZATION}", TAGLINE):
            line = next(line for line in banner.splitlines() if label in line)
            content = line[1:-1]
            self.assertLessEqual(
                abs(len(content) - len(content.lstrip()) - (len(content) - len(content.rstrip()))),
                1,
            )
        logo = next(line for line in banner.splitlines() if "███████" in line)
        self.assertGreater(len(logo) - len(logo.lstrip("│ ")), 10)

    def test_wide_terminal_keeps_the_banner_bounded(self):
        banner = self.render(width=120, no_color=True)

        self.assertIn("███████", banner)
        self.assertIn(PRODUCT_FULL_NAME, banner)
        self.assertLessEqual(max(map(len, banner.splitlines())), 70)

    def test_no_color_and_legacy_encoding(self):
        for encoding in ("utf-8", "cp1252", "ascii"):
            with self.subTest(encoding=encoding):
                banner = self.render(encoding=encoding, no_color=True)
                self.assertNotIn("\x1b[", banner)
                banner.encode(encoding)
        self.assertIn("FFFFFF", self.render(encoding="ascii", no_color=True))

    def test_narrow_identity_fits(self):
        banner = self.render(width=25, no_color=True)
        self.assertTrue(banner.startswith(f"{PRODUCT_NAME} by {ORGANIZATION}\n"))
        self.assertTrue(all(len(line) <= 25 for line in banner.splitlines()))

    def test_welcome_content_color_ascii_and_narrow_layout(self):
        welcome = self.render_welcome(no_color=True)
        plain = re.sub(r"\x1b\[[0-9;]*m", "", welcome)
        for phrase in (
            f"Thank you for getting {PRODUCT_NAME}",
            PRODUCT_FULL_NAME,
            "QUICK START",
            "/target",
            "/plan",
            "/scan",
            "/findings",
            "/help",
        ):
            self.assertIn(phrase, plain)
        self.assertNotIn("\x1b[", welcome)
        ascii_welcome = self.render_welcome(encoding="ascii", no_color=True)
        ascii_welcome.encode("ascii")
        narrow = self.render_welcome(width=25, no_color=True)
        self.assertTrue(all(len(line) <= 25 for line in narrow.splitlines()))
        self.assertIn("/target", narrow)
        self.assertIn("/findings", narrow)

    def test_welcome_is_silent_when_either_stream_is_redirected(self):
        for stdout, stderr in ((StringIO(), TTYBuffer()), (TTYBuffer(), StringIO())):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                show_first_run_welcome()
            self.assertEqual("", stderr.getvalue())

    def test_first_run_state_controls_only_interactive_launch(self):
        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "welcome.json"
            with patch("vigil_fuse.user_state.welcome_state_path", return_value=state_path):
                launches = []
                for _ in range(2):
                    stdout, stderr = TTYBuffer(), TTYBuffer()
                    with (
                        patch.dict(os.environ, {"TERM": "dumb"}, clear=True),
                        patch("sys.stdin", TTYBuffer()),
                        patch("builtins.input", return_value="/exit"),
                        redirect_stdout(stdout),
                        redirect_stderr(stderr),
                    ):
                        self.assertEqual(0, main([]))
                    launches.append((stdout.getvalue(), stderr.getvalue()))

            first = re.sub(r"\x1b\[[0-9;]*m", "", launches[0][1])
            second = re.sub(r"\x1b\[[0-9;]*m", "", launches[1][1])
            self.assertIn("███████", first)
            self.assertIn(f"Thank you for getting {PRODUCT_NAME}", first)
            self.assertIn("Current target:", launches[0][0])
            self.assertIn("███████", second)
            self.assertNotIn(f"Thank you for getting {PRODUCT_NAME}", second)
            self.assertTrue(state_path.exists())

    def test_ci_tty_does_not_start_first_run_onboarding(self):
        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "welcome.json"
            for marker in ("CI", "GITHUB_ACTIONS"):
                with self.subTest(marker=marker):
                    stdout, stderr = TTYBuffer(), TTYBuffer()
                    with (
                        patch("vigil_fuse.user_state.welcome_state_path", return_value=state_path),
                        patch.dict(os.environ, {marker: "true", "TERM": "dumb"}, clear=True),
                        patch("sys.stdin", TTYBuffer()),
                        patch("builtins.input", return_value="/exit"),
                        redirect_stdout(stdout),
                        redirect_stderr(stderr),
                    ):
                        self.assertEqual(0, main([]))
                    self.assertNotIn(f"Thank you for getting {PRODUCT_NAME}", stderr.getvalue())
            self.assertFalse(state_path.exists())

    def test_replay_command_renders_and_returns_without_starting_shell(self):
        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "welcome.json"
            with patch("vigil_fuse.user_state.welcome_state_path", return_value=state_path):
                state_path.write_text('{"version":1,"welcome_seen":true}\n')
                stdout, stderr = TTYBuffer(), TTYBuffer()
                with (
                    patch("sys.stdin", TTYBuffer()),
                    patch("vigil_fuse.cli._interactive_shell", side_effect=AssertionError),
                    patch("vigil_fuse.cli.scan") as scan,
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    self.assertEqual(0, main(["welcome"]))
                self.assertTrue(user_state.welcome_seen())
                scan.assert_not_called()
        plain = re.sub(r"\x1b\[[0-9;]*m", "", stderr.getvalue())
        self.assertIn("███████", plain)
        self.assertIn(f"Thank you for getting {PRODUCT_NAME}", plain)

        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as redirected:
            self.assertEqual(0, main(["welcome"]))
        self.assertEqual("", redirected.getvalue())

    def test_help_version_doctor_and_non_tty_do_not_show_welcome(self):
        for argv in (["--help"], ["--version"]):
            stdout, stderr = TTYBuffer(), TTYBuffer()
            with (
                patch("sys.stdin", TTYBuffer()),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
                self.assertRaises(SystemExit),
            ):
                main(list(argv))
            self.assertNotIn(f"Thank you for getting {PRODUCT_NAME}", stderr.getvalue())

        stdout, stderr = TTYBuffer(), TTYBuffer()
        with (
            redirect_stdout(stdout),
            redirect_stderr(stderr),
            patch("vigil_fuse.cli._doctor", return_value=0),
        ):
            self.assertEqual(0, main(["doctor"]))
        self.assertNotIn(f"Thank you for getting {PRODUCT_NAME}", stderr.getvalue())

        stdout, stderr = StringIO(), StringIO()
        with patch("sys.stdin", StringIO()), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(0, main([]))
        self.assertNotIn(
            f"Thank you for getting {PRODUCT_NAME}", stdout.getvalue() + stderr.getvalue()
        )

    def test_redirected_either_stream_is_silent(self):
        for stdout, stderr in ((StringIO(), TTYBuffer()), (TTYBuffer(), StringIO())):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                show_banner()
            self.assertEqual("", stderr.getvalue())

    def test_explicit_structured_commands_have_no_decoration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            (root / "main.c").write_text("int main(void) { return 0; }\n")
            for format_name in ("json", "sarif"):
                out, err = TTYBuffer(), TTYBuffer()
                with (
                    patch.dict(os.environ, {"TERM": "xterm-256color"}),
                    redirect_stdout(out),
                    redirect_stderr(err),
                ):
                    code = main(["scan", str(root), "--format", format_name])
                self.assertEqual(0, code)
                self.assertNotIn("\x1b[", out.getvalue() + err.getvalue())
                self.assertNotIn("████", out.getvalue() + err.getvalue())
                self.assertNotIn(
                    f"Thank you for getting {PRODUCT_NAME}", out.getvalue() + err.getvalue()
                )
                json.loads(out.getvalue())
                self.assertIn("running | Discovery and source inventory", err.getvalue())

    def test_untrusted_control_and_bidirectional_characters_are_visible_escapes(self):
        self.assertEqual(
            r"name\x1b[2J\t\r\u202efile", safe_terminal_text("name\x1b[2J\t\r\u202efile")
        )
