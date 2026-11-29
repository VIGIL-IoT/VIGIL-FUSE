import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vigil_fuse import user_state


class UserStateTests(unittest.TestCase):
    def test_state_path_uses_platform_conventions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch("vigil_fuse.user_state.sys.platform", "win32"),
                patch.dict("os.environ", {"LOCALAPPDATA": str(root)}, clear=True),
            ):
                self.assertEqual(
                    root / "vigil-fuse" / "welcome.json", user_state.welcome_state_path()
                )

            with (
                patch("vigil_fuse.user_state.sys.platform", "linux"),
                patch.dict("os.environ", {"XDG_STATE_HOME": str(root)}, clear=True),
            ):
                self.assertEqual(
                    root / "vigil-fuse" / "welcome.json", user_state.welcome_state_path()
                )

            with (
                patch("vigil_fuse.user_state.sys.platform", "darwin"),
                patch("pathlib.Path.home", return_value=root),
            ):
                self.assertEqual(
                    root / "Library" / "Application Support" / "vigil-fuse" / "welcome.json",
                    user_state.welcome_state_path(),
                )

    def test_marker_persists_only_the_welcome_flag(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vigil-fuse" / "welcome.json"
            with patch("vigil_fuse.user_state.welcome_state_path", return_value=path):
                self.assertFalse(user_state.welcome_seen())
                user_state.mark_welcome_seen()
                self.assertTrue(user_state.welcome_seen())
            self.assertEqual({"version": 1, "welcome_seen": True}, json.loads(path.read_text()))

    def test_malformed_oversized_and_unknown_state_are_unseen(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "welcome.json"
            for contents in ("not json", '{"version":99,"welcome_seen":true}', " " * 4097):
                with self.subTest(contents=contents[:16]):
                    path.write_text(contents)
                    with patch("vigil_fuse.user_state.welcome_state_path", return_value=path):
                        self.assertFalse(user_state.welcome_seen())

    def test_unreadable_or_unwritable_state_is_non_fatal(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "vigil-fuse" / "welcome.json"
            with (
                patch("vigil_fuse.user_state.welcome_state_path", return_value=path),
                patch.object(Path, "open", side_effect=PermissionError("denied")),
            ):
                self.assertFalse(user_state.welcome_seen())

            with (
                patch("vigil_fuse.user_state.welcome_state_path", return_value=path),
                patch(
                    "vigil_fuse.user_state.tempfile.NamedTemporaryFile",
                    side_effect=PermissionError("denied"),
                ),
            ):
                user_state.mark_welcome_seen()

    def test_unavailable_home_directory_is_non_fatal(self):
        with (
            patch("vigil_fuse.user_state.sys.platform", "linux"),
            patch.dict("os.environ", {}, clear=True),
            patch("pathlib.Path.home", side_effect=RuntimeError("home unavailable")),
        ):
            self.assertFalse(user_state.welcome_seen())
            user_state.mark_welcome_seen()


if __name__ == "__main__":
    unittest.main()
