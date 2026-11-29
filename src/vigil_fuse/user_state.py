"""Small per-user state for non-sensitive FUSE onboarding preferences."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile

_WELCOME_STATE_VERSION = 1
_MAX_STATE_BYTES = 4096


def welcome_state_path() -> Path:
    """Return the platform-standard per-user FUSE state file."""
    if sys.platform == "win32":
        configured_root = os.environ.get("LOCALAPPDATA")
        root = Path(configured_root) if configured_root else Path.home() / "AppData" / "Local"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        configured_root = os.environ.get("XDG_STATE_HOME")
        candidate = Path(configured_root).expanduser() if configured_root else None
        root = (
            candidate
            if candidate is not None and candidate.is_absolute()
            else Path.home() / ".local" / "state"
        )
    return root / "vigil-fuse" / "welcome.json"


def welcome_seen() -> bool:
    """Read the welcome marker, treating all invalid or unavailable state as unseen."""
    try:
        with welcome_state_path().open("rb") as state_file:
            raw = state_file.read(_MAX_STATE_BYTES + 1)
        if len(raw) > _MAX_STATE_BYTES:
            return False
        state = json.loads(raw)
    except (OSError, RuntimeError, UnicodeError, ValueError):
        return False
    return (
        isinstance(state, dict)
        and state.get("version") == _WELCOME_STATE_VERSION
        and state.get("welcome_seen") is True
    )


def mark_welcome_seen() -> None:
    """Persist only the versioned welcome marker; storage errors are non-fatal."""
    temporary_path: Path | None = None
    try:
        path = welcome_state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".welcome-",
            suffix=".tmp",
            delete=False,
        ) as state_file:
            temporary_path = Path(state_file.name)
            json.dump(
                {"version": _WELCOME_STATE_VERSION, "welcome_seen": True},
                state_file,
                separators=(",", ":"),
            )
            state_file.write("\n")
        os.replace(temporary_path, path)
    except (OSError, RuntimeError, ValueError):
        return
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
