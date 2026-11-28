"""Keep macOS test fixtures on the physical temporary-directory path."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile


def pytest_configure(config: object) -> None:
    if sys.platform == "darwin":
        canonical_temp_directory = Path(tempfile.gettempdir()).resolve()
        os.environ["TMPDIR"] = str(canonical_temp_directory)
        tempfile.tempdir = str(canonical_temp_directory)
