"""Validate that release tags map to the package's distribution filenames."""

from __future__ import annotations

import argparse
import re
from pathlib import Path


RELEASE_TAG = re.compile(r"v(?P<base>\d+\.\d+\.\d+)(?:-rc(?P<rc>[1-9]\d*))?\Z")


def package_version_from_tag(tag: str) -> str:
    """Convert supported Git release tags to their PEP 440 package version."""
    match = RELEASE_TAG.fullmatch(tag)
    if match is None:
        raise ValueError("release tag must be vX.Y.Z or vX.Y.Z-rcN")
    base = match.group("base")
    rc = match.group("rc")
    return f"{base}rc{rc}" if rc is not None else base


def verify_release_artifacts(tag: str, dist: Path) -> str:
    """Check that a distribution directory contains only the tagged wheel and sdist."""
    version = package_version_from_tag(tag)
    expected = {
        f"vigil_fuse-{version}-py3-none-any.whl",
        f"vigil_fuse-{version}.tar.gz",
    }
    actual = {path.name for path in dist.iterdir() if path.is_file()}
    if actual != expected:
        raise ValueError(f"unexpected release distributions: {sorted(actual)}")
    return version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    args = parser.parse_args()
    try:
        print(verify_release_artifacts(args.tag, args.dist))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
