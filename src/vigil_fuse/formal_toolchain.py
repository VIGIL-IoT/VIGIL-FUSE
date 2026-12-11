"""Validated child-process environment for configured YosysHQ formal tools."""

from __future__ import annotations

import os
from pathlib import Path

from .analyzer_runtime import resolve_host_executable


def formal_tool_environment(
    executables: tuple[str, ...], *, toolchain_root: Path | None, target: Path | None
) -> dict[str, str]:
    """Build a restricted child PATH without resolving tools from the target tree."""
    paths = [str(Path(executable).resolve().parent) for executable in executables]
    root: Path | None = None
    lib_dir: Path | None = None
    if toolchain_root is not None:
        root = toolchain_root.expanduser().resolve(strict=True)
        bin_dir = (root / "bin").resolve(strict=True)
        lib_dir = (root / "lib").resolve(strict=True)
        if not bin_dir.is_dir() or not lib_dir.is_dir():
            raise ValueError("Formal toolchain root must contain bin and lib directories")
        trusted_roots = [Path.cwd().resolve()]
        if target is not None:
            resolved_target = target.expanduser().resolve()
            trusted_roots.append(
                resolved_target.parent if resolved_target.is_file() else resolved_target
            )
        if any(
            _path_is_within(path, untrusted_root)
            for path in (root, bin_dir, lib_dir)
            for untrusted_root in trusted_roots
        ):
            raise ValueError("Formal toolchain paths must be outside the current and target trees")
        paths[:0] = [str(bin_dir), str(lib_dir)]
    system_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if system_root and (Path(system_root) / "System32").is_dir():
        paths.append(str(Path(system_root) / "System32"))
    path_value = os.pathsep.join(dict.fromkeys(paths))
    overrides = {"PATH": path_value}
    if root is not None:
        assert lib_dir is not None
        overrides["YOSYSHQ_ROOT"] = str(root)
        python_path = lib_dir / ("python3.exe" if os.name == "nt" else "python3")
        if python_path.is_file():
            resolved_python = resolve_host_executable(str(python_path), target=target)
            if resolved_python is None:
                raise ValueError("Formal toolchain Python path is unsafe")
            overrides["PYTHON_EXECUTABLE"] = resolved_python
    return overrides


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve(strict=True).relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        return False
    return True
