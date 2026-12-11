#!/usr/bin/env python3
"""Generate the pinned optional SystemVerilog parser used by FUSE."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Mapping
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
GRAMMAR_DIR = ROOT / "grammars" / "antlr" / "systemverilog"
OUTPUT_DIR = ROOT / "src" / "vigil_fuse" / "parsers" / "antlr" / "systemverilog" / "generated"
ANTLR_VERSION = "4.13.2"
ANTLR_JAR_NAME = f"antlr-{ANTLR_VERSION}-complete.jar"
ANTLR_JAR_SHA256 = "eae2dfa119a64327444672aff63e9ec35a20180dc5b8090b7a6ab85125df4d76"
ANTLR_JAR_URL = f"https://www.antlr.org/download/{ANTLR_JAR_NAME}"
GRAMMAR_REVISION = "ed7602ed3793c0d64db51c3eec804d0803a0d87a"
GRAMMAR_BLOBS = {
    "SystemVerilogLexer.g4": "3223e5553b1b83c16b08504bd3dfa4bd9df5c7cb",
    "SystemVerilogParser.g4": "9e469e4ace5016e05edd27be7e22c5e923a16465",
}
GENERATED_NAMES = ("SystemVerilogLexer.py", "SystemVerilogParser.py")


def verify_generator_checksum(jar_path: Path, expected_sha256: str = ANTLR_JAR_SHA256) -> None:
    """Reject missing or modified generator binaries before execution."""
    if not jar_path.is_file():
        raise FileNotFoundError(f"ANTLR generator not found: {jar_path}")
    digest = hashlib.sha256(jar_path.read_bytes()).hexdigest()
    if digest != expected_sha256:
        raise ValueError(f"ANTLR generator SHA-256 mismatch: {digest}")


def verify_generator_version(output: str, expected_version: str = ANTLR_VERSION) -> None:
    """Require the generator's own version banner to match the pinned runtime."""
    match = re.search(r"ANTLR Parser Generator\s+Version\s+(\d+\.\d+\.\d+)", output)
    if match is None or match.group(1) != expected_version:
        actual = match.group(1) if match else "unknown"
        raise ValueError(
            f"ANTLR generator version mismatch: expected {expected_version}, got {actual}"
        )


def verify_pinned_grammar_files(grammar_dir: Path = GRAMMAR_DIR) -> None:
    """Verify each checked-in grammar against its pinned upstream Git blob."""
    for filename, expected_blob in GRAMMAR_BLOBS.items():
        path = grammar_dir / filename
        if not path.is_file():
            raise FileNotFoundError(f"Pinned ANTLR grammar is missing: {filename}")
        payload = path.read_bytes()
        header = b"blob " + str(len(payload)).encode("ascii") + b"\0"
        actual_blob = hashlib.sha1(header + payload).hexdigest()
        if actual_blob != expected_blob:
            raise ValueError(f"Pinned grammar Git blob mismatch for {filename}: {actual_blob}")


def sync_generated_outputs(
    output_dir: Path, generated: Mapping[str, bytes], *, check: bool
) -> tuple[str, ...]:
    """Write generated files, or report differences without writing in check mode."""
    for filename in generated:
        if Path(filename).name != filename or filename in {"", ".", ".."}:
            raise ValueError(f"Unsafe generated output name: {filename!r}")
    stale = tuple(
        sorted(
            filename
            for filename, contents in generated.items()
            if not (output_dir / filename).is_file()
            or (output_dir / filename).read_bytes() != contents
        )
    )
    if check or not stale:
        return stale
    output_dir.mkdir(parents=True, exist_ok=True)
    for filename in stale:
        destination = output_dir / filename
        temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
        try:
            temporary.write_bytes(generated[filename])
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)
    return ()


def _generator_cache() -> Path:
    return ROOT / "build" / "antlr-cache" / ANTLR_JAR_NAME


def _ensure_generator(explicit_jar: Path | None, *, allow_download: bool) -> Path:
    jar = explicit_jar or _generator_cache()
    if not jar.is_file() and allow_download:
        jar.parent.mkdir(parents=True, exist_ok=True)
        with urlopen(ANTLR_JAR_URL, timeout=30) as response:
            payload = response.read(20 * 1024 * 1024 + 1)
        if len(payload) > 20 * 1024 * 1024:
            raise ValueError("ANTLR generator download exceeds the 20 MiB limit")
        temporary = jar.with_name(f".{jar.name}.{os.getpid()}.download")
        try:
            temporary.write_bytes(payload)
            verify_generator_checksum(temporary)
            temporary.replace(jar)
        finally:
            temporary.unlink(missing_ok=True)
    verify_generator_checksum(jar)
    return jar


def _generator_banner(jar: Path, java: str) -> str:
    result = subprocess.run(
        [java, "-jar", str(jar)],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
        encoding="utf-8",
        errors="replace",
    )
    banner = result.stdout + result.stderr
    verify_generator_version(banner)
    return banner


def _render_generated(jar: Path, java: str) -> dict[str, bytes]:
    with tempfile.TemporaryDirectory(prefix="vigil-fuse-antlr-") as temporary:
        destination = Path(temporary)
        command = [
            java,
            "-jar",
            str(jar),
            "-Dlanguage=Python3",
            "-no-listener",
            "-no-visitor",
            "-Xexact-output-dir",
            "-o",
            str(destination),
            str(GRAMMAR_DIR / "SystemVerilogLexer.g4"),
            str(GRAMMAR_DIR / "SystemVerilogParser.g4"),
        ]
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[:2000]
            raise RuntimeError(f"ANTLR generation failed: {detail}")
        generated: dict[str, bytes] = {}
        for filename in GENERATED_NAMES:
            source_path = destination / filename
            if not source_path.is_file():
                raise RuntimeError(f"ANTLR did not generate {filename}")
            source = source_path.read_text(encoding="utf-8")
            source = _annotate_generated_source(source, filename)
            generated[filename] = source.encode("utf-8")
        return generated


def _annotate_generated_source(source: str, filename: str) -> str:
    grammar_name = filename.removesuffix(".py") + ".g4"
    grammar_source = (GRAMMAR_DIR / grammar_name).read_text(encoding="utf-8")
    license_start = grammar_source.find("/*")
    license_end = grammar_source.find("*/", license_start + 2)
    if license_start < 0 or license_end < 0:
        raise ValueError(f"Pinned grammar is missing its upstream license header: {grammar_name}")
    license_lines = grammar_source[license_start + 2 : license_end].strip().splitlines()
    python_license = "\n".join(
        f"# {line.rstrip()}" if line.strip() else "#" for line in license_lines
    )
    generated_from = re.compile(
        rf"(?m)^# Generated from .+ by ANTLR {re.escape(ANTLR_VERSION)}[ \t]*$"
    )
    source, replacements = generated_from.subn(
        f"# Generated from grammars/antlr/systemverilog/{grammar_name} by ANTLR {ANTLR_VERSION}",
        source,
    )
    if replacements != 1:
        raise ValueError(
            f"Expected one ANTLR generated-from marker in {filename}, found {replacements}"
        )
    source = "\n".join(line.rstrip(" \t") for line in source.splitlines())
    header = (
        f"{python_license}\n\n# FUSE generated parser artifact.\n"
        f"# Grammar source: antlr/grammars-v4@{GRAMMAR_REVISION}/verilog/systemverilog\n"
        f"# Generator: ANTLR {ANTLR_VERSION}; regenerate with scripts/generate_antlr_parsers.py\n"
    )
    return header + source.rstrip(" \t\n") + "\n"


def generate(*, check: bool = False, generator_jar: Path | None = None) -> int:
    verify_pinned_grammar_files()
    jar = _ensure_generator(generator_jar, allow_download=not check)
    java = shutil.which("java")
    if java is None:
        raise RuntimeError("Java 11 or newer is required only to regenerate the parser")
    _generator_banner(jar, java)
    generated = _render_generated(jar, java)
    stale = sync_generated_outputs(OUTPUT_DIR, generated, check=check)
    if stale:
        for filename in stale:
            print(f"stale generated output: {filename}", file=sys.stderr)
        return 1
    if check:
        print("ANTLR generated outputs are current")
    else:
        print(f"Generated {len(generated)} ANTLR parser files in {OUTPUT_DIR.relative_to(ROOT)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare generated files without downloading or writing anything",
    )
    parser.add_argument("--generator-jar", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        return generate(check=args.check, generator_jar=args.generator_jar)
    except (
        FileNotFoundError,
        OSError,
        RuntimeError,
        ValueError,
        subprocess.TimeoutExpired,
    ) as error:
        print(f"ANTLR generation error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
