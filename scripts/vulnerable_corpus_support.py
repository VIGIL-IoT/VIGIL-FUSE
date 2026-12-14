from __future__ import annotations

import hashlib
import io
import importlib.resources
import importlib.util
import json
import os
import re
import subprocess
import shutil
import tarfile
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MAX_SCHEMA_BYTES = 1 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024
MAX_FIXTURE_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
DEFAULT_CORPUS_BRANCH = "validation/vulnerable-corpus"


def _normalized_text_bytes(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _stable_text_sha256(data: bytes) -> str:
    return hashlib.sha256(_normalized_text_bytes(data)).hexdigest()


def _text_sha256_line_ending_variants(data: bytes) -> tuple[str, ...]:
    normalized = _normalized_text_bytes(data)
    crlf = normalized.replace(b"\n", b"\r\n")
    digests = {hashlib.sha256(normalized).hexdigest(), hashlib.sha256(crlf).hexdigest()}
    return tuple(sorted(digests))


ALLOWED_SCAN_FLAGS = {
    "--no-network",
    "--no-sbom",
    "--no-vulnerabilities",
    "--vulnerabilities",
    "--no-firmware",
    "--firmware",
    "--no-ghidra",
    "--no-git-history",
}
SCAN_PATH_OPTIONS = {
    "--build-dir": "directory",
    "--platformio-config": "file",
    "--compile-commands": "file",
    "--hardware-bom": "file",
    "--hardware-netlist": "file",
    "--vex": "file",
    "--provenance": "file",
    "--zephyr-hardening-report": "file",
}
SCAN_VALUE_OPTIONS = {
    "--disable-rule",
    "--rtl-parser",
    "--platformio-env",
    "--product-purl",
    *SCAN_PATH_OPTIONS,
}
FRONTIER_VALUE_OPTIONS = {
    "physical-reachability": {
        "--dts",
        "--netlist",
        "--finding",
        "--resource",
        "--node",
        "--compatible",
        "--mmio",
        "--component",
        "--pin",
        "--mapping-evidence",
    },
    "flight-bus": {"--source", "--policy"},
    "seu": {"--source"},
    "digital-twin": {"--svd", "--peripheral", "--hardware-bom", "--format"},
}


@dataclass(frozen=True)
class CorpusSnapshot:
    root: Path
    commit: str | None
    dirty: bool | None
    dirty_paths: tuple[str, ...]


def _git(root: Path, *args: str, timeout: int = 120) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return completed.stdout.strip()


def _validate_branch_name(branch: str) -> str:
    if (
        not re.fullmatch(r"[A-Za-z0-9._/-]{1,160}", branch)
        or branch.startswith("-")
        or ".." in branch
        or "//" in branch
    ):
        raise ValueError(f"Invalid corpus branch name: {branch!r}")
    return branch


def _snapshot_metadata(root: Path) -> tuple[str | None, bool | None, tuple[str, ...]]:
    try:
        commit = _git(root, "rev-parse", "HEAD")
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None, None, ()
    try:
        status = _git(root, "status", "--porcelain", "--untracked-files=all")
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return commit, None, ()
    paths = tuple(line[3:].strip() for line in status.splitlines() if len(line) >= 4)
    return commit, not paths, paths


def _extract_archive(data: bytes, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=False)
    total_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            relative = PurePosixPath(member.name)
            if (
                relative.is_absolute()
                or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
                or "\\" in member.name
                or ":" in member.name
            ):
                raise ValueError(f"Unsafe path in corpus archive: {member.name!r}")
            if not (member.isdir() or member.isfile()):
                raise ValueError(f"Unsupported file type in corpus archive: {member.name!r}")
            target = destination.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if member.size < 0 or member.size > MAX_FILE_BYTES:
                raise ValueError(f"Corpus archive file exceeds size limit: {member.name!r}")
            total_bytes += member.size
            if total_bytes > MAX_FIXTURE_BYTES + MAX_MANIFEST_BYTES:
                raise ValueError("Corpus archive exceeds the unpacked size limit")
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError(f"Could not read corpus archive file: {member.name!r}")
            with source, target.open("xb") as output:
                output.write(source.read(member.size + 1))


def _archive_from_git(repository_root: Path, ref: str) -> bytes:
    process = subprocess.Popen(
        ["git", "-C", str(repository_root), "archive", "--format=tar", ref],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout is not None
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = process.stdout.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                process.kill()
                raise ValueError("Corpus Git archive exceeds the 64 MiB limit")
            chunks.append(chunk)
        stderr = process.stderr.read() if process.stderr is not None else b""
        return_code = process.wait(timeout=120)
    except BaseException:
        process.kill()
        process.wait()
        raise
    if return_code != 0:
        raise RuntimeError(f"git archive failed: {stderr.decode('utf-8', 'replace')[-2000:]}")
    return b"".join(chunks)


@contextmanager
def open_corpus_snapshot(
    corpus_path: Path | None,
    *,
    branch: str = DEFAULT_CORPUS_BRANCH,
    repository_root: Path = REPOSITORY_ROOT,
) -> Iterator[CorpusSnapshot]:
    if corpus_path is not None:
        root = corpus_path.resolve(strict=True)
        if not root.is_dir():
            raise ValueError(f"Corpus path is not a directory: {root}")
        commit, clean, dirty_paths = _snapshot_metadata(root)
        yield CorpusSnapshot(root, commit, clean, dirty_paths)
        return

    branch = _validate_branch_name(branch)
    ref = f"refs/remotes/origin/{branch}"
    fetch_ref = f"+refs/heads/{branch}:{ref}"
    subprocess.run(
        [
            "git",
            "-C",
            str(repository_root),
            "fetch",
            "--quiet",
            "--depth=1",
            "--no-tags",
            "origin",
            fetch_ref,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=180,
    )
    commit = _git(repository_root, "rev-parse", ref)
    archive = _archive_from_git(repository_root, commit)
    with tempfile.TemporaryDirectory(prefix="vigil-fuse-corpus-") as temporary:
        root = Path(temporary) / "corpus"
        _extract_archive(archive, root)
        yield CorpusSnapshot(root, commit, True, ())


def _json_file(path: Path, *, maximum: int) -> tuple[dict[str, Any], bytes]:
    data = path.read_bytes()
    if len(data) > maximum:
        raise ValueError(f"JSON input exceeds the {maximum}-byte limit: {path.name}")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError(f"JSON root must be an object: {path.name}")
    return value, data


def _local_schema_references(value: Any) -> None:
    if isinstance(value, dict):
        reference = value.get("$ref")
        if reference is not None and (
            not isinstance(reference, str) or not reference.startswith("#")
        ):
            raise ValueError("Corpus manifest schema may only use local JSON references")
        for child in value.values():
            _local_schema_references(child)
    elif isinstance(value, list):
        for child in value:
            _local_schema_references(child)


def _relative_file(root: Path, value: str, *, allow_dot: bool = False) -> Path:
    if allow_dot and value == ".":
        return root
    relative = PurePosixPath(value)
    if (
        not isinstance(value, str)
        or not value
        or relative.is_absolute()
        or any(part in {"", ".", ".."} for part in relative.parts)
        or "\\" in value
        or ":" in value
    ):
        raise ValueError(f"Unsafe corpus-relative path: {value!r}")
    target = root.joinpath(*relative.parts)
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Corpus paths may not contain symlinks: {value}")
    resolved_root = root.resolve(strict=True)
    resolved_target = target.resolve(strict=True)
    if not resolved_target.is_relative_to(resolved_root):
        raise ValueError(f"Corpus path escapes its root: {value}")
    return resolved_target


def _case_file_inventory(fixture_root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    total = 0
    for current_name, directory_names, file_names in os.walk(fixture_root, followlinks=False):
        current = Path(current_name)
        for name in list(directory_names):
            directory = current / name
            if directory.is_symlink():
                raise ValueError(f"Symlink in fixture directory: {directory}")
        for name in file_names:
            path = current / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Fixture must contain regular files only: {path}")
            relative = path.relative_to(fixture_root).as_posix()
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                raise ValueError(f"Fixture file exceeds the 256 KiB limit: {relative}")
            total += size
            if total > MAX_FIXTURE_BYTES:
                raise ValueError(f"Fixture exceeds the 5 MiB limit: {fixture_root}")
            files[relative] = path
    return files


def _validate_invocation(
    case: dict[str, Any],
    fixture_root: Path,
    rule_ids: set[str],
    *,
    scan_target: Path | None = None,
) -> None:
    invocation = case["invocation"]
    command = invocation["command"]
    arguments = invocation["args"]
    if not isinstance(arguments, list) or any(
        not isinstance(item, str) or not item for item in arguments
    ):
        raise ValueError(f"Invalid argument list in {case['case_id']}")
    if command == "scan":
        if invocation["profile"] not in {"generic", "esp-idf", "zephyr", "embedded-linux", "rtl"}:
            raise ValueError(f"Unsupported scan profile in {case['case_id']}")
        if "--no-network" not in arguments:
            raise ValueError(f"Scan case must explicitly disable network access: {case['case_id']}")
        value_options = SCAN_VALUE_OPTIONS | {"--format"}
        allowed_flags = ALLOWED_SCAN_FLAGS
    elif command in FRONTIER_VALUE_OPTIONS:
        if invocation["profile"] is not None:
            raise ValueError(f"Frontier command must not declare a scan profile: {case['case_id']}")
        value_options = FRONTIER_VALUE_OPTIONS[command]
        allowed_flags = set()
    else:
        raise ValueError(f"Unsupported corpus command in {case['case_id']}: {command}")

    index = 0
    seen: dict[str, list[str]] = {}
    while index < len(arguments):
        option = arguments[index]
        if option in allowed_flags:
            seen.setdefault(option, []).append("")
            index += 1
            continue
        if option not in value_options or index + 1 >= len(arguments):
            raise ValueError(f"Unsafe or unsupported option {option!r} in {case['case_id']}")
        value = arguments[index + 1]
        if not value or value.startswith("--"):
            raise ValueError(f"Missing or malformed value for {option} in {case['case_id']}")
        if len(value) > 512 or any(ord(character) < 32 for character in value):
            raise ValueError(f"Overlong or control-bearing value for {option} in {case['case_id']}")
        seen.setdefault(option, []).append(value)
        if option == "--format" and value != "json":
            raise ValueError(f"Corpus command must use JSON output: {case['case_id']}")
        if option == "--disable-rule" and value not in rule_ids:
            raise ValueError(f"Unknown disabled rule {value!r} in {case['case_id']}")
        if option == "--product-purl" and not re.fullmatch(
            r"pkg:[A-Za-z0-9.+-]+/[A-Za-z0-9._+@/-]{1,400}", value
        ):
            raise ValueError(f"Invalid product package URL in {case['case_id']}")
        if option == "--rtl-parser" and value not in {"native", "antlr", "auto"}:
            raise ValueError(f"Unsupported RTL parser in {case['case_id']}")
        if option in {"--platformio-env"} and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
            raise ValueError(f"Invalid selected environment in {case['case_id']}")
        if option in SCAN_PATH_OPTIONS:
            if option == "--provenance":
                target = scan_target
                if target is None:
                    target = _relative_file(fixture_root, case["target"], allow_dot=True)
                base = target.parent if target.is_file() else target
                relative = base.joinpath(*PurePosixPath(value).parts).relative_to(
                    fixture_root.resolve()
                )
                path = _relative_file(fixture_root, relative.as_posix())
            else:
                path = _relative_file(fixture_root, value)
            kind = SCAN_PATH_OPTIONS[option]
            if kind == "file" and not path.is_file() or kind == "directory" and not path.is_dir():
                raise ValueError(f"Invalid path for {option} in {case['case_id']}")
        elif option in {"--dts", "--netlist", "--policy", "--svd", "--hardware-bom"}:
            if not _relative_file(fixture_root, value).is_file():
                raise ValueError(f"Missing input for {option} in {case['case_id']}")
        elif option == "--source":
            source_value = value.partition("=")[2] if command == "flight-bus" else value
            if command == "flight-bus":
                app_name, separator, source_value = value.partition("=")
                if not separator or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", app_name):
                    raise ValueError(f"Malformed flight source assignment in {case['case_id']}")
            if not _relative_file(fixture_root, source_value).is_file():
                raise ValueError(f"Missing source input in {case['case_id']}")
        elif option == "--hardware-netlist":
            if not _relative_file(fixture_root, value).is_file():
                raise ValueError(f"Missing hardware netlist in {case['case_id']}")
        elif option == "--mmio" and not re.fullmatch(r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)", value):
            raise ValueError(f"Malformed MMIO address in {case['case_id']}")
        index += 2

    if command == "scan":
        if "--firmware" in seen and "--no-firmware" in seen:
            raise ValueError(f"Conflicting firmware options in {case['case_id']}")
        if "--vulnerabilities" in seen and "--no-vulnerabilities" in seen:
            raise ValueError(f"Conflicting vulnerability options in {case['case_id']}")
        if "--format" in seen and seen["--format"] != ["json"]:
            raise ValueError(f"Scan case must use JSON output: {case['case_id']}")
    else:
        required = {
            "physical-reachability": {
                "--dts",
                "--netlist",
                "--finding",
                "--resource",
                "--component",
                "--pin",
                "--mapping-evidence",
            },
            "flight-bus": {"--source"},
            "seu": {"--source"},
            "digital-twin": {"--svd"},
        }[command]
        if not required.issubset(seen):
            raise ValueError(
                f"Missing required {command} arguments in {case['case_id']}: "
                f"{sorted(required - set(seen))}"
            )
        if "--format" in FRONTIER_VALUE_OPTIONS[command] and seen.get("--format") != ["json"]:
            raise ValueError(f"Frontier case must explicitly request JSON: {case['case_id']}")


def load_corpus(root: Path) -> tuple[dict[str, Any], str]:
    schema_path = root / "schemas" / "corpus-manifest-1.0.schema.json"
    manifest_path = root / "CORPUS_MANIFEST.json"
    schema, schema_bytes = _json_file(schema_path, maximum=MAX_SCHEMA_BYTES)
    manifest, manifest_bytes = _json_file(manifest_path, maximum=MAX_MANIFEST_BYTES)
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ValueError("Corpus schema must use JSON Schema Draft 2020-12")
    _local_schema_references(schema)
    try:
        import jsonschema
    except ImportError as error:
        raise RuntimeError(
            "Install the FUSE test extra to validate the corpus JSON Schema"
        ) from error
    jsonschema.Draft202012Validator.check_schema(schema)
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(manifest),
        key=lambda item: (list(item.absolute_path), item.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "manifest"
        raise ValueError(f"Invalid corpus manifest at {location}: {first.message}")

    origin = manifest["origin"]
    if origin["native_rule_count"] != len(manifest["native_rules"]):
        raise ValueError("Origin native rule count does not match the manifest")
    if origin["capability_count"] != len(manifest["capabilities"]):
        raise ValueError("Origin capability count does not match the manifest")
    if len({item["rule_id"] for item in manifest["native_rules"]}) != len(manifest["native_rules"]):
        raise ValueError("Duplicate native rule ID in corpus manifest")
    if len({item["capability_id"] for item in manifest["capabilities"]}) != len(
        manifest["capabilities"]
    ):
        raise ValueError("Duplicate capability ID in corpus manifest")

    rules = {item["rule_id"] for item in manifest["native_rules"]}
    case_ids: set[str] = set()
    for case in manifest["cases"]:
        if case["case_id"] in case_ids:
            raise ValueError(f"Duplicate corpus case ID: {case['case_id']}")
        case_ids.add(case["case_id"])
        fixture_root = _relative_file(root, case["fixture"])
        if not fixture_root.is_dir():
            raise ValueError(f"Case fixture is not a directory: {case['case_id']}")
        files = _case_file_inventory(fixture_root)
        expected_files: dict[str, str] = {}
        for item in case["fixture_files"]:
            path = item["path"]
            if path in expected_files:
                raise ValueError(f"Duplicate fixture file entry in {case['case_id']}: {path}")
            expected_files[path] = item["sha256"]
        if set(files) != set(expected_files):
            raise ValueError(f"Fixture file inventory differs in {case['case_id']}")
        for relative, path in files.items():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != expected_files[relative]:
                raise ValueError(f"Fixture SHA-256 mismatch in {case['case_id']}: {relative}")
        target = _relative_file(fixture_root, case["target"], allow_dot=True)
        if not target.is_file() and not target.is_dir():
            raise ValueError(f"Missing target path in {case['case_id']}")
        _validate_invocation(case, fixture_root, rules, scan_target=target)

    known_capabilities = {item["capability_id"] for item in manifest["capabilities"]}
    capabilities = {item["capability_id"]: item for item in manifest["capabilities"]}
    for case in manifest["cases"]:
        case_id = case["case_id"]
        for capability_id in {case["capability"], case["expected"]["capability_id"]}:
            if capability_id not in known_capabilities:
                raise ValueError(f"Unknown capability in {case_id}: {capability_id}")
            if case_id not in capabilities[capability_id]["case_ids"]:
                raise ValueError(f"Capability {capability_id} does not reference case {case_id}")
        expected = case["expected"]
        for variant in expected.get("variants", []):
            for tool, state in variant["when_tools"].items():
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", tool) or state not in {
                    "available",
                    "unavailable",
                }:
                    raise ValueError(f"Invalid optional-tool condition in {case_id}")
            if not set(variant["overrides"]).issubset(
                {
                    "exit_code",
                    "capability_status",
                    "analyzer_statuses",
                    "report_fields",
                    "artifacts_present",
                }
            ):
                raise ValueError(f"Unsafe optional-tool expectation override in {case_id}")

    manifest_digest = _stable_text_sha256(manifest_bytes)
    if not schema_bytes:
        raise ValueError("Corpus schema is empty")
    return manifest, manifest_digest


def optional_tool_availability(tool: str) -> str:
    if tool.startswith("python:"):
        module = tool.partition(":")[2]
        if not re.fullmatch(r"[A-Za-z0-9_.]{1,64}", module):
            raise ValueError(f"Invalid optional Python module name: {tool}")
        try:
            return "available" if importlib.util.find_spec(module) is not None else "unavailable"
        except (ImportError, ModuleNotFoundError, ValueError):
            return "unavailable"
    return "available" if shutil.which(tool) else "unavailable"


def current_inventory(*, prefer_installed: bool = False) -> dict[str, Any]:
    import sys

    source = str(REPOSITORY_ROOT / "src")
    if not prefer_installed and source not in sys.path:
        sys.path.insert(0, source)

    from vigil_fuse.analyzer_sandbox import SUPPORTED_ANALYZERS
    from vigil_fuse.producer_federation import CAPABILITIES as PRODUCER_CAPABILITIES
    from vigil_fuse.rules.registry import RULES
    from vigil_fuse.support import support_matrix

    if prefer_installed:
        matrix_bytes = (
            importlib.resources.files("vigil_fuse").joinpath("support-matrix.json").read_bytes()
        )
    else:
        matrix_path = REPOSITORY_ROOT / "src" / "vigil_fuse" / "support-matrix.json"
        matrix_bytes = matrix_path.read_bytes()
    matrix = support_matrix()
    capabilities: dict[str, dict[str, Any]] = {}
    for row in matrix["capabilities"]:
        capabilities[row["id"]] = {
            "support_label": row["label"],
            "execution_classes": sorted(row["execution_classes"]),
        }
    rules = {rule.id: {"rule_version": rule.version, "category": rule.category} for rule in RULES}
    matrix_hashes = _text_sha256_line_ending_variants(matrix_bytes)
    return {
        "rules": rules,
        "capabilities": capabilities,
        "external_analyzers": sorted(SUPPORTED_ANALYZERS),
        "producer_capabilities": sorted(PRODUCER_CAPABILITIES),
        "support_matrix_sha256": _stable_text_sha256(matrix_bytes),
        "support_matrix_sha256_variants": matrix_hashes,
    }


def compare_inventory(manifest: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    declared_rules = {item["rule_id"]: item for item in manifest["native_rules"]}
    declared_capabilities = {item["capability_id"]: item for item in manifest["capabilities"]}
    origin = manifest["origin"]
    update: list[str] = []
    review: list[str] = []

    current_rules = inventory["rules"]
    for rule_id in sorted(set(current_rules) - set(declared_rules)):
        update.append(f"CORPUS UPDATE REQUIRED: new native rule {rule_id}")
    for rule_id in sorted(set(declared_rules) - set(current_rules)):
        review.append(f"ORPHANED CORPUS RULE: {rule_id} is absent from the current registry")
    for rule_id in sorted(set(current_rules) & set(declared_rules)):
        recorded = declared_rules[rule_id]
        live = current_rules[rule_id]
        if recorded["rule_version"] != live["rule_version"]:
            if recorded["reviewed_against_rule_version"] != live["rule_version"]:
                review.append(
                    f"CORPUS REVIEW REQUIRED: {rule_id} is {live['rule_version']}, "
                    f"manifest reviewed {recorded['reviewed_against_rule_version']}"
                )
        if recorded["category"] != live["category"]:
            review.append(f"CORPUS REVIEW REQUIRED: category changed for {rule_id}")

    current_capabilities = inventory["capabilities"]
    for capability_id in sorted(set(current_capabilities) - set(declared_capabilities)):
        update.append(f"CORPUS UPDATE REQUIRED: new scanner capability {capability_id}")
    for capability_id in sorted(set(declared_capabilities) - set(current_capabilities)):
        review.append(
            f"ORPHANED CORPUS CAPABILITY: {capability_id} is absent from support-matrix.json"
        )
    for capability_id in sorted(set(current_capabilities) & set(declared_capabilities)):
        recorded = declared_capabilities[capability_id]
        live = current_capabilities[capability_id]
        if recorded["support_label"] != live["support_label"]:
            review.append(f"CORPUS REVIEW REQUIRED: support label changed for {capability_id}")
        if sorted(recorded["execution_classes"]) != live["execution_classes"]:
            review.append(f"CORPUS REVIEW REQUIRED: execution classes changed for {capability_id}")

    declared_analyzers = set(origin["external_analyzers"])
    live_analyzers = set(inventory["external_analyzers"])
    for analyzer in sorted(live_analyzers - declared_analyzers):
        update.append(f"CORPUS UPDATE REQUIRED: new optional analyzer {analyzer}")
    for analyzer in sorted(declared_analyzers - live_analyzers):
        review.append(f"ORPHANED CORPUS ANALYZER: {analyzer} is no longer registered")

    declared_producers = set(origin["producer_capabilities"])
    live_producers = set(inventory["producer_capabilities"])
    for capability_id in sorted(live_producers - declared_producers):
        update.append(f"CORPUS UPDATE REQUIRED: new producer capability {capability_id}")
    for capability_id in sorted(declared_producers - live_producers):
        review.append(f"ORPHANED PRODUCER CAPABILITY: {capability_id} is no longer registered")

    recorded_support_hash = origin["support_matrix_sha256"]
    current_support_hashes = set(
        inventory.get("support_matrix_sha256_variants", (inventory["support_matrix_sha256"],))
    )
    if recorded_support_hash not in current_support_hashes:
        review.append(
            "CORPUS REVIEW REQUIRED: support-matrix.json changed since the recorded snapshot"
        )

    status = (
        "CORPUS_UPDATE_REQUIRED"
        if update
        else "CORPUS_REVIEW_REQUIRED"
        if review
        else "CORPUS_CURRENT"
    )
    return {
        "status": status,
        "rules_discovered": len(current_rules),
        "rules_represented": len(set(current_rules) & set(declared_rules)),
        "capabilities_discovered": len(current_capabilities),
        "capabilities_dispositioned": len(set(current_capabilities) & set(declared_capabilities)),
        "external_analyzers_discovered": len(live_analyzers),
        "producer_capabilities_discovered": len(live_producers),
        "updates": update,
        "reviews": review,
    }
