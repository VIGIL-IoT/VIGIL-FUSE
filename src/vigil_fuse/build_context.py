from __future__ import annotations

import configparser
import glob
import hashlib
import json
import os
import shlex
from pathlib import Path
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Literal

from .model import (
    CompilationDatabaseInventory,
    CompilationDatabaseSource,
    PlatformIOConfigArtifact,
    PlatformIOEnvironment,
    PlatformIOInventory,
)
from .path_safety import assert_no_path_aliases, resolve_inside_directory
from .text_safety import contains_unsafe_report_control, safe_report_text

MAX_PLATFORMIO_BYTES = 2 * 1024 * 1024
MAX_PLATFORMIO_CONFIG_FILES = 512
MAX_PLATFORMIO_CONFIG_DEPTH = 8
MAX_PLATFORMIO_INHERITANCE_DEPTH = 32
MAX_PLATFORMIO_TOTAL_BYTES = 10 * 1024 * 1024
MAX_COMPILATION_DATABASE_BYTES = 20 * 1024 * 1024
MAX_COMPILATION_DATABASE_ENTRIES = 100_000
MAX_COMPILATION_DATABASE_JSON_STRUCTURAL_TOKENS = 2_000_000
MAX_COMPILATION_DATABASE_JSON_NESTING = 128
MAX_COMPILATION_DATABASE_SOURCES = 10_000
MAX_COMPILATION_DATABASE_PATH_LENGTH = 32_768
MAX_COMPILATION_DATABASE_COMMAND_LENGTH = 64 * 1024
MAX_COMPILATION_DATABASE_ARGUMENTS = 4_096
MAX_COMPILATION_DATABASE_ARGUMENT_LENGTH = 8_192


def _lexical_absolute_path(path: str | Path) -> str:
    """Make a path absolute without resolving case or short-name aliases on Windows."""
    supplied = os.fspath(path)
    if os.name != "nt":
        return os.path.abspath(supplied)

    drive, tail = os.path.splitdrive(supplied)
    if not drive:
        supplied = os.path.join(os.getcwd(), supplied)
    elif not tail.startswith(("\\", "/")):
        current_directory = os.getcwd()
        current_drive, _ = os.path.splitdrive(current_directory)
        if drive.casefold() == current_drive.casefold():
            supplied = os.path.join(current_directory, tail)
        else:
            return os.path.abspath(supplied)
    return os.path.normpath(supplied)


def _has_possible_windows_short_name_alias_shape(value: str) -> bool:
    normalized_value = value.rstrip(". ")
    if "~" not in normalized_value:
        return False
    last_dot = normalized_value.rfind(".")
    stem = normalized_value[:last_dot] if last_dot > 0 else normalized_value
    prefix, separator, suffix_number = stem.partition("~")
    normalized_prefix = "".join(character for character in prefix if character.isalnum())
    return bool(separator) and suffix_number.isdecimal() and 1 <= len(normalized_prefix) <= 6


def _is_possible_windows_short_name_alias(alias: str, long_name: str) -> bool:
    if not _has_possible_windows_short_name_alias_shape(alias):
        return False
    if alias != alias.rstrip(". "):
        return True
    alias_path = PureWindowsPath(alias)
    long_path = PureWindowsPath(long_name)
    prefix, separator, suffix_number = alias_path.stem.partition("~")
    normalized_prefix = "".join(character for character in prefix if character.isalnum())
    normalized_long_stem = "".join(character for character in long_path.stem if character.isalnum())
    if (
        not separator
        or not suffix_number.isdecimal()
        or not 1 <= len(normalized_prefix) <= 6
        or not normalized_long_stem
        or not normalized_long_stem.casefold().startswith(normalized_prefix.casefold())
    ):
        return False
    alias_suffix = alias_path.suffix.lstrip(".")
    long_suffix = long_path.suffix.lstrip(".")
    return not alias_suffix or long_suffix.casefold().startswith(alias_suffix.casefold())


def _has_possible_windows_short_name_root_alias(
    root_parts: tuple[str, ...], source_parts: tuple[str, ...]
) -> bool:
    if len(source_parts) < len(root_parts):
        return False
    found_alias = False
    for root_part, source_part in zip(root_parts, source_parts):
        if root_part.casefold() == source_part.casefold():
            continue
        if _is_possible_windows_short_name_alias(root_part, source_part) or (
            _is_possible_windows_short_name_alias(source_part, root_part)
        ):
            found_alias = True
            continue
        return False
    return found_alias


def _has_possible_windows_short_name_relative_alias(
    root_parts: tuple[str, ...], source_parts: tuple[str, ...]
) -> bool:
    return any(
        _is_possible_windows_short_name_alias(part, part)
        for part in source_parts[len(root_parts) :]
        if _has_possible_windows_short_name_alias_shape(part)
    )


def _normalize_windows_path_namespace(value: str) -> tuple[str, bool]:
    """Normalize common extended paths; flag other device namespaces as ambiguous."""
    extended_unc_prefix = "\\\\?\\UNC\\"
    extended_prefix = "\\\\?\\"
    if value.casefold().startswith(extended_unc_prefix.casefold()):
        return "\\\\" + value[len(extended_unc_prefix) :], False
    if value.startswith(extended_prefix):
        remainder = value[len(extended_prefix) :]
        remainder_path = PureWindowsPath(remainder)
        if remainder_path.drive and remainder_path.is_absolute():
            return remainder, False
        return value, True
    if value.startswith("\\\\.\\") or value.startswith("\\??\\"):
        return value, True
    return value, False


def _has_windows_trailing_dot_or_space_component(value: str | Path) -> bool:
    path = PureWindowsPath(value)
    return any(
        part not in {path.anchor, ".", ".."} and part.endswith((".", " ")) for part in path.parts
    )


def _select_project_file(root: Path, supplied: str | Path, option: str) -> tuple[Path, str]:
    assert_no_path_aliases(root)
    root_path = root.resolve(strict=True)
    try:
        selected, display = resolve_inside_directory(root_path, Path(supplied))
    except (OSError, ValueError) as error:
        raise ValueError(
            f"{option} must resolve inside the scan target without filesystem aliases"
        ) from error
    if not selected.is_file():
        raise ValueError(f"{option} must identify a regular file")
    return selected, safe_report_text(display, limit=1000) or "unknown-path"


def _read_bounded(path: Path, limit: int, option: str) -> bytes:
    assert_no_path_aliases(path)
    try:
        size = path.stat().st_size
    except OSError as error:
        raise ValueError(f"{option} could not be inspected") from error
    if size > limit:
        raise ValueError(f"{option} exceeds the {limit}-byte limit")
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError as error:
        raise ValueError(f"{option} could not be read") from error
    if len(data) > limit:
        raise ValueError(f"{option} exceeds the {limit}-byte limit")
    return data


def _csv_values(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(
        cleaned
        for item in value.replace(",", "\n").splitlines()
        if (cleaned := safe_report_text(item, limit=240))
    )


def _load_platformio_config_graph(
    root: Path, root_config: Path, root_display: str
) -> tuple[dict[str, dict[str, str]], tuple[PlatformIOConfigArtifact, ...], list[str], bool]:
    """Merge a bounded PlatformIO extra_configs graph without expanding variables."""
    sections: dict[str, dict[str, str]] = {}
    artifacts: list[PlatformIOConfigArtifact] = []
    limitations: list[str] = []
    assert_no_path_aliases(root)
    root_path = root.resolve(strict=True)
    visited: set[Path] = set()
    active: set[Path] = set()
    total_bytes = 0
    root_invalid = False

    def load(config_path: Path, depth: int, is_root: bool = False) -> None:
        nonlocal total_bytes, root_invalid
        if depth > MAX_PLATFORMIO_CONFIG_DEPTH:
            limitations.append(
                f"PlatformIO extra_configs depth exceeded {MAX_PLATFORMIO_CONFIG_DEPTH}; remaining includes were not inspected."
            )
            return
        lexical = Path(os.path.abspath(config_path))
        try:
            lexical.relative_to(root_path)
        except ValueError:
            limitations.append(
                "A PlatformIO extra_configs entry resolved outside the scan target and was not read."
            )
            return
        try:
            assert_no_path_aliases(lexical)
        except (OSError, ValueError):
            limitations.append(
                "A symbolic link or reparse point in PlatformIO extra_configs was not followed."
            )
            return
        try:
            resolved = lexical.resolve(strict=True)
            display_path = resolved.relative_to(root_path).as_posix()
        except (OSError, ValueError):
            limitations.append(
                "A PlatformIO extra_configs entry was missing or outside the scan target."
            )
            return
        if resolved in active:
            limitations.append(
                "A cycle in PlatformIO extra_configs was detected; the repeated file was not read."
            )
            return
        if resolved in visited:
            return
        if len(artifacts) >= MAX_PLATFORMIO_CONFIG_FILES:
            limitations.append(
                f"PlatformIO extra_configs exceeded the {MAX_PLATFORMIO_CONFIG_FILES}-file limit."
            )
            return
        try:
            data = _read_bounded(resolved, MAX_PLATFORMIO_BYTES, "PlatformIO configuration")
        except ValueError as error:
            limitations.append(f"{display_path}: {error}")
            if is_root:
                root_invalid = True
            return
        if total_bytes + len(data) > MAX_PLATFORMIO_TOTAL_BYTES:
            limitations.append(
                f"PlatformIO configuration inputs exceeded the {MAX_PLATFORMIO_TOTAL_BYTES}-byte total limit."
            )
            if is_root:
                root_invalid = True
            return
        total_bytes += len(data)
        artifacts.append(
            PlatformIOConfigArtifact(
                path=safe_report_text(display_path, limit=1000) or "unknown-path",
                sha256=hashlib.sha256(data).hexdigest(),
                byte_size=len(data),
            )
        )
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            limitations.append(f"{display_path} is not UTF-8 text and was not parsed.")
            if is_root:
                root_invalid = True
            visited.add(resolved)
            return
        parser = configparser.ConfigParser(
            interpolation=None, strict=False, inline_comment_prefixes=("#", ";")
        )
        try:
            parser.read_string(text)
        except configparser.Error as error:
            limitations.append(
                f"{display_path} parse failed ({type(error).__name__}); that file was not merged."
            )
            if is_root:
                root_invalid = True
            visited.add(resolved)
            return

        active.add(resolved)
        for section in parser.sections():
            sections.setdefault(section, {}).update(dict(parser.items(section, raw=True)))
        include_text = parser.get("platformio", "extra_configs", fallback="", raw=True)
        patterns = [line.strip() for line in include_text.splitlines() if line.strip()]
        for pattern in patterns:
            if "${" in pattern or "$PROJECT_DIR" in pattern or "%" in pattern:
                limitations.append(
                    f"{display_path} contains an unresolved extra_configs variable; that include was not expanded."
                )
                continue
            if "**" in pattern:
                limitations.append(
                    f"{display_path} uses recursive glob syntax in extra_configs; that include was not expanded."
                )
                continue
            pattern_path = Path(pattern).expanduser()
            lexical_pattern = (
                Path(os.path.abspath(pattern_path))
                if pattern_path.is_absolute()
                else Path(os.path.abspath(root_path / pattern_path))
            )
            try:
                lexical_pattern.relative_to(root_path)
            except ValueError:
                limitations.append(
                    f"{display_path} declares an extra_configs path outside the scan target; it was not read."
                )
                continue
            matches: list[Path] = []
            match_limit_exceeded = False
            for match in glob.iglob(str(lexical_pattern), recursive=False):
                matches.append(Path(match))
                if len(matches) > MAX_PLATFORMIO_CONFIG_FILES:
                    limitations.append(
                        f"{display_path} extra_configs pattern exceeded the {MAX_PLATFORMIO_CONFIG_FILES}-path match limit; none of its matches were merged."
                    )
                    match_limit_exceeded = True
                    break
            if match_limit_exceeded:
                continue
            regular_matches = sorted(
                (item for item in matches if item.is_file()),
                key=lambda item: item.as_posix().casefold(),
            )
            if not regular_matches:
                limitations.append(
                    f"{display_path} extra_configs pattern {safe_report_text(pattern, limit=240)!r} matched no files."
                )
            for included in regular_matches:
                if len(artifacts) >= MAX_PLATFORMIO_CONFIG_FILES:
                    limitations.append(
                        f"PlatformIO extra_configs exceeded the {MAX_PLATFORMIO_CONFIG_FILES}-file limit."
                    )
                    break
                load(included, depth + 1)
        active.remove(resolved)
        visited.add(resolved)

    load(root_config, 0, is_root=True)
    if not artifacts or artifacts[0].path != root_display:
        root_invalid = True
    return sections, tuple(artifacts), limitations, root_invalid


def inspect_platformio(
    root: Path,
    *,
    selected_environments: tuple[str, ...] = (),
    config_path: str | Path | None = None,
) -> PlatformIOInventory:
    """Read an allow-listed view of PlatformIO configuration without running it."""
    if not root.is_dir():
        return PlatformIOInventory()
    supplied = config_path if config_path is not None else Path("platformio.ini")
    candidate = Path(supplied).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    if config_path is None and not candidate.exists() and not candidate.is_symlink():
        if selected_environments:
            raise ValueError("--platformio-env requires a detectable platformio.ini file")
        return PlatformIOInventory()

    path, display = _select_project_file(root, supplied, "--platformio-config")
    merged_sections, config_artifacts, limitations, root_invalid = _load_platformio_config_graph(
        root, path, display
    )
    root_artifact = next((item for item in config_artifacts if item.path == display), None)
    if root_invalid or root_artifact is None:
        return PlatformIOInventory(
            status="invalid",
            path=display,
            sha256=root_artifact.sha256 if root_artifact else None,
            byte_size=root_artifact.byte_size if root_artifact else 0,
            configurations=config_artifacts,
            limitations=tuple(dict.fromkeys(limitations))
            or ("PlatformIO configuration could not be parsed.",),
        )

    base_values = merged_sections.get("env", {})
    sections = {
        section[4:]: section
        for section in merged_sections
        if section.casefold().startswith("env:") and section[4:]
    }
    resolved_sections: dict[str, dict[str, str]] = {}
    resolving: set[str] = set()

    def resolve_section(name: str) -> dict[str, str]:
        if name in resolved_sections:
            return dict(resolved_sections[name])
        if name in resolving:
            limitations.append(f"Environment inheritance cycle includes {name}.")
            return {}
        if name not in merged_sections:
            label = safe_report_text(name, limit=240)
            limitations.append(f"Environment inheritance target {label} was not found.")
            return {}
        if len(resolving) >= MAX_PLATFORMIO_INHERITANCE_DEPTH:
            limitations.append("PlatformIO inheritance depth limit exceeded; metadata is partial.")
            return {}
        resolving.add(name)
        values: dict[str, str] = {}
        own = dict(merged_sections[name])
        for parent in _csv_values(own.get("extends")):
            values.update(resolve_section(parent))
        values.update(own)
        resolving.remove(name)
        resolved_sections[name] = dict(values)
        return values

    environments: list[PlatformIOEnvironment] = []
    for name in sorted(sections, key=str.casefold):
        values = resolve_section("env") if base_values else {}
        values.update(resolve_section(sections[name]))
        reported_options = (
            "platform",
            "board",
            "framework",
            "build_type",
            "upload_protocol",
            "debug_tool",
            "src_dir",
            "build_src_filter",
        )
        if any("${" in values.get(option, "") for option in reported_options):
            limitations.append(
                "PlatformIO metadata contains unresolved interpolation; declared values are not effective build settings."
            )
        environments.append(
            PlatformIOEnvironment(
                name=safe_report_text(name, limit=240) or "unnamed",
                platform=safe_report_text(values.get("platform"), limit=240),
                board=safe_report_text(values.get("board"), limit=240),
                frameworks=_csv_values(values.get("framework")),
                build_type=safe_report_text(values.get("build_type"), limit=240),
                upload_protocol=safe_report_text(values.get("upload_protocol"), limit=240),
                debug_tool=safe_report_text(values.get("debug_tool"), limit=240),
                extends=safe_report_text(values.get("extends"), limit=240),
                source_dir=safe_report_text(
                    values.get("src_dir") or merged_sections.get("platformio", {}).get("src_dir"),
                    limit=500,
                ),
                source_filter=tuple(
                    cleaned
                    for line in values.get("build_src_filter", "").splitlines()
                    if (cleaned := safe_report_text(line.strip(), limit=500))
                ),
            )
        )

    default_environments = _csv_values(
        merged_sections.get("platformio", {}).get("default_envs", "")
    )
    available_names = {item.name for item in environments}
    selection_source: Literal[
        "not-requested",
        "explicit",
        "declared-default",
        "single-declared-environment",
        "ambiguous",
        "none",
    ]
    if selected_environments:
        unknown = set(selected_environments) - available_names
        if unknown:
            raise ValueError("Unknown PlatformIO environment(s): " + ", ".join(sorted(unknown)))
        selected = tuple(name for name in selected_environments if name in available_names)
        selection_source = "explicit"
    elif default_environments:
        selected = tuple(name for name in default_environments if name in available_names)
        selection_source = "declared-default"
        missing_defaults = set(default_environments) - available_names
        if missing_defaults:
            limitations.append(
                "One or more default environments are not declared: "
                + ", ".join(sorted(missing_defaults))
                + "."
            )
    elif len(environments) == 1:
        selected = (environments[0].name,)
        selection_source = "single-declared-environment"
    elif len(environments) > 1:
        selected = ()
        selection_source = "ambiguous"
        limitations.append(
            "Multiple PlatformIO environments are declared without a default or explicit selection; no environment was selected."
        )
    else:
        selected = ()
        selection_source = "none"

    if not environments:
        limitations.append("No [env:name] sections were found; no environment matrix was inferred.")
    return PlatformIOInventory(
        status="partial" if limitations else "parsed",
        path=display,
        sha256=root_artifact.sha256,
        byte_size=root_artifact.byte_size,
        default_environments=tuple(
            safe_report_text(name, limit=240) or "unnamed" for name in default_environments
        ),
        selected_environments=tuple(
            safe_report_text(name, limit=240) or "unnamed" for name in selected
        ),
        selection_source=selection_source,
        environments=tuple(environments),
        configurations=config_artifacts,
        limitations=tuple(dict.fromkeys(limitations)),
    )


def _compiler_family(command: list[str]) -> str:
    if not command:
        return "unknown"
    name = Path(command[0].replace("\\", "/")).name.casefold()
    if name.endswith(".exe"):
        name = name[:-4]
    if "clang-cl" in name:
        return "clang-cl"
    if "clang" in name:
        return "clang"
    if name in {"cl", "cl.exe"} or name.startswith("cl-"):
        return "msvc"
    if any(token in name for token in ("gcc", "g++", "cc", "c++", "icc", "icx", "xtensa", "riscv")):
        return "gcc-compatible"
    return "unknown"


def _entry_command(entry: dict[str, Any]) -> list[str]:
    arguments = entry.get("arguments")
    if "arguments" in entry:
        if (
            isinstance(arguments, list)
            and 0 < len(arguments) <= MAX_COMPILATION_DATABASE_ARGUMENTS
            and all(
                isinstance(item, str)
                and len(item) <= MAX_COMPILATION_DATABASE_ARGUMENT_LENGTH
                and "\x00" not in item
                for item in arguments
            )
            and arguments[0]
        ):
            return arguments
        return []
    command = entry.get("command")
    if (
        isinstance(command, str)
        and command
        and len(command) <= MAX_COMPILATION_DATABASE_COMMAND_LENGTH
        and "\x00" not in command
    ):
        try:
            parsed = shlex.split(command, posix=os.name != "nt")
        except ValueError:
            return []
        if (
            parsed
            and len(parsed) <= MAX_COMPILATION_DATABASE_ARGUMENTS
            and all(len(item) <= MAX_COMPILATION_DATABASE_ARGUMENT_LENGTH for item in parsed)
        ):
            return parsed
    return []


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Compilation database contains a duplicate JSON object key")
        result[key] = value
    return result


class _CompilationDatabaseStructureLimitError(ValueError):
    pass


def _preflight_compilation_database_json(data: str) -> None:
    """Bound JSON structure and nesting before decoding an attacker-controlled object graph."""
    in_string = False
    escaped = False
    depth = 0
    structural_tokens = 0
    for character in data:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
            continue
        if character in "[{":
            depth += 1
            if depth > MAX_COMPILATION_DATABASE_JSON_NESTING:
                raise _CompilationDatabaseStructureLimitError(
                    "Compilation database JSON nesting exceeds the depth limit."
                )
        elif character in "]}":
            depth -= 1
            if depth < 0:
                return
        if character in "[]{},:":
            structural_tokens += 1
            if structural_tokens > MAX_COMPILATION_DATABASE_JSON_STRUCTURAL_TOKENS:
                raise _CompilationDatabaseStructureLimitError(
                    "Compilation database JSON exceeds the structural token limit."
                )


def _compilation_context_id(path: str, digest: str, path_case_sensitive: bool | None) -> str:
    identity = f"compile-database\0{path}\0{digest}\0{path_case_sensitive}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _metadata_source_path(
    root_path: Path,
    database_path: Path,
    directory_value: str,
    source_name: str,
) -> tuple[str | None, bool, bool]:
    """Return a lexical project-relative path, in-target state, and path ambiguity."""
    if any(
        len(value) > MAX_COMPILATION_DATABASE_PATH_LENGTH or contains_unsafe_report_control(value)
        for value in (directory_value, source_name)
    ):
        raise ValueError("Compilation database path field is invalid or too long")
    if os.name == "nt":
        normalized_root, root_namespace_ambiguous = _normalize_windows_path_namespace(
            str(root_path)
        )
        directory_value, directory_namespace_ambiguous = _normalize_windows_path_namespace(
            directory_value
        )
        source_name, source_namespace_ambiguous = _normalize_windows_path_namespace(source_name)
        if root_namespace_ambiguous or directory_namespace_ambiguous or source_namespace_ambiguous:
            return None, False, True
        root_path = Path(normalized_root)
    if os.name != "nt":
        if any(
            PureWindowsPath(value).drive or PureWindowsPath(value).is_absolute()
            for value in (directory_value, source_name)
        ):
            raise ValueError("Compilation database contains a foreign Windows path")
    else:
        windows_paths = tuple(PureWindowsPath(value) for value in (directory_value, source_name))
        if any(path.root and not path.drive for path in windows_paths):
            raise ValueError("Compilation database contains a drive-less rooted Windows path")
        if any(path.drive and not path.is_absolute() for path in windows_paths):
            raise ValueError("Compilation database contains an ambiguous drive-relative path")
        if any(
            PurePosixPath(value).is_absolute() and not windows_path.drive
            for value, windows_path in zip(
                (directory_value, source_name), windows_paths, strict=True
            )
        ):
            raise ValueError("Compilation database contains a foreign POSIX absolute path")

    directory = (
        directory_value
        if os.path.isabs(directory_value)
        else os.path.join(str(database_path.parent), directory_value)
    )
    source = source_name if os.path.isabs(source_name) else os.path.join(directory, source_name)
    if os.name == "nt" and (
        _has_windows_trailing_dot_or_space_component(root_path)
        or _has_windows_trailing_dot_or_space_component(source)
    ):
        return None, False, True
    if os.name == "nt":
        root_windows_path = PureWindowsPath(root_path)
        source_windows_path = PureWindowsPath(source)
        # A different drive spelling may be a SUBST or mapped-network alias.
        if root_windows_path.drive.casefold() != source_windows_path.drive.casefold():
            return None, False, True
    root_absolute = _lexical_absolute_path(root_path)
    source_absolute = _lexical_absolute_path(source)
    normalized_root = os.path.normpath(root_absolute)
    normalized_source = os.path.normpath(source_absolute)
    root_parts = Path(normalized_root).parts
    source_parts = Path(normalized_source).parts
    shares_root_prefix = (
        len(source_parts) >= len(root_parts) and source_parts[: len(root_parts)] == root_parts
    )
    casefold_root_parts = tuple(part.casefold() for part in root_parts)
    casefold_source_parts = tuple(part.casefold() for part in source_parts)
    case_only_root_alias = (
        not shares_root_prefix
        and len(source_parts) >= len(root_parts)
        and casefold_source_parts[: len(casefold_root_parts)] == casefold_root_parts
    )
    short_name_path_alias = os.name == "nt" and (
        (
            not shares_root_prefix
            and _has_possible_windows_short_name_root_alias(root_parts, source_parts)
        )
        or (
            shares_root_prefix
            and _has_possible_windows_short_name_relative_alias(root_parts, source_parts)
        )
    )
    in_target = shares_root_prefix
    if not in_target:
        return None, False, case_only_root_alias or short_name_path_alias
    relative_path = Path(*source_parts[len(root_parts) :]).as_posix()
    if (
        relative_path in {"", "."}
        or relative_path.startswith("../")
        or PureWindowsPath(relative_path).is_absolute()
    ):
        raise ValueError("Compilation database source path could not be normalized")
    if len(relative_path) > MAX_COMPILATION_DATABASE_PATH_LENGTH:
        raise ValueError("Compilation database relative source path exceeds the path length limit")
    return relative_path, True, short_name_path_alias


def inspect_compilation_database(
    root: Path,
    *,
    database_path: str | Path | None = None,
) -> CompilationDatabaseInventory:
    """Index a compilation database as data. No compiler or command is executed."""
    if not root.is_dir():
        return CompilationDatabaseInventory()
    supplied = database_path if database_path is not None else Path("compile_commands.json")
    candidate = Path(supplied)
    if not candidate.is_absolute():
        candidate = root / candidate
    if database_path is None and not candidate.exists() and not candidate.is_symlink():
        return CompilationDatabaseInventory()

    path, display = _select_project_file(root, supplied, "--compile-commands")
    selection_source: Literal["explicit", "conventional-default"] = (
        "explicit" if database_path is not None else "conventional-default"
    )
    path_case_sensitive = None
    try:
        data = _read_bounded(
            path,
            MAX_COMPILATION_DATABASE_BYTES,
            "Compilation database",
        )
        text = data.decode("utf-8-sig")
        _preflight_compilation_database_json(text)
        document = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except _CompilationDatabaseStructureLimitError as error:
        digest = hashlib.sha256(data).hexdigest() if "data" in locals() else None
        return CompilationDatabaseInventory(
            status="invalid",
            path=display,
            context_id=(
                _compilation_context_id(display, digest, path_case_sensitive) if digest else None
            ),
            selection_source=selection_source,
            path_case_sensitive=path_case_sensitive,
            sha256=digest,
            byte_size=len(data) if "data" in locals() else 0,
            limitations=(str(error),),
        )
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        digest = hashlib.sha256(data).hexdigest() if "data" in locals() else None
        return CompilationDatabaseInventory(
            status="invalid",
            path=display,
            context_id=(
                _compilation_context_id(display, digest, path_case_sensitive) if digest else None
            ),
            selection_source=selection_source,
            path_case_sensitive=path_case_sensitive,
            sha256=digest,
            byte_size=len(data) if "data" in locals() else 0,
            limitations=("Compilation database is not valid bounded UTF-8 JSON.",),
        )

    if not isinstance(document, list):
        digest = hashlib.sha256(data).hexdigest()
        return CompilationDatabaseInventory(
            status="invalid",
            path=display,
            context_id=_compilation_context_id(display, digest, path_case_sensitive),
            selection_source=selection_source,
            path_case_sensitive=path_case_sensitive,
            sha256=digest,
            byte_size=len(data),
            limitations=("Compilation database root must be an array.",),
        )
    assert_no_path_aliases(root)
    root_path = Path(_lexical_absolute_path(root))
    lexical_database_path = root_path / Path(display)
    if len(document) > MAX_COMPILATION_DATABASE_ENTRIES:
        document = document[:MAX_COMPILATION_DATABASE_ENTRIES]
        entry_truncated = True
    else:
        entry_truncated = False

    families: dict[str, int] = {}
    units: set[str] = set()
    source_entries: dict[str, CompilationDatabaseSource] = {}
    in_target = 0
    external = 0
    malformed = 0
    path_ambiguous_entries = 0
    for entry in document:
        if not isinstance(entry, dict):
            malformed += 1
            continue
        source_name = entry.get("file")
        directory_value = entry.get("directory")
        if (
            not isinstance(source_name, str)
            or not source_name
            or not isinstance(directory_value, str)
        ):
            malformed += 1
            continue
        command = _entry_command(entry)
        if not command:
            malformed += 1
            continue
        family = _compiler_family(command)
        families[family] = families.get(family, 0) + 1
        try:
            relative_source, is_in_target, path_ambiguous = _metadata_source_path(
                root_path, lexical_database_path, directory_value, source_name
            )
        except (OSError, ValueError, UnicodeError):
            malformed += 1
            continue
        raw_directory = (
            directory_value
            if os.path.isabs(directory_value)
            else os.path.join(str(path.parent), directory_value)
        )
        raw_source = (
            source_name if os.path.isabs(source_name) else os.path.join(raw_directory, source_name)
        )
        key = _lexical_absolute_path(raw_source)
        units.add(key)
        if path_ambiguous:
            path_ambiguous_entries += 1
            continue
        if is_in_target:
            in_target += 1
            if relative_source is not None:
                source_key = relative_source
                existing = source_entries.get(source_key)
                source_entries[source_key] = CompilationDatabaseSource(
                    path=relative_source,
                    entry_count=existing.entry_count + 1 if existing else 1,
                )
        else:
            external += 1

    limitations: list[str] = []
    if malformed:
        limitations.append(f"{malformed} compilation database entr(y/ies) were not indexable.")
    if entry_truncated:
        limitations.append(
            f"Database entries exceeded the {MAX_COMPILATION_DATABASE_ENTRIES}-entry limit; the index is truncated."
        )
    if not document:
        limitations.append("Compilation database contains no entries.")
    ordered_sources = sorted(
        source_entries.values(), key=lambda item: (item.path.casefold(), item.path)
    )
    omitted_source_count = max(0, len(ordered_sources) - MAX_COMPILATION_DATABASE_SOURCES)
    if omitted_source_count:
        limitations.append(
            f"Source membership exceeded the {MAX_COMPILATION_DATABASE_SOURCES}-source output limit; the list is truncated."
        )
    if path_ambiguous_entries:
        limitations.append(
            f"{path_ambiguous_entries} compilation database source path(s) have ambiguous filesystem identity, including case, Windows short-name, trailing-dot/space, drive/UNC, or unsupported device-namespace spellings; membership is unknown and the unique translation-unit count may include aliases separately."
        )
    sources = tuple(ordered_sources[:MAX_COMPILATION_DATABASE_SOURCES])
    source_membership_complete = not (
        malformed
        or entry_truncated
        or omitted_source_count
        or path_ambiguous_entries
        or not document
    )
    digest = hashlib.sha256(data).hexdigest()
    return CompilationDatabaseInventory(
        status="partial" if limitations else "indexed",
        path=display,
        context_id=_compilation_context_id(display, digest, path_case_sensitive),
        selection_source=selection_source,
        path_case_sensitive=path_case_sensitive,
        sha256=digest,
        byte_size=len(data),
        entry_count=len(document),
        unique_translation_units=len(units),
        in_target_source_count=in_target,
        external_source_count=external,
        compiler_families=dict(sorted(families.items())),
        malformed_entries=malformed,
        sources=sources,
        omitted_source_count=omitted_source_count,
        source_membership_complete=source_membership_complete,
        limitations=tuple(limitations),
    )
