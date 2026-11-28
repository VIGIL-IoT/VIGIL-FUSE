"""Bounded read-only repository evidence tools for optional reasoning review."""

from __future__ import annotations

import ast
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import unicodedata
from typing import Any

from ..evidence_graph import EvidenceGraph
from ..path_safety import assert_no_path_aliases, is_path_alias, resolve_inside_directory
from ..text_safety import safe_report_text
from .context import redact_sensitive_text

MAX_REQUEST_TEXT = 256
MAX_TREE_ENTRIES = 500
MAX_TREE_DEPTH = 8
MAX_DIRECTORY_ENTRIES = 1000
MAX_DIRECTORIES = 2000
MAX_SOURCE_BYTES = 64 * 1024
MAX_SOURCE_LINES = 50
MAX_FILE_CANDIDATES = 2000

REQUEST_TYPES = frozenset(
    {
        "LIST_TREE",
        "READ_FILE_CHUNK",
        "TEXT_SEARCH",
        "SYMBOL_DEFINITION_SEARCH",
        "SYMBOL_REFERENCE_SEARCH",
        "BUILD_REFERENCE_SEARCH",
        "PRODUCTION_PATH_SEARCH",
        "TEST_CONTEXT_SEARCH",
        "DEPENDENCY_REFERENCE_SEARCH",
        "WORKFLOW_REFERENCE_SEARCH",
        "EVIDENCE_GRAPH_EXPANSION",
    }
)

_TEST_PATH = ("test", "tests", "fixture", "fixtures", "benchmark")
_BUILD_NAMES = {
    "CMakeLists.txt",
    "Makefile",
    "makefile",
    "meson.build",
    "platformio.ini",
    "idf_component.yml",
    "Kconfig",
}
_DEPENDENCY_NAMES = {
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "Pipfile.lock",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
}


@dataclass(frozen=True)
class InvestigationBudget:
    max_rounds: int = 3
    max_tool_calls: int = 8
    max_file_reads: int = 6
    max_file_bytes: int = 16_384
    max_total_evidence_bytes: int = 65_536
    max_search_matches: int = 30
    max_graph_expansion: int = 100
    max_git_history_depth: int = 0
    max_model_response_bytes: int = 24_000

    def __post_init__(self) -> None:
        limits = {
            "max_rounds": (1, 5),
            "max_tool_calls": (1, 32),
            "max_file_reads": (1, 32),
            "max_file_bytes": (256, MAX_SOURCE_BYTES),
            "max_total_evidence_bytes": (1024, 512 * 1024),
            "max_search_matches": (1, 200),
            "max_graph_expansion": (1, 500),
            "max_git_history_depth": (0, 50),
            "max_model_response_bytes": (256, 64 * 1024),
        }
        for name, (minimum, maximum) in limits.items():
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"{name} must be an integer in {minimum}..{maximum}")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_rounds": self.max_rounds,
            "max_tool_calls": self.max_tool_calls,
            "max_file_reads": self.max_file_reads,
            "max_file_bytes": self.max_file_bytes,
            "max_total_evidence_bytes": self.max_total_evidence_bytes,
            "max_search_matches": self.max_search_matches,
            "max_graph_expansion": self.max_graph_expansion,
            "max_git_history_depth": self.max_git_history_depth,
            "max_model_response_bytes": self.max_model_response_bytes,
        }


def _clean(value: str, limit: int = 2000) -> str:
    redacted = redact_sensitive_text(value)
    safe = "".join(
        "\ufffd"
        if unicodedata.category(char) in {"Cc", "Cf", "Cs"} and char not in "\t\n\r"
        else char
        for char in redacted
    )
    return safe_report_text(safe, limit=limit) or ""


def _relative_path(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_REQUEST_TEXT:
        raise ValueError("Repository paths must be bounded relative text")
    if any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value):
        raise ValueError("Repository paths cannot contain control characters")
    windows = PureWindowsPath(value)
    posix = PurePosixPath(value)
    if (
        posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or value.startswith(("\\\\", "//"))
        or ".." in posix.parts
        or ".." in windows.parts
    ):
        raise ValueError("Repository path must stay relative to the selected root")
    return value


def _is_test_path(relative: str) -> bool:
    lowered = relative.casefold().replace("\\", "/")
    return any(part in _TEST_PATH for part in lowered.split("/"))


def _file_role(relative: str) -> str:
    lowered = relative.casefold().replace("\\", "/")
    if _is_test_path(relative):
        return "test_or_fixture"
    if ".github/workflows/" in lowered:
        return "workflow"
    if PurePosixPath(lowered).name in {name.casefold() for name in _DEPENDENCY_NAMES}:
        return "dependency_manifest"
    if PurePosixPath(lowered).name in {name.casefold() for name in _BUILD_NAMES}:
        return "build_configuration"
    return "repository_source"


class ReadOnlyRepositoryTools:
    """Execute a small allowlist of static repository queries without shell access."""

    def __init__(
        self,
        root: Path,
        budget: InvestigationBudget | None = None,
        *,
        evidence_graph: dict[str, Any] | None = None,
        finding_fingerprint: str | None = None,
    ) -> None:
        self.budget = budget or InvestigationBudget()
        if not root.exists() or not root.is_dir():
            raise ValueError("Repository root must be an existing directory")
        assert_no_path_aliases(root)
        if is_path_alias(root):
            raise ValueError("Repository root cannot be a symlink or reparse point")
        self.root = root.resolve(strict=True)
        self._tool_calls = 0
        self._file_reads = 0
        self._evidence_bytes = 0
        self._result_count = 0
        self._partial_reasons: set[str] = set()
        self._evidence_graph = evidence_graph
        self._finding_fingerprint = finding_fingerprint

    @property
    def used_budget(self) -> dict[str, int]:
        return {
            "tool_calls": self._tool_calls,
            "file_reads": self._file_reads,
            "evidence_bytes": self._evidence_bytes,
            "results": self._result_count,
        }

    @property
    def partial_reasons(self) -> tuple[str, ...]:
        return tuple(sorted(self._partial_reasons))

    def mark_partial(self, reason: str) -> None:
        self._partial_reasons.add(reason)

    def execute(self, request: dict[str, Any]) -> dict[str, Any]:
        request_type = request.get("type")
        if not isinstance(request_type, str) or len(request_type) > 64:
            return self._result("unsupported", "Request type is invalid.")
        if request_type not in REQUEST_TYPES:
            return self._result("unsupported", "Request type is not allowlisted.")
        if self._tool_calls >= self.budget.max_tool_calls:
            self._partial_reasons.add("maximum tool calls reached")
            return self._result("budget_exhausted", "Maximum tool calls reached.")
        self._tool_calls += 1
        try:
            if request_type == "LIST_TREE":
                rows = self._list_tree(request.get("path", "."))
            elif request_type == "READ_FILE_CHUNK":
                rows = self._read_file_chunk(
                    request.get("path"), request.get("start_line", 1), request.get("line_count", 30)
                )
            elif request_type == "SYMBOL_DEFINITION_SEARCH":
                rows = self._search_symbol(request.get("query"), definitions_only=True)
            elif request_type == "SYMBOL_REFERENCE_SEARCH":
                rows = self._search_symbol(request.get("query"), definitions_only=False)
            elif request_type == "EVIDENCE_GRAPH_EXPANSION":
                rows = self._expand_evidence_graph()
            else:
                rows = self._search_text(request.get("query"), request_type)
        except (OSError, UnicodeError, ValueError, SyntaxError) as error:
            return self._result("unavailable", _clean(str(error), 300))
        return self._result("partial" if self._partial_reasons else "completed", "", rows)

    def _result(
        self,
        status: str,
        reason: str,
        items: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {
            "status": status,
            "reason": reason,
            "items": items or [],
            "limitations": list(self.partial_reasons),
            "untrusted_repository_data": True,
        }

    def _resolve(self, supplied: object) -> tuple[Path, str]:
        relative = _relative_path(supplied)
        return resolve_inside_directory(self.root, Path(relative))

    def _record(
        self,
        relative: str,
        line_start: int | None,
        line_end: int | None,
        text: str,
        *,
        kind: str,
    ) -> dict[str, Any] | None:
        clean = _clean(text, self.budget.max_file_bytes)
        byte_count = len(clean.encode("utf-8"))
        if self._evidence_bytes + byte_count > self.budget.max_total_evidence_bytes:
            self._partial_reasons.add("maximum total evidence bytes reached")
            return None
        self._evidence_bytes += byte_count
        self._result_count += 1
        digest = hashlib.sha256(
            f"{kind}\0{relative}\0{line_start}\0{line_end}\0{clean}".encode("utf-8")
        ).hexdigest()
        return {
            "id": f"R{self._result_count}-{digest[:12]}",
            "kind": kind,
            "path": _clean(relative, MAX_REQUEST_TEXT),
            "line_start": line_start,
            "line_end": line_end,
            "file_role": _file_role(relative),
            "text": clean,
            "sha256": digest,
            "untrusted": True,
        }

    def _list_tree(self, supplied: object) -> list[dict[str, Any]]:
        path, base_relative = self._resolve(supplied)
        if not path.is_dir():
            raise ValueError("Tree listing requires a directory")
        pending = [(path, base_relative, 0)]
        results: list[dict[str, Any]] = []
        while pending and len(results) < MAX_TREE_ENTRIES:
            directory, relative_dir, depth = pending.pop()
            entries = self._bounded_entries(directory)
            if len(entries) >= MAX_DIRECTORY_ENTRIES:
                self._partial_reasons.add("directory entry limit reached")
            for entry in entries:
                if len(results) >= MAX_TREE_ENTRIES:
                    self._partial_reasons.add("tree entry limit reached")
                    break
                if is_path_alias(entry):
                    self._partial_reasons.add("symlink or reparse point skipped")
                    continue
                relative = (PurePosixPath(relative_dir) / entry.name).as_posix()
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    self._partial_reasons.add("an entry could not be inspected")
                    continue
                kind = "directory" if stat.S_ISDIR(info.st_mode) else "file"
                item = self._record(
                    relative, None, None, f"{kind}; {info.st_size} bytes", kind=kind
                )
                if item is None:
                    break
                item["text"] = f"{kind}; {info.st_size} bytes"
                item["size_bytes"] = info.st_size if kind == "file" else None
                results.append(item)
                if kind == "directory" and depth < MAX_TREE_DEPTH:
                    pending.append((entry, relative, depth + 1))
                elif kind == "directory":
                    self._partial_reasons.add("tree depth limit reached")
        return results

    def _read_bytes(self, path: Path) -> bytes | None:
        if self._file_reads >= self.budget.max_file_reads:
            self._partial_reasons.add("maximum file reads reached")
            return None
        if is_path_alias(path):
            self._partial_reasons.add("symlink or reparse point skipped")
            return None
        info = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            return None
        if info.st_size > self.budget.max_file_bytes:
            self._partial_reasons.add("oversized file skipped")
            return None
        self._file_reads += 1
        data = path.read_bytes()
        if b"\x00" in data:
            self._partial_reasons.add("binary file skipped")
            return None
        return data

    def _read_file_chunk(
        self, supplied: object, start_line: object, line_count: object
    ) -> list[dict[str, Any]]:
        path, relative = self._resolve(supplied)
        if type(start_line) is not int or start_line < 1:
            raise ValueError("start_line must be a positive integer")
        if type(line_count) is not int or not 1 <= line_count <= MAX_SOURCE_LINES:
            raise ValueError(f"line_count must be in 1..{MAX_SOURCE_LINES}")
        data = self._read_bytes(path)
        if data is None:
            return []
        lines = data.decode("utf-8-sig").splitlines()
        selected = lines[start_line - 1 : start_line - 1 + line_count]
        if not selected:
            return []
        item = self._record(
            relative,
            start_line,
            start_line + len(selected) - 1,
            "\n".join(selected),
            kind="file_chunk",
        )
        return [item] if item is not None else []

    def _walk_files(self) -> list[tuple[Path, str]]:
        pending = [(self.root, "", 0)]
        files: list[tuple[Path, str]] = []
        directories_seen = 0
        while pending and len(files) < MAX_FILE_CANDIDATES:
            if directories_seen >= MAX_DIRECTORIES:
                self._partial_reasons.add("directory count limit reached")
                break
            directory, relative_dir, depth = pending.pop()
            directories_seen += 1
            try:
                entries = self._bounded_entries(directory)
            except OSError:
                self._partial_reasons.add("a directory could not be listed")
                continue
            if len(entries) >= MAX_DIRECTORY_ENTRIES:
                self._partial_reasons.add("directory entry limit reached")
            for entry in entries:
                if is_path_alias(entry):
                    self._partial_reasons.add("symlink or reparse point skipped")
                    continue
                relative = (PurePosixPath(relative_dir) / entry.name).as_posix()
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    self._partial_reasons.add("an entry could not be inspected")
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if depth < MAX_TREE_DEPTH:
                        pending.append((entry, relative, depth + 1))
                    else:
                        self._partial_reasons.add("tree depth limit reached")
                elif stat.S_ISREG(info.st_mode):
                    files.append((entry, relative))
                    if len(files) >= MAX_FILE_CANDIDATES:
                        self._partial_reasons.add("file candidate limit reached")
                        break
        return sorted(files, key=lambda item: item[1].casefold())

    @staticmethod
    def _bounded_entries(directory: Path) -> list[Path]:
        entries: list[Path] = []
        iterator = directory.iterdir()
        for _ in range(MAX_DIRECTORY_ENTRIES):
            try:
                entries.append(next(iterator))
            except StopIteration:
                break
        return sorted(entries, key=lambda item: item.name.casefold())

    def _search_text(self, supplied: object, request_type: str) -> list[dict[str, Any]]:
        query = self._query(supplied)
        results: list[dict[str, Any]] = []
        matches = 0
        for path, relative in self._walk_files():
            if not self._in_scope(relative, request_type):
                continue
            data = self._read_bytes(path)
            if data is None:
                continue
            text = data.decode("utf-8-sig")
            for line_number, line in enumerate(text.splitlines(), start=1):
                if query.casefold() not in line.casefold():
                    continue
                matches += 1
                item = self._record(
                    relative,
                    line_number,
                    line_number,
                    line,
                    kind=request_type.casefold(),
                )
                if item is not None:
                    results.append(item)
                if matches >= min(self.budget.max_search_matches, MAX_TREE_ENTRIES):
                    self._partial_reasons.add("search match limit reached")
                    return results
                if self._file_reads >= self.budget.max_file_reads:
                    self._partial_reasons.add("maximum file reads reached")
                    return results
        return results

    @staticmethod
    def _in_scope(relative: str, request_type: str) -> bool:
        lowered = relative.casefold().replace("\\", "/")
        filename = PurePosixPath(lowered).name
        if request_type == "BUILD_REFERENCE_SEARCH":
            return filename in {name.casefold() for name in _BUILD_NAMES} or filename.endswith(
                (".mk", ".cmake", ".kconfig")
            )
        if request_type == "TEST_CONTEXT_SEARCH":
            return _is_test_path(relative)
        if request_type == "PRODUCTION_PATH_SEARCH":
            return not _is_test_path(relative)
        if request_type == "DEPENDENCY_REFERENCE_SEARCH":
            return filename in {name.casefold() for name in _DEPENDENCY_NAMES}
        if request_type == "WORKFLOW_REFERENCE_SEARCH":
            return lowered.startswith(".github/workflows/")
        return True

    def _search_symbol(self, supplied: object, *, definitions_only: bool) -> list[dict[str, Any]]:
        self._partial_reasons.add("Python AST symbol lookup does not analyze other languages")
        symbol = self._query(supplied)
        if not symbol.isidentifier():
            raise ValueError("Python symbol query must be one identifier")
        results: list[dict[str, Any]] = []
        for path, relative in self._walk_files():
            if path.suffix.casefold() != ".py":
                continue
            data = self._read_bytes(path)
            if data is None:
                continue
            try:
                tree = ast.parse(data.decode("utf-8-sig"), filename=relative)
            except SyntaxError:
                self._partial_reasons.add("Python file could not be parsed")
                continue
            for node in ast.walk(tree):
                matched = False
                kind = "symbol_reference"
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    matched = not definitions_only and node.name == symbol
                    matched = matched or (definitions_only and node.name == symbol)
                    kind = "symbol_definition"
                elif not definitions_only and isinstance(node, ast.Name):
                    matched = node.id == symbol
                elif not definitions_only and isinstance(node, ast.Attribute):
                    matched = node.attr == symbol
                if not matched:
                    continue
                line_start = getattr(node, "lineno", None)
                if type(line_start) is not int:
                    continue
                item = self._record(
                    relative,
                    line_start,
                    getattr(node, "end_lineno", line_start),
                    f"{kind}: {symbol}",
                    kind=kind,
                )
                if item is not None:
                    results.append(item)
                if len(results) >= self.budget.max_search_matches:
                    self._partial_reasons.add("symbol match limit reached")
                    return results
            if self._file_reads >= self.budget.max_file_reads:
                self._partial_reasons.add("maximum file reads reached")
                break
        return results

    def _expand_evidence_graph(self) -> list[dict[str, Any]]:
        if self._evidence_graph is None or not self._finding_fingerprint:
            raise ValueError("No canonical evidence graph is available for this finding")
        graph = EvidenceGraph.from_dict(self._evidence_graph)
        starts = [
            node_id
            for node_id, node in graph.nodes.items()
            if node["type"] == "Finding"
            and isinstance(node.get("attributes"), dict)
            and isinstance(node["attributes"].get("finding"), dict)
            and node["attributes"]["finding"].get("fingerprint") == self._finding_fingerprint
        ]
        if len(starts) != 1:
            raise ValueError("Finding node is absent or ambiguous in the canonical evidence graph")

        adjacency: dict[str, list[dict[str, Any]]] = {}
        for edge in sorted(graph.edges.values(), key=lambda item: item["id"]):
            adjacency.setdefault(edge["source"], []).append(edge)
            adjacency.setdefault(edge["target"], []).append(edge)
        selected = {starts[0]}
        queue = [starts[0]]
        edges: dict[str, dict[str, Any]] = {}
        if len(selected) >= self.budget.max_graph_expansion and adjacency.get(starts[0]):
            self._partial_reasons.add("maximum evidence graph expansion reached")
        while queue and len(selected) < self.budget.max_graph_expansion:
            current = queue.pop(0)
            for edge in adjacency.get(current, []):
                edges[edge["id"]] = edge
                neighbor = edge["target"] if edge["source"] == current else edge["source"]
                if neighbor not in selected:
                    selected.add(neighbor)
                    queue.append(neighbor)
                    if len(selected) >= self.budget.max_graph_expansion:
                        self._partial_reasons.add("maximum evidence graph expansion reached")
                        break

        rows: list[dict[str, Any]] = []
        for node_id in sorted(selected):
            if len(rows) >= self.budget.max_graph_expansion:
                self._partial_reasons.add("maximum evidence graph expansion reached")
                break
            node = graph.nodes[node_id]
            item = self._record(
                "evidence_graph",
                None,
                None,
                json.dumps(node, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                kind="evidence_graph_node",
            )
            if item is None:
                break
            rows.append(item)
        for edge_id in sorted(edges):
            if len(rows) >= self.budget.max_graph_expansion:
                self._partial_reasons.add("maximum evidence graph expansion reached")
                break
            edge = edges[edge_id]
            if edge["source"] not in selected or edge["target"] not in selected:
                continue
            item = self._record(
                "evidence_graph",
                None,
                None,
                json.dumps(edge, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                kind="evidence_graph_edge",
            )
            if item is None:
                break
            rows.append(item)
        return rows

    @staticmethod
    def _query(value: object) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > MAX_REQUEST_TEXT:
            raise ValueError("Search query must be bounded non-empty text")
        if any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value):
            raise ValueError("Search query cannot contain control characters")
        return value.strip()
