from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Iterator

from .model import SourceFile
from .parse_resilience import ParseDiagnostic, ParseReason, ParseResult, ParseState

if TYPE_CHECKING:
    from tree_sitter import Node, Parser, Tree

PARSER_NAME = "tree-sitter-matlab"
MAX_MATLAB_SOURCE_BYTES = 2 * 1024 * 1024
MAX_MATLAB_NODES = 200_000

_OBJECTIVE_C_DECLARATION = re.compile(r"(?im)^\s*@(interface|implementation|protocol)\b")
_OBJECTIVE_C_IMPORT = re.compile(
    r"(?im)^\s*#\s*(?:import|include)\s*[<\"](?:Foundation|UIKit|AppKit|Cocoa|objc/)"
)
_OCTAVE_ONLY_LINE = re.compile(
    r"(?im)^\s*(?:endfunction|endif|endfor|endwhile|endswitch|"
    r"end_try_catch|end_unwind_protect)\b|^\s*%!"
)
_MATLAB_KEYWORD_LINE = re.compile(
    r"(?im)^\s*(?:function|classdef|properties|methods|events|arguments|"
    r"parfor|spmd|switch|case|otherwise|elseif|global|persistent|import)\b"
)
_MATLAB_END_LINE = re.compile(r"(?im)^\s*end\s*(?:%.*)?$")
_MATLAB_ONLY_CALLS = frozenset({"input", "getenv", "evalin", "str2func"})


def _new_parser() -> Parser:
    """Create a parser per input so concurrent rule workers do not share state."""
    from tree_sitter import Language, Parser
    import tree_sitter_matlab

    language = Language(tree_sitter_matlab.language())
    return Parser(language)


def _walk_nodes(root: Node) -> Iterator[Node]:
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _objective_c_source(text: str) -> bool:
    if _OBJECTIVE_C_DECLARATION.search(text):
        return True
    return bool(_OBJECTIVE_C_IMPORT.search(text) and re.search(r"(?im)^\s*@end\s*$", text))


def _octave_specific_source(text: str) -> bool:
    return bool(_OCTAVE_ONLY_LINE.search(text))


def _has_matlab_evidence(source: SourceFile, tree: Tree) -> bool:
    if (
        _MATLAB_KEYWORD_LINE.search(source.text)
        or _MATLAB_END_LINE.search(source.text)
        or any(
            part.startswith(("+", "@"))
            for part in PurePosixPath(source.path.replace("\\", "/")).parts
        )
        or PurePosixPath(source.path.replace("\\", "/")).name.casefold() == "startup.m"
    ):
        return True
    for node in _walk_nodes(tree.root_node):
        if node.type == "command":
            return True
        if node.type == "function_call":
            name = node.child_by_field_name("name")
            name_text = name.text if name is not None else None
            if (
                name_text is not None
                and name_text.decode("utf-8", "replace").casefold() in _MATLAB_ONLY_CALLS
            ):
                return True
    return False


def _recoverable_regions(root: Node) -> int:
    statements = {"assignment", "function_call", "function_definition"}
    count = 0
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            continue
        if node.type in statements and not node.has_error:
            count += 1
            continue
        if node.has_error and node.type not in {"source_file", "function_definition", "block"}:
            continue
        stack.extend(reversed(node.named_children))
    return count


def _unsupported(path: str, reason: ParseReason) -> ParseResult[Tree]:
    diagnostic = ParseDiagnostic(
        path=path,
        parser=PARSER_NAME,
        status="unsupported",
        reason=reason,
        error_count=1,
        recovered_regions=0,
    )
    return ParseResult.unsupported(PARSER_NAME, (diagnostic,))


def parse_matlab(source: SourceFile) -> ParseResult[Tree]:
    """Parse one conservatively classified MATLAB .m file without executing it."""
    if PurePosixPath(source.path.replace("\\", "/")).suffix.casefold() != ".m":
        return _unsupported(source.path, "unsupported-syntax")
    if _objective_c_source(source.text):
        return _unsupported(source.path, "unsupported-syntax")
    if _octave_specific_source(source.text):
        return _unsupported(source.path, "unsupported-syntax")
    if source.encoding.casefold().replace("_", "-") not in {"utf-8", "utf8", "ascii"}:
        return _unsupported(source.path, "invalid-source")
    try:
        encoded = source.text.encode("utf-8")
    except UnicodeEncodeError:
        diagnostic = ParseDiagnostic(
            path=source.path,
            parser=PARSER_NAME,
            status="unparseable",
            reason="invalid-source",
            recovered_regions=0,
        )
        return ParseResult.unparseable(PARSER_NAME, (diagnostic,))
    if len(encoded) > MAX_MATLAB_SOURCE_BYTES:
        return _unsupported(source.path, "resource-limit")

    try:
        tree = _new_parser().parse(encoded)
    except ModuleNotFoundError as error:
        if error.name not in {"tree_sitter", "tree_sitter_matlab"}:
            raise
        diagnostic = ParseDiagnostic(
            path=source.path,
            parser=PARSER_NAME,
            status="unsupported",
            reason="dependency-unavailable",
            error_count=1,
            recovered_regions=0,
        )
        return ParseResult.unsupported(PARSER_NAME, (diagnostic,))
    node_count = 0
    error_count = 0
    first_error: Node | None = None
    for node in _walk_nodes(tree.root_node):
        node_count += 1
        if node_count > MAX_MATLAB_NODES:
            return _unsupported(source.path, "resource-limit")
        if node.is_error or node.is_missing:
            error_count += 1
            if first_error is None:
                first_error = node

    if not _has_matlab_evidence(source, tree):
        return _unsupported(source.path, "unsupported-syntax")

    if tree.root_node.has_error or error_count:
        recovered = _recoverable_regions(tree.root_node)
        status: ParseState = "partial" if recovered else "unparseable"
        diagnostic = ParseDiagnostic(
            path=source.path,
            parser=PARSER_NAME,
            status=status,
            reason="syntax-error",
            error_count=error_count or 1,
            recovered_regions=recovered,
            line=(first_error.start_point.row + 1) if first_error is not None else None,
            column=(first_error.start_point.column + 1) if first_error is not None else None,
        )
        if recovered:
            return ParseResult.partial(PARSER_NAME, tree, (diagnostic,))
        return ParseResult.unparseable(PARSER_NAME, (diagnostic,))

    return ParseResult.full(PARSER_NAME, tree)
