from __future__ import annotations

import ast

from .parse_resilience import ParseDiagnostic, ParseReason, ParseResult, parse_with

PYTHON_AST_PARSER = "python-ast"
MAX_PYTHON_AST_NODES = 200_000


def parse_python_ast(source: str, path: str) -> ParseResult[ast.Module]:
    """Strict Python AST adapter. Syntax and resource errors are input outcomes."""
    result = parse_with(
        parser=PYTHON_AST_PARSER,
        path=path,
        operation=lambda: ast.parse(source, filename=path),
        input_errors=(SyntaxError, ValueError, RecursionError, MemoryError),
        reason_for=_python_parse_reason,
    )
    if result.status != "full" or not isinstance(result.value, ast.Module):
        return result
    if _exceeds_node_limit(result.value):
        return ParseResult.unparseable(
            PYTHON_AST_PARSER,
            (
                ParseDiagnostic(
                    path=path,
                    parser=PYTHON_AST_PARSER,
                    status="unparseable",
                    reason="resource-limit",
                    recovered_regions=0,
                ),
            ),
        )
    return result


def _exceeds_node_limit(tree: ast.AST) -> bool:
    pending = [tree]
    count = 0
    while pending:
        node = pending.pop()
        count += 1
        if count > MAX_PYTHON_AST_NODES:
            return True
        pending.extend(ast.iter_child_nodes(node))
    return False


def _python_parse_reason(error: Exception) -> ParseReason:
    if isinstance(error, SyntaxError):
        return "syntax-error"
    if isinstance(error, (RecursionError, MemoryError)):
        return "resource-limit"
    return "invalid-source"
