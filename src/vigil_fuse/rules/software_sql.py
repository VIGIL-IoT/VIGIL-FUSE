from __future__ import annotations

import ast
from collections.abc import Iterable
from pathlib import PurePosixPath

from ..model import Finding, SourceFile
from ..python_parser import parse_python_ast
from .base import RuleDefinition, RuleInputError, RuleScanOutput


_SOURCE_ATTRIBUTES = frozenset({"args", "form", "values", "query_params", "GET", "POST"})
_SINK_METHODS = frozenset({"execute", "executemany"})
_DATABASE_RECEIVER_PARTS = frozenset({"cursor", "conn", "connection", "db", "database", "engine"})


def _attribute_path(node: ast.AST) -> tuple[str, ...]:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return tuple(reversed(parts))


def _is_input_source(node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id in {"input", "raw_input"}:
            return True
    candidate = node.func if isinstance(node, ast.Call) else node
    while isinstance(candidate, ast.Subscript):
        candidate = candidate.value
    path = _attribute_path(candidate)
    return len(path) >= 2 and path[0] == "request" and path[1] in _SOURCE_ATTRIBUTES


def _is_tainted(node: ast.AST, names: set[str]) -> bool:
    if _is_input_source(node):
        return True
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.Call):
        # Unknown wrappers are not treated as sanitizers. Without semantic knowledge,
        # preserve taint through arguments and receiver expressions conservatively.
        return any(
            _is_tainted(child, names)
            for child in (*node.args, *(keyword.value for keyword in node.keywords))
        ) or (isinstance(node.func, ast.Attribute) and _is_tainted(node.func.value, names))
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(value, ast.FormattedValue) and _is_tainted(value.value, names)
            for value in node.values
        )
    if isinstance(
        node, (ast.BinOp, ast.BoolOp, ast.IfExp, ast.Compare, ast.List, ast.Tuple, ast.Set)
    ):
        return any(
            _is_tainted(child, names)
            for child in ast.iter_child_nodes(node)
            if not isinstance(child, ast.operator | ast.boolop | ast.cmpop)
        )
    if isinstance(node, ast.Dict):
        return any(_is_tainted(child, names) for child in (*node.keys, *node.values) if child)
    return False


def _is_database_sink(node: ast.Call) -> bool:
    if (
        not isinstance(node.func, ast.Attribute)
        or node.func.attr not in _SINK_METHODS
        or not node.args
    ):
        return False
    receiver: ast.AST = node.func.value
    if isinstance(receiver, ast.Call):
        receiver = receiver.func
    path = _attribute_path(receiver)
    return any(part.casefold() in _DATABASE_RECEIVER_PARTS for part in path)


def _target_names(target: ast.AST) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return set().union(*(_target_names(item) for item in target.elts))
    return set()


def _analyze_block(
    statements: list[ast.stmt],
    names: set[str],
    findings: dict[int, Finding],
    source: SourceFile,
    rule: RuleDefinition,
) -> set[str]:
    for statement in statements:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _analyze_block(statement.body, set(), findings, source, rule)
            continue
        if isinstance(statement, ast.ClassDef):
            _analyze_block(statement.body, set(), findings, source, rule)
            continue

        for node in ast.walk(statement):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if (
                isinstance(node, ast.Call)
                and _is_database_sink(node)
                and _is_tainted(node.args[0], names)
            ):
                findings.setdefault(
                    node.lineno,
                    rule.finding(
                        source,
                        node.lineno,
                        "SQL execution query text includes locally traceable request or input data",
                    ),
                )

        if isinstance(statement, ast.Assign):
            tainted = _is_tainted(statement.value, names)
            for target in statement.targets:
                for name in _target_names(target):
                    if tainted:
                        names.add(name)
                    else:
                        names.discard(name)
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            tainted = _is_tainted(statement.value, names)
            for name in _target_names(statement.target):
                if tainted:
                    names.add(name)
                else:
                    names.discard(name)
        elif isinstance(statement, ast.AugAssign):
            if _is_tainted(statement.value, names) or _is_tainted(statement.target, names):
                names.update(_target_names(statement.target))
            else:
                names.difference_update(_target_names(statement.target))
        elif isinstance(statement, ast.If):
            left = _analyze_block(statement.body, set(names), findings, source, rule)
            right = _analyze_block(statement.orelse, set(names), findings, source, rule)
            names.update(left | right)
        elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            loop_names = set(names)
            if isinstance(statement, (ast.For, ast.AsyncFor)) and _is_tainted(
                statement.iter, names
            ):
                loop_names.update(_target_names(statement.target))
            body_names = _analyze_block(statement.body, loop_names, findings, source, rule)
            else_names = _analyze_block(statement.orelse, set(names), findings, source, rule)
            names.update(body_names | else_names)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            with_names = set(names)
            for item in statement.items:
                if item.optional_vars is not None and _is_tainted(item.context_expr, names):
                    with_names.update(_target_names(item.optional_vars))
            names.update(_analyze_block(statement.body, with_names, findings, source, rule))
        elif isinstance(statement, (ast.Try, ast.TryStar)):
            branches = [statement.body, statement.orelse, statement.finalbody]
            branches.extend(handler.body for handler in statement.handlers)
            for body in branches:
                names.update(_analyze_block(body, set(names), findings, source, rule))
    return names


def _scan(source: SourceFile, rule: RuleDefinition) -> Iterable[Finding] | RuleScanOutput:
    if PurePosixPath(source.path).suffix.casefold() != ".py":
        return ()
    parsed = parse_python_ast(source.text, source.path)
    if parsed.status != "full" or not isinstance(parsed.value, ast.Module):
        raise RuleInputError("Python source could not be parsed", parse_result=parsed) from None
    tree = parsed.value
    findings: dict[int, Finding] = {}
    _analyze_block(tree.body, set(), findings, source, rule)
    return RuleScanOutput(tuple(findings[line] for line in sorted(findings)), parsed)


def _may_contain_dynamic_query(source: SourceFile) -> bool:
    if PurePosixPath(source.path).suffix.casefold() != ".py":
        return False
    lowered = source.text.casefold()
    return any(method in lowered for method in ("execute", "executemany")) and any(
        marker in lowered for marker in ("request", "input(", "raw_input(")
    )


RULE = RuleDefinition(
    id="FUSE-SW005",
    title="Python SQL query includes request data",
    severity="high",
    confidence="medium",
    category="sql-injection-candidate",
    explanation=(
        "A local Python AST path connects common request or console input to SQL execution "
        "query text. The detector does not resolve aliases, sanitizers, framework semantics, "
        "or interprocedural flow."
    ),
    potential_impact=(
        "If the value is attacker-controlled and reaches a database, query structure may be altered."
    ),
    remediation=(
        "Use parameterized query APIs and review the complete source-to-sink path and framework context."
    ),
    scanner=_scan,
    parser_name="python-ast",
    parse_prefilter=lambda source: PurePosixPath(source.path).suffix.casefold() == ".py",
    version="1.0.0",
    references=("https://cwe.mitre.org/data/definitions/89.html",),
    prefilter=_may_contain_dynamic_query,
)
