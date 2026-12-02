from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Iterable

from ..matlab_parser import PARSER_NAME, parse_matlab
from ..model import Finding, SourceFile
from ..parse_resilience import ParseDiagnostic, ParseReason, ParseResult
from .base import RuleDefinition, RuleInputError, RuleScanOutput

if TYPE_CHECKING:
    from tree_sitter import Node, Tree

MAT001_ID = "FUSE-MAT-001"
MAT002_ID = "FUSE-MAT-002"
MATLAB_SOURCE_CALLS = frozenset({"input", "getenv"})
MATLAB_COMMAND_SINKS = {
    MAT001_ID: frozenset({"system", "unix", "dos"}),
    MAT002_ID: frozenset({"eval", "evalin"}),
}
MATLAB_SINKS = {
    **MATLAB_COMMAND_SINKS,
}
_DYNAMIC_DISPATCH = frozenset({"str2func", "feval"})
_VALUE_PRESERVING_CALLS = frozenset({"char", "sprintf", "string"})
_BOOLEAN_PREDICATES = frozenset(
    {
        "contains",
        "endsWith",
        "ischar",
        "iscell",
        "isempty",
        "isfinite",
        "islogical",
        "ismember",
        "isnumeric",
        "isstring",
        "matches",
        "startsWith",
        "strcmp",
        "strcmpi",
    }
)
_STRING_TYPES = frozenset({"string", "character_vector"})
_STATIC_CONTAINERS = frozenset({"cell", "matrix", "array", "group", "row"})
_MAX_EXPRESSION_DEPTH = 128
_MAX_TRACE_PARTS = 8
_SAFE_COMMAND_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")


@dataclass(frozen=True)
class _FlowValue:
    origin_function: str | None = None
    origin_line: int | None = None
    trace: tuple[str, ...] = ()
    contextual: bool = False
    callable_handle: bool = False
    callable_arity: int | None = None
    callable_return: _FlowValue | None = None
    callable_name: str | None = None

    @property
    def tainted(self) -> bool:
        return self.origin_function is not None and self.origin_line is not None


@dataclass(frozen=True)
class _Scope:
    statements: tuple[Node, ...]
    shadowed: frozenset[str]
    protected_shadowed: frozenset[str]
    parameters: frozenset[str]


def _node_text(node: Node) -> str:
    value = node.text
    return value.decode("utf-8", "replace") if value is not None else ""


def _walk(root: Node) -> Iterable[Node]:
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


def _function_name(node: Node) -> str | None:
    name = node.child_by_field_name("name")
    return _node_text(name) if name is not None else None


def _function_arguments(node: Node) -> set[str]:
    names: set[str] = set()
    for child in node.named_children:
        if child.type not in {"function_arguments", "function_output"}:
            continue
        names.update(_node_text(item) for item in _walk(child) if item.type == "identifier")
    return names


def _function_parameters(node: Node) -> set[str]:
    return {
        _node_text(item)
        for child in node.named_children
        if child.type == "function_arguments"
        for item in _walk(child)
        if item.type == "identifier"
    }


def _all_defined_function_names(root: Node) -> set[str]:
    names: set[str] = set()
    for node in _walk(root):
        if node.type == "function_definition":
            name = _function_name(node)
            if name is not None:
                names.add(name)
    return names


def _scopes(root: Node) -> tuple[_Scope, ...]:
    project_shadowed = _all_defined_function_names(root)
    scopes: list[_Scope] = []

    def add_script(statements: list[Node]) -> None:
        if statements:
            protected = frozenset(project_shadowed)
            scopes.append(_Scope(tuple(statements), protected, protected, frozenset()))

    def visit(node: Node) -> None:
        if node.type == "source_file":
            statements: list[Node] = []
            for child in node.named_children:
                if child.type in {"function_definition", "class_definition"}:
                    add_script(statements)
                    statements = []
                    visit(child)
                elif child.type == "comment":
                    continue
                else:
                    statements.append(child)
            add_script(statements)
            return

        if node.type == "function_definition":
            block = next((child for child in node.named_children if child.type == "block"), None)
            if block is None:
                return
            parameters = _function_parameters(node)
            params = _function_arguments(node)
            function_name = _function_name(node)
            if function_name is not None:
                params.add(function_name)
            params.update(project_shadowed)
            function_statements: list[Node] = []
            for child in block.named_children:
                if child.type in {"function_definition", "class_definition"}:
                    if function_statements:
                        protected = frozenset(params)
                        scopes.append(
                            _Scope(
                                tuple(function_statements),
                                protected,
                                protected,
                                frozenset(parameters),
                            )
                        )
                        function_statements = []
                    visit(child)
                else:
                    function_statements.append(child)
            if function_statements:
                protected = frozenset(params)
                scopes.append(
                    _Scope(tuple(function_statements), protected, protected, frozenset(parameters))
                )
            return

        if node.type == "class_definition":
            for child in node.named_children:
                if child.type == "methods":
                    for method in child.named_children:
                        if method.type == "function_definition":
                            visit(method)

    visit(root)
    return tuple(scopes)


def _call_arguments(node: Node) -> tuple[Node, ...]:
    arguments = next((child for child in node.named_children if child.type == "arguments"), None)
    return tuple(arguments.named_children) if arguments is not None else ()


def _string_literal(node: Node) -> str | None:
    if node.type not in _STRING_TYPES:
        return None
    raw = _node_text(node)
    if len(raw) < 2 or raw[0] not in {"'", '"'} or raw[-1] != raw[0]:
        return None
    delimiter = raw[0]
    return raw[1:-1].replace(delimiter * 2, delimiter)


def _static_string_values(node: Node) -> tuple[str, ...] | None:
    values: list[str] = []
    stack = [node]
    while stack:
        item = stack.pop()
        if item.type in _STRING_TYPES:
            value = _string_literal(item)
            if value is None:
                return None
            values.append(value)
            continue
        if item.is_named and item.type not in _STATIC_CONTAINERS:
            return None
        stack.extend(reversed(item.named_children))
    return tuple(values) if values else None


def _append_trace(value: _FlowValue, step: str) -> _FlowValue:
    if (not value.tainted and not value.contextual) or step in value.trace:
        return value
    return _FlowValue(
        value.origin_function,
        value.origin_line,
        (*value.trace[-(_MAX_TRACE_PARTS - 1) :], step),
        value.contextual,
        value.callable_handle,
        value.callable_arity,
        value.callable_return,
        value.callable_name,
    )


def _combine(values: tuple[_FlowValue, ...], step: str | None = None) -> _FlowValue:
    origin = next((value for value in values if value.tainted), None)
    contextual = any(value.contextual for value in values)
    callable_values = tuple(value for value in values if value.callable_handle)
    callable_handle = bool(callable_values)
    single_callable = callable_values[0] if len(values) == len(callable_values) == 1 else None
    flows = tuple(
        value for value in values if value.tainted or value.contextual or value.callable_handle
    )
    if not flows:
        return _FlowValue()
    trace: list[str] = []
    for value in flows:
        for item in value.trace:
            if item not in trace:
                trace.append(item)
    if step is not None and step not in trace:
        trace.append(step)
    return _FlowValue(
        origin.origin_function if origin is not None else None,
        origin.origin_line if origin is not None else None,
        tuple(trace[-_MAX_TRACE_PARTS:]),
        contextual,
        callable_handle,
        single_callable.callable_arity if single_callable is not None else None,
        single_callable.callable_return if single_callable is not None else None,
        single_callable.callable_name if single_callable is not None else None,
    )


def _sink_argument_index(name: str, rule_id: str) -> int | None:
    if name not in MATLAB_SINKS[rule_id]:
        return None
    return 1 if rule_id == MAT002_ID and name == "evalin" else 0


def _callable_is_rule_relevant(value: _FlowValue, rule: RuleDefinition) -> bool:
    current = value
    while current.callable_handle:
        if current.contextual or current.callable_name in (
            MATLAB_SOURCE_CALLS | MATLAB_SINKS[rule.id] | _DYNAMIC_DISPATCH
        ):
            return True
        returned = current.callable_return
        if returned is None:
            return False
        if returned.tainted:
            return True
        current = returned
    return False


def _record_sink_call(
    call_name: str,
    values: tuple[_FlowValue, ...],
    line: int,
    rule: RuleDefinition,
    source: SourceFile,
    findings: list[Finding],
    limitations: set[str],
) -> bool:
    sink_index = _sink_argument_index(call_name, rule.id)
    if sink_index is None:
        return False
    if len(values) > sink_index:
        flow = values[sink_index]
        if flow.contextual:
            limitations.add("unsupported-syntax")
        if flow.tainted:
            path = " -> ".join(flow.trace[-5:])
            evidence = (
                f"{flow.origin_function}() at line {flow.origin_line} reaches "
                f"{call_name}() at line {line} through {path}; no supported safe boundary "
                "was found."
            )
            findings.append(rule.finding(source, line, evidence))
    return True


def _command_name(node: Node) -> str | None:
    if node.type != "command" or not node.named_children:
        return None
    first = node.named_children[0]
    return _node_text(first)


def _mark_related_call(node: Node, rule_id: str, shadowed: set[str]) -> bool:
    if node.type == "function_call":
        name = _function_name(node)
        if name is None or name in shadowed:
            return False
        return (
            name in MATLAB_SOURCE_CALLS
            or name in MATLAB_SINKS[rule_id]
            or name in _DYNAMIC_DISPATCH
        )
    command = _command_name(node)
    return command in MATLAB_SOURCE_CALLS or command in MATLAB_SINKS[rule_id]


def _evaluate(
    node: Node,
    environment: dict[str, _FlowValue],
    shadowed: set[str],
    rule: RuleDefinition,
    source: SourceFile,
    findings: list[Finding],
    limitations: set[str],
    depth: int = 0,
) -> _FlowValue:
    if depth > _MAX_EXPRESSION_DEPTH:
        limitations.add("resource-limit")
        return _FlowValue()

    if node.type == "identifier":
        name = _node_text(node)
        if name not in environment:
            line = node.start_point.row + 1
            return _FlowValue(trace=(f"unresolved:{name}@{line}",), contextual=True)
        return _append_trace(environment[name], f"{name}@{node.start_point.row + 1}")

    if node.type in _STRING_TYPES or node.type in {"number", "boolean"}:
        return _FlowValue()

    if node.type == "function_call":
        call_name = _function_name(node)
        arguments = _call_arguments(node)
        values = tuple(
            _evaluate(arg, environment, shadowed, rule, source, findings, limitations, depth + 1)
            for arg in arguments
        )
        if call_name is None:
            return _combine(values)
        line = node.start_point.row + 1

        if call_name in environment and environment[call_name].callable_handle:
            function_value = environment[call_name]
            if function_value.callable_return is not None and function_value.callable_arity == len(
                arguments
            ):
                return _append_trace(function_value.callable_return, f"{call_name}()@{line}")
            if function_value.callable_name in MATLAB_SOURCE_CALLS:
                return _FlowValue(
                    function_value.callable_name,
                    line,
                    (f"{function_value.callable_name}()@{line}",),
                )
            if function_value.callable_name is not None and _record_sink_call(
                function_value.callable_name,
                values,
                line,
                rule,
                source,
                findings,
                limitations,
            ):
                return _FlowValue()
            limitations.add("unsupported-syntax")
            flow = _combine(values, f"{call_name}()@{line}")
            return _FlowValue(
                flow.origin_function,
                flow.origin_line,
                flow.trace,
                contextual=True,
                callable_handle=flow.callable_handle,
            )

        if call_name in environment and environment[call_name].contextual:
            if any(value.tainted or value.contextual for value in values):
                limitations.add("unsupported-syntax")
            flow = _combine((*values, environment[call_name]), f"{call_name}()@{line}")
            return _FlowValue(
                flow.origin_function,
                flow.origin_line,
                flow.trace or (f"unknown-callable-return:{call_name}@{line}",),
                contextual=True,
            )

        if call_name in MATLAB_SOURCE_CALLS and call_name not in shadowed:
            return _FlowValue(call_name, line, (f"{call_name}()@{line}",))

        sink_index = _sink_argument_index(call_name, rule.id)
        if sink_index is not None and call_name in shadowed:
            if len(values) > sink_index:
                flow = values[sink_index]
                if flow.tainted or flow.contextual:
                    limitations.add("unsupported-syntax")
            flow = _combine(values, f"{call_name}()@{line}")
            return _FlowValue(
                flow.origin_function,
                flow.origin_line,
                flow.trace or (f"shadowed-call-return:{call_name}@{line}",),
                contextual=True,
            )

        if sink_index is not None and call_name not in shadowed:
            _record_sink_call(call_name, values, line, rule, source, findings, limitations)
            return _FlowValue()

        if call_name in _DYNAMIC_DISPATCH and call_name not in shadowed:
            if call_name == "feval" and values and values[0].callable_handle:
                function_value = values[0]
                if (
                    function_value.callable_return is not None
                    and function_value.callable_arity == len(arguments) - 1
                ):
                    return _append_trace(function_value.callable_return, f"feval()@{line}")
                if function_value.callable_name in MATLAB_SOURCE_CALLS:
                    return _FlowValue(
                        function_value.callable_name,
                        line,
                        (f"{function_value.callable_name}()@{line}",),
                    )
                if function_value.callable_name is not None and _record_sink_call(
                    function_value.callable_name,
                    values[1:],
                    line,
                    rule,
                    source,
                    findings,
                    limitations,
                ):
                    return _FlowValue()
                limitations.add("unsupported-syntax")
                return _FlowValue(contextual=True, trace=(f"feval()@{line}",))
            if any(value.tainted or value.contextual or value.callable_handle for value in values):
                limitations.add("unsupported-syntax")
                return _FlowValue()
            return _FlowValue(
                trace=(f"dynamic-dispatch:{call_name}@{line}",),
                contextual=True,
                callable_handle=call_name == "str2func",
            )
        if call_name in {"eval", "evalin"} and call_name not in shadowed:
            limitations.add("unsupported-syntax")

        if call_name == "validatestring" and rule.id == MAT001_ID and call_name not in shadowed:
            if values and (values[0].tainted or values[0].contextual) and len(arguments) > 1:
                choices = _static_string_values(arguments[1])
                if choices and all(_SAFE_COMMAND_TOKEN.fullmatch(item) for item in choices):
                    return _FlowValue()

        if call_name in _BOOLEAN_PREDICATES and call_name not in shadowed:
            return _FlowValue()

        if any(value.callable_handle for value in values):
            if any(_callable_is_rule_relevant(value, rule) for value in values):
                limitations.add("unsupported-syntax")
            without_callable_identity = tuple(
                _FlowValue(
                    value.origin_function,
                    value.origin_line,
                    value.trace,
                    contextual=value.contextual,
                )
                for value in values
            )
            flow = _combine(without_callable_identity, f"{call_name}()@{line}")
            return _FlowValue(
                flow.origin_function,
                flow.origin_line,
                flow.trace or (f"unknown-callable-return:{call_name}@{line}",),
                contextual=True,
                callable_handle=True,
            )

        flow = _combine(values, f"{call_name}()@{line}")
        if call_name in _VALUE_PRESERVING_CALLS and call_name not in shadowed:
            return flow
        return _FlowValue(
            flow.origin_function,
            flow.origin_line,
            flow.trace or (f"unknown-call-return:{call_name}@{line}",),
            contextual=True,
        )

    if node.type == "binary_operator":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        operator = next(
            (
                _node_text(child)
                for child in node.children
                if not child.is_named and child.type.strip()
            ),
            "",
        )
        left_value = (
            _evaluate(left, environment, shadowed, rule, source, findings, limitations, depth + 1)
            if left is not None
            else _FlowValue()
        )
        right_value = (
            _evaluate(right, environment, shadowed, rule, source, findings, limitations, depth + 1)
            if right is not None
            else _FlowValue()
        )
        if operator == "+":
            return _combine((left_value, right_value), f"+@{node.start_point.row + 1}")
        return _FlowValue()

    if node.type in {"parentheses", "matrix", "cell", "array"}:
        values = tuple(
            _evaluate(child, environment, shadowed, rule, source, findings, limitations, depth + 1)
            for child in node.named_children
        )
        return _combine(values, f"{node.type}@{node.start_point.row + 1}")

    if node.type == "field_expression":
        field = node.child_by_field_name("field")
        if field is not None and field.type == "function_call":
            object_node = node.child_by_field_name("object")
            values = (
                (
                    _evaluate(
                        object_node,
                        environment,
                        shadowed,
                        rule,
                        source,
                        findings,
                        limitations,
                        depth + 1,
                    ),
                )
                if object_node is not None
                else ()
            )
            values += tuple(
                _evaluate(
                    argument, environment, shadowed, rule, source, findings, limitations, depth + 1
                )
                for argument in _call_arguments(field)
            )
            method_name = _function_name(field)
            if method_name in MATLAB_SINKS[rule.id] and any(
                value.tainted or value.contextual for value in values
            ):
                limitations.add("unsupported-syntax")
            return _combine(values, f"method:{method_name or 'unknown'}@{node.start_point.row + 1}")

    if node.type in {"function_definition", "class_definition"}:
        return _FlowValue()

    if node.type == "handle_operator":
        handle_node = next(iter(node.named_children), None)
        handle_name = _node_text(handle_node) if handle_node is not None else ""
        if handle_name in shadowed:
            return _FlowValue(contextual=True, callable_handle=True)
        return _FlowValue(callable_handle=True, callable_name=handle_name or None)

    if node.type == "lambda":
        argument_node = next(
            (child for child in node.named_children if child.type == "arguments"), None
        )
        parameters = (
            {_node_text(item) for item in _walk(argument_node) if item.type == "identifier"}
            if argument_node is not None
            else set()
        )
        lambda_environment = environment.copy()
        lambda_shadowed = set(shadowed)
        for name in parameters:
            lambda_environment[name] = _FlowValue(
                trace=(f"lambda-parameter:{name}",), contextual=True
            )
            lambda_shadowed.add(name)
        body = node.child_by_field_name("expression")
        body_value = _FlowValue()
        if body is not None:
            body_value = _evaluate(
                body,
                lambda_environment,
                lambda_shadowed,
                rule,
                source,
                findings,
                limitations,
                depth + 1,
            )
        return _FlowValue(
            trace=body_value.trace,
            callable_handle=True,
            callable_arity=len(parameters),
            callable_return=body_value,
        )

    values = tuple(
        _evaluate(child, environment, shadowed, rule, source, findings, limitations, depth + 1)
        for child in node.named_children
    )
    return _combine(values)


def _statement_relevant(node: Node, rule_id: str, shadowed: set[str]) -> bool:
    return any(_mark_related_call(item, rule_id, shadowed) for item in _walk(node))


def _clear_command(
    node: Node,
    environment: dict[str, _FlowValue],
    shadowed: set[str],
    protected_shadowed: frozenset[str],
) -> bool:
    if _command_name(node) != "clear":
        return False
    arguments = node.named_children[1:]
    if not arguments:
        environment.clear()
        shadowed.intersection_update(protected_shadowed)
        return True
    names = {part.strip(" ,;{}[]'\\\"") for item in arguments for part in _node_text(item).split()}
    if "all" in names or "variables" in names:
        environment.clear()
        shadowed.intersection_update(protected_shadowed)
    else:
        for name in names:
            environment.pop(name, None)
            if name not in protected_shadowed:
                shadowed.discard(name)
    return True


def _analyze_scope(
    scope: _Scope,
    rule: RuleDefinition,
    source: SourceFile,
    findings: list[Finding],
    limitations: set[str],
) -> None:
    environment: dict[str, _FlowValue] = {
        name: _FlowValue(trace=(f"parameter:{name}",), contextual=True) for name in scope.parameters
    }
    shadowed = set(scope.shadowed)
    for statement in scope.statements:
        if statement.type in {"ERROR"} or statement.is_missing or statement.has_error:
            environment.clear()
            continue
        if _clear_command(statement, environment, shadowed, scope.protected_shadowed):
            continue
        if statement.type == "assignment":
            right = statement.child_by_field_name("right")
            left = statement.child_by_field_name("left")
            value = (
                _evaluate(right, environment, shadowed, rule, source, findings, limitations)
                if right is not None
                else _FlowValue()
            )
            if left is not None and left.type == "identifier":
                name = _node_text(left)
                environment[name] = value
                if name in MATLAB_SOURCE_CALLS or name in MATLAB_SINKS[rule.id]:
                    shadowed.add(name)
            else:
                if _statement_relevant(statement, rule.id, shadowed):
                    limitations.add("unsupported-syntax")
                environment.clear()
            continue
        if statement.type == "function_call":
            _evaluate(statement, environment, shadowed, rule, source, findings, limitations)
            if any(
                node.type == "function_call"
                and _function_name(node) in {"eval", "evalin"}
                and _function_name(node) not in shadowed
                for node in _walk(statement)
            ):
                environment.clear()
            continue
        if statement.type == "command":
            command = _command_name(statement)
            if command is not None and (
                command in MATLAB_SINKS[rule.id] or command in MATLAB_SOURCE_CALLS
            ):
                limitations.add("unsupported-syntax")
            elif _statement_relevant(statement, rule.id, shadowed):
                limitations.add("unsupported-syntax")
            environment.clear()
            continue
        if _statement_relevant(statement, rule.id, shadowed):
            limitations.add("unsupported-syntax")
        environment.clear()


def _partial_result(
    source: SourceFile,
    tree: Tree,
    parsed: ParseResult[Tree],
    limitations: set[str],
) -> ParseResult[Tree]:
    if not limitations:
        return parsed
    reason: ParseReason = (
        "resource-limit" if "resource-limit" in limitations else "unsupported-syntax"
    )
    diagnostic = ParseDiagnostic(
        path=source.path,
        parser=PARSER_NAME,
        status="partial",
        reason=reason,
        error_count=len(limitations),
        recovered_regions=None,
    )
    diagnostics = (*parsed.diagnostics, diagnostic)
    return ParseResult.partial(
        PARSER_NAME,
        tree,
        diagnostics,
        diagnostics_omitted=parsed.diagnostics_omitted,
    )


def _scan_matlab(source: SourceFile, rule: RuleDefinition) -> RuleScanOutput:
    parsed = parse_matlab(source)
    if parsed.status == "unparseable":
        raise RuleInputError("MATLAB source could not be parsed", parse_result=parsed)
    if parsed.value is None:
        return RuleScanOutput((), parsed)

    findings: list[Finding] = []
    limitations: set[str] = set()
    for scope in _scopes(parsed.value.root_node):
        _analyze_scope(scope, rule, source, findings, limitations)
    result = _partial_result(source, parsed.value, parsed, limitations)
    return RuleScanOutput(tuple(findings), result)


def _is_matlab_path(source: SourceFile) -> bool:
    return PurePosixPath(source.path.replace("\\", "/")).suffix.casefold() == ".m"


MAT001 = RuleDefinition(
    id=MAT001_ID,
    title="MATLAB external input reaches an operating-system command",
    severity="high",
    confidence="medium",
    category="software-process-execution",
    explanation=(
        "A locally tracked input value reaches system, unix, or dos in a supported MATLAB "
        "intraprocedural flow. FUSE does not prove that the input is attacker-controlled or "
        "that the command executes."
    ),
    potential_impact=(
        "If an attacker can control the input and the function is invoked, shell interpretation "
        "may allow unintended operating-system commands."
    ),
    remediation=(
        "Keep the command fixed. Use a narrow literal allowlist for any selected value and avoid "
        "building a shell command from external input."
    ),
    scanner=_scan_matlab,
    parser_name=PARSER_NAME,
    parse_prefilter=_is_matlab_path,
    prefilter=_is_matlab_path,
    references=("https://cwe.mitre.org/data/definitions/78.html",),
)

MAT002 = RuleDefinition(
    id=MAT002_ID,
    title="MATLAB external input reaches dynamic code evaluation",
    severity="high",
    confidence="medium",
    category="software-dynamic-evaluation",
    explanation=(
        "A locally tracked input value reaches eval or evalin in a supported MATLAB "
        "intraprocedural flow. FUSE does not prove that the input is attacker-controlled or "
        "that the call executes."
    ),
    potential_impact=(
        "If an attacker can control the input and the call is invoked, dynamic evaluation may "
        "execute unintended MATLAB code."
    ),
    remediation=(
        "Avoid eval and evalin for input handling. Parse structured data or dispatch through a "
        "fixed allowlist of operations."
    ),
    scanner=_scan_matlab,
    parser_name=PARSER_NAME,
    parse_prefilter=_is_matlab_path,
    prefilter=_is_matlab_path,
    references=("https://cwe.mitre.org/data/definitions/95.html",),
)

RULES = (MAT001, MAT002)
