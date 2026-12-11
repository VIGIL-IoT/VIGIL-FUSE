"""Lower a small, explicit SystemVerilog subset from FUSE-owned RTL tokens."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import TypeAlias

from .formal_validation import (
    BooleanExpression,
    GuardedAssignment,
    MAX_FORMAL_ASSIGNMENTS,
    TransitionSystem,
)
from .rtl_ir import RTLToken, RTLUnitSyntax

_PORT_DIRECTIONS = {"input", "output"}
_PORT_TYPES = {"logic", "reg", "bit", "wire", "tri"}
_QUALIFIERS = {"signed", "unsigned", "var", "const"}
_DECLARATION_TYPES = {"logic", "reg", "bit"}
_LITERAL = re.compile(r"(?:[01]|'[01]|1'[sS]?[bB][01])\Z")


@dataclass(frozen=True)
class _Assignment:
    target: str
    value: BooleanExpression
    line: int


@dataclass(frozen=True)
class _Block:
    statements: tuple[_Statement, ...]


@dataclass(frozen=True)
class _If:
    condition: BooleanExpression
    consequent: _Statement
    alternate: _Statement | None


_Statement: TypeAlias = _Assignment | _Block | _If


class _TokenCursor:
    def __init__(self, tokens: tuple[RTLToken, ...], position: int = 0) -> None:
        self.tokens = tokens
        self.position = position

    def peek(self, offset: int = 0) -> str | None:
        index = self.position + offset
        return self.tokens[index].text if 0 <= index < len(self.tokens) else None

    def take(self) -> RTLToken:
        if self.position >= len(self.tokens):
            raise ValueError("RTL statement ended unexpectedly")
        token = self.tokens[self.position]
        self.position += 1
        return token

    def expect(self, text: str) -> RTLToken:
        token = self.take()
        if token.text != text:
            raise ValueError(f"Expected {text!r} in supported RTL, got {token.text!r}")
        return token

    def accept(self, text: str) -> bool:
        if self.peek() != text:
            return False
        self.position += 1
        return True


class _ExpressionParser:
    def __init__(self, tokens: tuple[RTLToken, ...]) -> None:
        self.cursor = _TokenCursor(tokens)
        self.depth = 0

    def parse(self) -> BooleanExpression:
        if not self.cursor.tokens:
            raise ValueError("RTL expression is empty or unsupported")
        result = self._parse_binary(1)
        if self.cursor.peek() is not None:
            raise ValueError(f"Unsupported RTL expression token {self.cursor.peek()!r}")
        return result

    def _parse_binary(self, minimum_precedence: int) -> BooleanExpression:
        left = self._parse_atom()
        precedence = {"||": 1, "&&": 2, "==": 3, "!=": 3}
        while (operator := self.cursor.peek()) in precedence:
            operator_precedence = precedence[operator]
            if operator_precedence < minimum_precedence:
                break
            self.cursor.take()
            right = self._parse_binary(operator_precedence + 1)
            if operator == "||":
                left = _or(left, right)
            elif operator == "&&":
                left = _and(left, right)
            else:
                equivalent = _equality(left, right)
                left = equivalent if operator == "==" else _not(equivalent)
        return left

    def _parse_atom(self) -> BooleanExpression:
        self.depth += 1
        if self.depth > 64:
            raise ValueError("RTL expression nesting exceeds the formal limit")
        try:
            if self.cursor.accept("!"):
                return _not(self._parse_atom())
            if self.cursor.accept("("):
                expression = self._parse_binary(1)
                self.cursor.expect(")")
                return expression
            token = self.cursor.take()
            folded = token.text.casefold()
            if _LITERAL.fullmatch(folded):
                return BooleanExpression.constant(folded in {"1", "'1", "1'b1", "1'sb1"})
            if token.kind == "identifier" and token.text not in _RTL_KEYWORDS:
                return BooleanExpression.signal(token.text)
            raise ValueError(f"Unsupported RTL expression token {token.text!r}")
        finally:
            self.depth -= 1


_RTL_KEYWORDS = {
    "always",
    "always_comb",
    "always_ff",
    "always_latch",
    "begin",
    "bit",
    "case",
    "else",
    "end",
    "endcase",
    "endfunction",
    "endgenerate",
    "endmodule",
    "endtask",
    "if",
    "input",
    "logic",
    "module",
    "output",
    "posedge",
    "negedge",
    "or",
    "reg",
    "wire",
}


def _and(left: BooleanExpression, right: BooleanExpression) -> BooleanExpression:
    return BooleanExpression.conjunction(left, right)


def _or(left: BooleanExpression, right: BooleanExpression) -> BooleanExpression:
    return BooleanExpression.disjunction(left, right)


def _not(expression: BooleanExpression) -> BooleanExpression:
    if expression.op == "constant":
        return BooleanExpression.constant(not expression.constant_value)
    if expression.op == "not":
        return expression.operands[0]
    return BooleanExpression.negate(expression)


def _equality(left: BooleanExpression, right: BooleanExpression) -> BooleanExpression:
    if right.op == "constant":
        return left if right.constant_value else _not(left)
    if left.op == "constant":
        return right if left.constant_value else _not(right)
    return _or(_and(left, right), _and(_not(left), _not(right)))


def _split_top_level(
    tokens: tuple[RTLToken, ...], delimiter: str
) -> tuple[tuple[RTLToken, ...], ...]:
    parts: list[tuple[RTLToken, ...]] = []
    current: list[RTLToken] = []
    depth = 0
    for token in tokens:
        if token.text in {"(", "[", "{"}:
            depth += 1
        elif token.text in {")", "]", "}"}:
            depth -= 1
            if depth < 0:
                raise ValueError("RTL declaration delimiters are unbalanced")
        if token.text == delimiter and depth == 0:
            parts.append(tuple(current))
            current.clear()
        else:
            current.append(token)
    if depth != 0:
        raise ValueError("RTL declaration delimiters are unbalanced")
    parts.append(tuple(current))
    return tuple(parts)


def _ports(unit: RTLUnitSyntax) -> tuple[dict[str, tuple[str, bool]], set[str]]:
    header = unit.header
    if not header:
        raise ValueError("ANSI module ports are required for formal RTL")
    if any(token.text == "#" for token in header):
        raise ValueError("Parameterized RTL modules are unsupported")
    if header[0].text != "(":
        raise ValueError("ANSI module ports are required for formal RTL")
    nesting = 0
    end = None
    for index, token in enumerate(header):
        if token.text == "(":
            nesting += 1
        elif token.text == ")":
            nesting -= 1
            if nesting == 0:
                end = index
                break
    if end is None or end != len(header) - 1:
        raise ValueError("Module port list is unsupported")
    if any(token.conditional for token in header):
        raise ValueError("Conditional RTL tokens are unsupported")
    ports: dict[str, tuple[str, bool]] = {}
    directions: set[str] = set()
    current_direction: str | None = None
    current_packed = False
    current_signed = False
    for part in _split_top_level(header[1:-1], ","):
        if not part:
            raise ValueError("Empty module port declarations are unsupported")
        words = [token.text for token in part]
        direction_positions = [
            index for index, word in enumerate(words) if word in _PORT_DIRECTIONS
        ]
        if direction_positions:
            if direction_positions[0] != 0 or len(direction_positions) > 1:
                raise ValueError("Unsupported RTL port declaration")
            current_direction = words[0]
            current_packed = False
            current_signed = False
        if current_direction is None:
            raise ValueError("Every module port must declare its direction")
        if any(word in {"inout", "ref", "interface"} for word in words):
            raise ValueError("Only input and output ports are supported")
        has_packed_width = "[" in words
        if has_packed_width:
            current_packed = True
        if "signed" in words:
            current_signed = True
        if "unsigned" in words:
            current_signed = False
        if current_signed:
            raise ValueError("Signed RTL ports are unsupported")
        names = [
            token.text
            for token in part
            if token.kind == "identifier"
            and token.text not in _PORT_DIRECTIONS | _PORT_TYPES | _QUALIFIERS
        ]
        if has_packed_width:
            open_index = words.index("[")
            close_index = words.index("]", open_index + 1) if "]" in words[open_index + 1 :] else -1
            if close_index < 0:
                raise ValueError("Malformed packed port width")
            names = [
                token.text
                for index, token in enumerate(part)
                if index > close_index
                and token.kind == "identifier"
                and token.text not in _PORT_DIRECTIONS | _PORT_TYPES | _QUALIFIERS
            ]
        if len(names) != 1:
            raise ValueError("Unsupported or ambiguous RTL port declaration")
        name = names[0]
        if name in ports:
            raise ValueError("Duplicate RTL port declaration")
        ports[name] = (current_direction, not current_packed)
        if current_direction == "input":
            directions.add(name)
    return ports, directions


def _module_declarations(tokens: tuple[RTLToken, ...]) -> dict[str, bool]:
    """Parse only simple signal declarations before the supported process."""
    cursor = _TokenCursor(tokens)
    declarations: dict[str, bool] = {}
    while cursor.peek() is not None:
        declaration_type = cursor.take().text
        if declaration_type not in _DECLARATION_TYPES:
            raise ValueError("Unsupported module item or declaration before always_ff")

        packed = False
        while cursor.peek() in _QUALIFIERS:
            qualifier = cursor.take().text
            if qualifier == "signed":
                raise ValueError("Signed RTL declarations are unsupported")
        if cursor.accept("["):
            packed = True
            depth = 1
            while depth:
                token = cursor.take()
                if token.text == "[":
                    depth += 1
                elif token.text == "]":
                    depth -= 1
        while cursor.peek() in _QUALIFIERS:
            qualifier = cursor.take().text
            if qualifier == "signed":
                raise ValueError("Signed RTL declarations are unsupported")

        while True:
            name = cursor.take()
            if name.kind != "identifier" or name.text in _RTL_KEYWORDS:
                raise ValueError("Unsupported module signal declaration")
            if name.text in declarations:
                raise ValueError("Duplicate module signal declaration")
            declarations[name.text] = not packed
            if cursor.accept(","):
                continue
            cursor.expect(";")
            break
    return declarations


def _take_parenthesized(cursor: _TokenCursor) -> tuple[RTLToken, ...]:
    cursor.expect("(")
    start = cursor.position
    depth = 1
    while cursor.position < len(cursor.tokens):
        token = cursor.take()
        if token.text == "(":
            depth += 1
        elif token.text == ")":
            depth -= 1
            if depth == 0:
                return cursor.tokens[start : cursor.position - 1]
    raise ValueError("RTL condition has unbalanced parentheses")


def _parse_statement(cursor: _TokenCursor, *, nesting: int = 0) -> _Statement:
    if nesting > 64:
        raise ValueError("RTL statement nesting exceeds the formal limit")
    if cursor.accept("begin"):
        if cursor.accept(":"):
            raise ValueError("Named RTL statement blocks are unsupported")
        statements: list[_Statement] = []
        while cursor.peek() != "end":
            if cursor.peek() is None:
                raise ValueError("RTL begin block has no matching end")
            statements.append(_parse_statement(cursor, nesting=nesting + 1))
            if len(statements) > MAX_FORMAL_ASSIGNMENTS:
                raise ValueError("Formal assignment limit exceeded")
        cursor.expect("end")
        return _Block(tuple(statements))
    if cursor.accept("if"):
        condition_tokens = _take_parenthesized(cursor)
        condition = _ExpressionParser(condition_tokens).parse()
        consequent = _parse_statement(cursor, nesting=nesting + 1)
        alternate = _parse_statement(cursor, nesting=nesting + 1) if cursor.accept("else") else None
        return _If(condition, consequent, alternate)
    target = cursor.take()
    if target.kind != "identifier" or target.text in _RTL_KEYWORDS:
        raise ValueError(f"Unsupported RTL statement token {target.text!r}")
    cursor.expect("<=")
    expression_tokens: list[RTLToken] = []
    depth = 0
    while cursor.peek() is not None:
        text = cursor.peek()
        if text == ";" and depth == 0:
            break
        token = cursor.take()
        if token.text in {"(", "[", "{"}:
            depth += 1
        elif token.text in {")", "]", "}"}:
            depth -= 1
            if depth < 0:
                raise ValueError("RTL assignment expression delimiters are unbalanced")
        expression_tokens.append(token)
    if depth != 0:
        raise ValueError("RTL assignment expression delimiters are unbalanced")
    cursor.expect(";")
    expression = _ExpressionParser(tuple(expression_tokens)).parse()
    return _Assignment(target.text, expression, target.location.line)


def _first_statement(statement: _Statement) -> _Statement:
    current = statement
    while isinstance(current, _Block):
        if not current.statements:
            raise ValueError("The RTL process is empty")
        if len(current.statements) != 1:
            raise ValueError(
                "The always_ff process must contain a single reset-controlled statement"
            )
        current = current.statements[0]
    return current


def _reset_assignment(statement: _Statement) -> bool:
    if isinstance(statement, _Block):
        assignments = tuple(item for item in statement.statements if isinstance(item, _Assignment))
        if not assignments or len(assignments) != len(statement.statements):
            raise ValueError("Reset branch must directly assign the target to a constant")
    elif isinstance(statement, _Assignment):
        assignments = (statement,)
    else:
        raise ValueError("Reset branch must directly assign the target to a constant")
    if len({item.value.constant_value for item in assignments}) != 1 or any(
        item.value.op != "constant" for item in assignments
    ):
        raise ValueError("Reset must assign one constant target value")
    return assignments[0].value.constant_value is True


def _reset_condition(expression: BooleanExpression) -> tuple[str, bool] | None:
    if expression.op == "signal" and expression.signal_name is not None:
        return expression.signal_name, True
    if (
        expression.op == "not"
        and expression.operands[0].op == "signal"
        and expression.operands[0].signal_name is not None
    ):
        return expression.operands[0].signal_name, False
    return None


def _flatten(
    statement: _Statement,
    *,
    condition: BooleanExpression,
    output: list[GuardedAssignment],
) -> None:
    if isinstance(statement, _Block):
        for child in statement.statements:
            _flatten(child, condition=condition, output=output)
        return
    if isinstance(statement, _Assignment):
        output.append(
            GuardedAssignment(
                target_signal=statement.target,
                condition=condition,
                value=statement.value,
                line=statement.line,
            )
        )
        if len(output) > MAX_FORMAL_ASSIGNMENTS:
            raise ValueError("Formal assignment limit exceeded")
        return
    _flatten(statement.consequent, condition=_and(condition, statement.condition), output=output)
    if statement.alternate is not None:
        _flatten(
            statement.alternate,
            condition=_and(condition, _not(statement.condition)),
            output=output,
        )


def _target_is_one_bit(
    ports: dict[str, tuple[str, bool]], declarations: dict[str, bool], target: str
) -> bool:
    if target in ports:
        return ports[target][1]
    return declarations.get(target, False)


def lower_rtl_transition(
    unit: RTLUnitSyntax,
    *,
    target_signal: str,
    guard_signal: str,
) -> TransitionSystem:
    """Lower one single-writer, resettable one-bit target from FUSE's RTL IR."""
    if not isinstance(unit, RTLUnitSyntax) or unit.kind != "module":
        raise ValueError("Only one SystemVerilog module can be formally lowered")
    tokens = (*unit.header, *unit.body)
    if any(token.conditional for token in tokens):
        raise ValueError("Conditional RTL tokens are unsupported")
    ports, input_ports = _ports(unit)
    if guard_signal not in input_ports:
        raise ValueError("Formal guard must be a declared input port")
    if ports.get(target_signal, ("", False))[0] == "input":
        raise ValueError("Formal target cannot be an input port")
    if any(
        token.text in {"always", "always_comb", "always_latch", "initial"} for token in unit.body
    ):
        raise ValueError("Only one always_ff process is supported")
    process_indexes = [index for index, token in enumerate(unit.body) if token.text == "always_ff"]
    if len(process_indexes) != 1:
        raise ValueError("Exactly one always_ff process is supported")
    process_index = process_indexes[0]
    declarations = _module_declarations(unit.body[:process_index])
    if set(declarations) & set(ports):
        raise ValueError("Module body declarations must not redeclare ANSI ports")
    if not _target_is_one_bit(ports, declarations, target_signal):
        raise ValueError("Formal target must be declared as a one-bit signal")
    if any(
        unit.body[index].text == "assign"
        and index + 1 < len(unit.body)
        and unit.body[index + 1].text == target_signal
        for index in range(len(unit.body))
    ):
        raise ValueError("Continuous target assignments are unsupported")

    process = _TokenCursor(unit.body, process_index)
    process.expect("always_ff")
    process.expect("@")
    event_tokens = _take_parenthesized(process)
    event_cursor = _TokenCursor(event_tokens)
    if event_cursor.take().text != "posedge":
        raise ValueError("The always_ff clock must be a posedge input")
    clock = event_cursor.take().text
    if clock not in input_ports:
        raise ValueError("The always_ff clock must be a declared input port")
    if not ports[clock][1]:
        raise ValueError("The always_ff clock must be a one-bit input")
    if any(not ports[name][1] for name in input_ports - {clock}):
        raise ValueError("Formal input ports must be one-bit signals")
    async_reset: tuple[str, bool] | None = None
    if event_cursor.accept("or"):
        edge = event_cursor.take().text
        reset_name = event_cursor.take().text
        if edge not in {"posedge", "negedge"} or reset_name not in input_ports:
            raise ValueError("Asynchronous reset event must reference an input port")
        async_reset = (reset_name, edge == "posedge")
    if event_cursor.peek() is not None:
        raise ValueError("Multiple or unsupported always_ff event controls")
    process_statement = _parse_statement(process)
    if process.peek() == ";":
        process.take()
    if process.peek() is not None:
        raise ValueError("Only one always_ff process body is supported")

    reset_if = _first_statement(process_statement)
    if not isinstance(reset_if, _If):
        raise ValueError("The first always_ff branch must initialize the target on reset")
    reset = _reset_condition(reset_if.condition)
    if reset is None or reset[0] not in input_ports or reset[0] == clock:
        raise ValueError("A recognized reset input is required in the first always_ff branch")
    reset_value = _reset_assignment(reset_if.consequent)
    if async_reset is not None and async_reset != reset:
        raise ValueError("Asynchronous reset event and reset condition do not match")

    assignments: list[GuardedAssignment] = []
    _flatten(process_statement, condition=BooleanExpression.constant(True), output=assignments)
    if not assignments:
        raise ValueError("The always_ff process has no target assignments")
    if any(assignment.target_signal != target_signal for assignment in assignments):
        raise ValueError("The supported always_ff process may assign only the target signal")
    model = TransitionSystem(
        target_signal=target_signal,
        guard_signal=guard_signal,
        input_signals=tuple(sorted(input_ports - {clock})),
        assignments=tuple(assignments),
        initial_value=reset_value,
        initial_inputs=((reset[0], reset[1]),),
    )
    from .formal_validation import _validate_model

    _validate_model(model)
    return model
