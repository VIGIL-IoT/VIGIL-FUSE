"""Bounded, optional ANTLR adapter for FUSE's parser-neutral RTL IR."""

from __future__ import annotations

import hashlib
import importlib
from importlib import metadata
import importlib.util
from dataclasses import replace
import math
from pathlib import Path
import re
import shutil
import time
from typing import Any

from ....parse_resilience import ParseDiagnostic, ParseResult
from ....rtl_ir import RTLFileIR, RTLSourceLocation, RTLToken, RTLUnitSyntax

PARSER_NAME = "antlr-systemverilog-4.13.2"
ANTLR_VERSION = "4.13.2"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_TOKENS = 200_000
_MAX_UNITS = 500
_MAX_NESTING = 256
_MAX_PARSE_SECONDS_PER_FILE = 8.0
_MAX_EXPLICIT_PARSE_SECONDS_PER_FILE = 30.0
_MAX_DIAGNOSTICS = 8
_MAX_TOKEN_TEXT = 512
_CONTROL_TOKEN_TEXT = re.compile(r"[\x00-\x1f\x7f]")
_ANTLR_JAR_SHA256 = "eae2dfa119a64327444672aff63e9ec35a20180dc5b8090b7a6ab85125df4d76"
_IDENTIFIER = re.compile(r"^(?:\\[^\s]+|[A-Za-z_$][A-Za-z0-9_$]*)$")
_NUMBER = re.compile(r"^(?:\d[\d_]*(?:'[sS]?[bBoOdDhH][\da-fA-F_xXzZ?]+)?|'[01xXzZ])$")
_UNIT_RULES = {
    "module_declaration": "module",
    "interface_declaration": "interface",
    "package_declaration": "package",
    "program_declaration": "program",
}
_BASED_NUMBER_VALUES = {
    "BINARY_BASE": "BINARY_VALUE",
    "DECIMAL_BASE": "UNSIGNED_NUMBER",
    "HEX_BASE": "HEX_VALUE",
    "OCTAL_BASE": "OCTAL_VALUE",
}


def _runtime_version() -> str | None:
    try:
        return metadata.version("antlr4-python3-runtime")
    except metadata.PackageNotFoundError:
        return None


def _generated_parser_status() -> str:
    try:
        spec = importlib.util.find_spec(
            "vigil_fuse.parsers.antlr.systemverilog.generated.SystemVerilogParser"
        )
    except (ImportError, ModuleNotFoundError, ValueError):
        spec = None
    return "AVAILABLE" if spec is not None else "MISSING"


def _generator_status() -> str:
    package_root = Path(__file__).resolve().parents[5]
    jar = package_root / "build" / "antlr-cache" / f"antlr-{ANTLR_VERSION}-complete.jar"
    if not jar.is_file():
        return "NOT_INSTALLED"
    digest = hashlib.sha256()
    size = 0
    with jar.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > 20 * 1024 * 1024:
                return "INVALID"
            digest.update(chunk)
    return "AVAILABLE" if digest.hexdigest() == _ANTLR_JAR_SHA256 else "INVALID"


def inspect_antlr_runtime() -> dict[str, dict[str, str]]:
    """Report runtime, parser, Java, and generator as independent readiness stages."""
    runtime_version = _runtime_version()
    runtime_status = (
        "MISSING"
        if runtime_version is None
        else "AVAILABLE"
        if runtime_version == ANTLR_VERSION
        else "WRONG_VERSION"
    )
    parser_status = _generated_parser_status()
    if runtime_status == "WRONG_VERSION":
        summary = "INCOMPATIBLE"
    elif runtime_status == "AVAILABLE" and parser_status == "AVAILABLE":
        summary = "AVAILABLE"
    else:
        summary = "OPTIONAL_MISSING"
    java = shutil.which("java")
    return {
        "summary": {"status": summary},
        "runtime": {"status": runtime_status, "version": runtime_version or "NOT_INSTALLED"},
        "generated_parser": {"status": parser_status, "version": ANTLR_VERSION},
        "java": {"status": "AVAILABLE" if java else "NOT_INSTALLED", "scope": "DEVELOPER_ONLY"},
        "generator": {"status": _generator_status(), "scope": "DEVELOPER_ONLY"},
    }


def _diagnostic(
    path: str,
    reason: str,
    message: str,
    *,
    status: str = "partial",
    line: int | None = None,
    column: int | None = None,
    error_count: int = 1,
    recovered_regions: int | None = None,
) -> ParseDiagnostic:
    return ParseDiagnostic(
        path=path,
        parser=PARSER_NAME,
        status=status,  # type: ignore[arg-type]
        reason=reason,  # type: ignore[arg-type]
        error_count=error_count,
        recovered_regions=recovered_regions,
        line=line,
        column=column,
        message=message,
    )


class _BoundedErrorListener:
    def __init__(self, path: str, stage: str) -> None:
        self.path = path
        self.stage = stage
        self.error_count = 0
        self.diagnostics: list[ParseDiagnostic] = []

    def syntaxError(
        self,
        recognizer: object,
        offending_symbol: object,
        line: int,
        column: int,
        message: str,
        exception: object,
    ) -> None:
        self.error_count = min(1_000_000_000, self.error_count + 1)
        if not self.diagnostics:
            self.diagnostics.append(
                _diagnostic(
                    self.path,
                    "syntax-error",
                    f"{self.stage} syntax error",
                    line=max(1, line),
                    column=max(1, column + 1),
                )
            )
        else:
            self.diagnostics[0] = replace(
                self.diagnostics[0],
                error_count=self.error_count,
            )

    def reportAmbiguity(self, *args: Any) -> None:
        return None

    def reportAttemptingFullContext(self, *args: Any) -> None:
        return None

    def reportContextSensitivity(self, *args: Any) -> None:
        return None


class _BoundedTokenSource:
    """Stop the generated lexer before CommonTokenStream can grow without bound."""

    def __init__(self, lexer: Any, limit: int, common_token_type: type[Any], eof: int) -> None:
        self.lexer = lexer
        self.limit = limit
        self.common_token_type = common_token_type
        self.eof = eof
        self.emitted = 0
        self.truncated = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self.lexer, name)

    def nextToken(self) -> Any:
        if self.emitted >= self.limit:
            if self.lexer._input.LA(1) == self.eof:
                return self.lexer.nextToken()
            self.truncated = True
            position = self.lexer._input.index
            token = self.common_token_type(
                (self.lexer, self.lexer._input), self.eof, 0, position, position - 1
            )
            token.text = "<TOKEN_LIMIT>"
            token.line = self.lexer.line
            token.column = self.lexer.column
            return token
        token = self.lexer.nextToken()
        if token.type != self.eof:
            self.emitted += 1
        return token


class _RuntimeUnavailable(Exception):
    pass


class _ParseDeadlineExceeded(Exception):
    pass


class _DeadlineTokenStream:
    """Check wall time while the generated parser requests lookahead tokens."""

    def __init__(self, stream: Any, deadline: float) -> None:
        self.stream = stream
        self.deadline = deadline
        self._lookahead_calls = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.stream, name)

    def LT(self, distance: int) -> Any:
        self._lookahead_calls += 1
        if self._lookahead_calls % 64 == 0 and time.monotonic() >= self.deadline:
            raise _ParseDeadlineExceeded
        return self.stream.LT(distance)

    def LA(self, distance: int) -> int:
        token = self.LT(distance)
        return token.type if token is not None else -1


def _max_delimiter_depth(source: str, maximum: int) -> bool:
    depth = 0
    quote = False
    escaped = False
    line_comment = False
    block_comment = False
    index = 0
    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if char == "*" and following == "/":
                block_comment = False
                index += 1
        elif quote:
            if char == '"' and not escaped:
                quote = False
            if char == "\\" and not escaped:
                escaped = True
            else:
                escaped = False
        elif char == "/" and following == "/":
            line_comment = True
            index += 1
        elif char == "/" and following == "*":
            block_comment = True
            index += 1
        elif char == '"':
            quote = True
        elif char in "([{":
            depth += 1
            if depth > maximum:
                return True
        elif char in ")]}" and depth:
            depth -= 1
        index += 1
    return False


def _token_kind(text: str, *, directive: bool = False) -> str:
    if directive:
        return "directive"
    if text.startswith('"') and text.endswith('"'):
        return "string"
    if _NUMBER.fullmatch(text) or text.isdecimal():
        return "number"
    if _IDENTIFIER.fullmatch(text):
        return "identifier"
    return "symbol"


def _make_token(
    text: str,
    path: str,
    line: int,
    column: int,
    *,
    directive: bool = False,
    conditional: bool = False,
) -> RTLToken:
    normalized = text[1:].rstrip(" \t\r\n") if text.startswith("\\") else text
    normalized = _CONTROL_TOKEN_TEXT.sub("?", normalized)
    bounded = normalized[:_MAX_TOKEN_TEXT]
    kind = _token_kind(bounded, directive=directive)
    return RTLToken(
        text=bounded or "?",
        kind=kind,
        location=RTLSourceLocation(path, max(1, line), max(1, column + 1)),
        conditional=conditional,
    )


def _coalesce_based_number_tokens(
    tokens: list[RTLToken],
    symbols: list[str],
    indexes: list[int | None],
    token_by_index: dict[int, RTLToken],
) -> tuple[list[RTLToken], dict[int, RTLToken]]:
    """Normalize ANTLR's width/base/value token sequence into one FUSE number token."""
    normalized: list[RTLToken] = []
    remapped = dict(token_by_index)
    index = 0
    while index < len(tokens):
        base_index: int | None = None
        width_index: int | None = None
        if symbols[index] == "UNSIGNED_NUMBER":
            width_index = index
            if index + 1 < len(tokens):
                base_index = index + 1
        elif symbols[index] in _BASED_NUMBER_VALUES:
            base_index = index
        if base_index is None or base_index >= len(tokens):
            normalized.append(tokens[index])
            index += 1
            continue
        base_symbol = symbols[base_index]
        value_index = base_index + 1
        expected_value = _BASED_NUMBER_VALUES.get(base_symbol)
        if (
            expected_value is None
            or value_index >= len(tokens)
            or symbols[base_index].startswith("DIRECTIVE_")
            or symbols[value_index] != expected_value
        ):
            normalized.append(tokens[index])
            index += 1
            continue
        start_index = width_index if width_index is not None else base_index
        assert start_index is not None
        parts = tokens[start_index : value_index + 1]
        if len(parts) != (3 if width_index is not None else 2) or any(
            not _tokens_are_adjacent(left, right) for left, right in zip(parts, parts[1:])
        ):
            normalized.append(tokens[index])
            index += 1
            continue
        combined_text = "".join(part.text for part in parts)
        first = parts[0]
        combined = _make_token(
            combined_text,
            first.location.path,
            first.location.line,
            first.location.column - 1,
            conditional=any(part.conditional for part in parts),
        )
        normalized.append(combined)
        for part_index in range(start_index, value_index + 1):
            token_index = indexes[part_index]
            if token_index is not None and token_index in remapped:
                remapped[token_index] = combined
        index = value_index + 1
    return normalized, remapped


def _tokens_are_adjacent(left: RTLToken, right: RTLToken) -> bool:
    return left.location.line == right.location.line and right.location.column == (
        left.location.column + len(left.text)
    )


def _find_header_semicolon(tokens: list[RTLToken], start: int) -> int | None:
    depth = {"(": 0, "[": 0, "{": 0}
    closes = {")": "(", "]": "[", "}": "{"}
    for index in range(start, len(tokens)):
        value = tokens[index].text
        if value in depth:
            depth[value] += 1
        elif value in closes:
            opening = closes[value]
            depth[opening] = max(0, depth[opening] - 1)
        elif value == ";" and not any(depth.values()):
            return index
    return None


def _unit_syntax(
    parser: Any,
    tree: Any,
    token_by_index: dict[int, RTLToken],
    *,
    path: str,
) -> tuple[tuple[RTLUnitSyntax, ...], int]:
    units: list[RTLUnitSyntax] = []
    omitted = 0
    for description in tree.description():
        if description.getChildCount() == 0:
            continue
        context = description.getChild(0)
        get_rule_index = getattr(context, "getRuleIndex", None)
        if not callable(get_rule_index):
            continue
        rule_index = get_rule_index()
        rule_name = parser.ruleNames[rule_index] if 0 <= rule_index < len(parser.ruleNames) else ""
        kind = _UNIT_RULES.get(rule_name)
        if kind is None or context.start is None or context.stop is None:
            continue
        span: list[RTLToken] = []
        previous: RTLToken | None = None
        for index in range(context.start.tokenIndex, context.stop.tokenIndex + 1):
            token = token_by_index.get(index)
            if token is not None and token is not previous:
                span.append(token)
            previous = token
        keyword_index = next(
            (
                index
                for index, token in enumerate(span)
                if token.text.casefold() in {kind, "macromodule"}
            ),
            None,
        )
        if keyword_index is None:
            continue
        name_index = keyword_index + 1
        while name_index < len(span) and span[name_index].text.casefold() in {
            "automatic",
            "static",
        }:
            name_index += 1
        while name_index < len(span) and span[name_index].kind != "identifier":
            name_index += 1
        if name_index >= len(span):
            continue
        name_token = span[name_index]
        semicolon = _find_header_semicolon(span, name_index + 1)
        if semicolon is None:
            header = tuple(span[name_index + 1 :])
            body: tuple[RTLToken, ...] = ()
        else:
            header = tuple(span[name_index + 1 : semicolon])
            terminators = {"endmodule", "endinterface", "endpackage", "endprogram"}
            body_tokens = span[semicolon + 1 :]
            if body_tokens and body_tokens[-1].text.casefold() in terminators:
                body_tokens = body_tokens[:-1]
            body = tuple(body_tokens)
        location = span[keyword_index].location
        unit = RTLUnitSyntax(kind, name_token.text, location, header, body)
        if len(units) < _MAX_UNITS:
            units.append(unit)
        else:
            omitted += 1
    return tuple(units), omitted


def _load_runtime() -> tuple[Any, Any, Any, Any, Any]:
    if _runtime_version() != ANTLR_VERSION:
        raise _RuntimeUnavailable("ANTLR Python runtime is missing or has the wrong version")
    antlr4 = importlib.import_module("antlr4")
    common_token = importlib.import_module("antlr4.Token").CommonToken
    lexer_module = importlib.import_module(
        "vigil_fuse.parsers.antlr.systemverilog.generated.SystemVerilogLexer"
    )
    parser_module = importlib.import_module(
        "vigil_fuse.parsers.antlr.systemverilog.generated.SystemVerilogParser"
    )
    return (
        antlr4,
        common_token,
        lexer_module.SystemVerilogLexer,
        parser_module.SystemVerilogParser,
        importlib.import_module("antlr4.Token").Token,
    )


def _failure(
    path: str,
    reason: str,
    message: str,
    *,
    status: str = "partial",
    line: int | None = None,
    column: int | None = None,
) -> ParseResult[RTLFileIR]:
    diagnostic = _diagnostic(
        path,
        reason,
        message,
        status=status,
        line=line,
        column=column,
    )
    if status == "unsupported":
        return ParseResult.unsupported(PARSER_NAME, (diagnostic,))
    if status == "unparseable":
        return ParseResult.unparseable(PARSER_NAME, (diagnostic,))
    return ParseResult.partial(PARSER_NAME, None, (diagnostic,))


def parse_systemverilog(
    source: str,
    path: str,
    *,
    deadline: float,
    per_file_timeout_seconds: float | None = None,
) -> ParseResult[RTLFileIR]:
    """Parse one source without preprocessing, executing target code, or unbounded recovery."""
    if per_file_timeout_seconds is None:
        timeout_seconds = _MAX_PARSE_SECONDS_PER_FILE
    elif (
        isinstance(per_file_timeout_seconds, bool)
        or not isinstance(per_file_timeout_seconds, (int, float))
        or not math.isfinite(per_file_timeout_seconds)
        or per_file_timeout_seconds <= 0
        or per_file_timeout_seconds > _MAX_EXPLICIT_PARSE_SECONDS_PER_FILE
    ):
        raise ValueError("per-file timeout must be greater than zero and no more than 30 seconds")
    else:
        timeout_seconds = float(per_file_timeout_seconds)
    if not isinstance(source, str):
        return _failure(path, "invalid-source", "source must be decoded text", status="unparseable")
    try:
        source_bytes = source.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return _failure(
            path, "invalid-source", "source is not valid UTF-8 text", status="unparseable"
        )
    if len(source_bytes) > _MAX_FILE_BYTES:
        return _failure(path, "resource-limit", "source exceeds the 2 MiB parser limit")
    if time.monotonic() >= deadline:
        return _failure(path, "resource-limit", "parser deadline expired before parsing")
    if _max_delimiter_depth(source, _MAX_NESTING):
        return _failure(path, "resource-limit", "source nesting exceeds the parser limit")
    try:
        antlr4, common_token, lexer_type, parser_type, token_type = _load_runtime()
    except _RuntimeUnavailable:
        return _failure(
            path,
            "dependency-unavailable",
            "ANTLR runtime 4.13.2 is required for the selected parser",
            status="unsupported",
        )
    except (ImportError, ModuleNotFoundError):
        return _failure(
            path,
            "dependency-unavailable",
            "ANTLR runtime or generated parser package is unavailable",
            status="unsupported",
        )

    # Generated parser import is fixed one-time initialization, not per-file parsing work.
    # Re-check the scan-wide deadline afterward before starting file work.
    parse_deadline = min(deadline, time.monotonic() + timeout_seconds)
    if time.monotonic() >= parse_deadline:
        return _failure(path, "resource-limit", "parser deadline expired before parsing")

    lexer = lexer_type(antlr4.InputStream(source))
    lexer_errors = _BoundedErrorListener(path, "lexer")
    lexer.removeErrorListeners()
    lexer.addErrorListener(lexer_errors)
    bounded_source = _BoundedTokenSource(lexer, _MAX_TOKENS, common_token, token_type.EOF)
    stream = antlr4.CommonTokenStream(bounded_source)
    parser = parser_type(_DeadlineTokenStream(stream, parse_deadline))
    parser_errors = _BoundedErrorListener(path, "parser")
    parser.removeErrorListeners()
    parser.addErrorListener(parser_errors)
    try:
        tree = parser.source_text()
    except _ParseDeadlineExceeded:
        return _failure(path, "resource-limit", "parser exceeded its per-file time limit")
    except RecursionError:
        return _failure(path, "resource-limit", "parser recursion limit reached")
    except MemoryError:
        return _failure(path, "resource-limit", "parser memory limit reached")

    parser_errors.error_count = min(
        1_000_000_000, parser_errors.error_count + lexer_errors.error_count
    )
    diagnostics = [*lexer_errors.diagnostics, *parser_errors.diagnostics][:_MAX_DIAGNOSTICS]
    file_tokens: list[RTLToken] = []
    file_symbols: list[str] = []
    file_indexes: list[int | None] = []
    directives: list[RTLToken] = []
    token_by_index: dict[int, RTLToken] = {}
    macro_depth = 0
    oversized_token = False
    source_text_tokens: list[tuple[str, int, int, bool]] = []
    for token in stream.tokens:
        if token.type == token_type.EOF:
            break
        symbolic_name = (
            lexer.symbolicNames[token.type] if 0 <= token.type < len(lexer.symbolicNames) else ""
        )
        if token.channel == lexer.COMMENTS or token.channel == token_type.HIDDEN_CHANNEL:
            continue
        if token.channel == getattr(lexer, "DIRECTIVES", -99):
            if symbolic_name.endswith("_DIRECTIVE"):
                directive_name = token.text.casefold()
                directive = _make_token(
                    "`" + directive_name,
                    path,
                    token.line,
                    token.column,
                    directive=True,
                )
                directives.append(directive)
                file_tokens.append(directive)
                file_symbols.append(f"DIRECTIVE_{symbolic_name}")
                file_indexes.append(None)
                if directive_name in {"ifdef", "ifndef"}:
                    macro_depth += 1
                elif directive_name == "endif":
                    macro_depth = max(0, macro_depth - 1)
                continue
            if symbolic_name == "SOURCE_TEXT":
                source_text_tokens.append(
                    (token.text or "", token.line, token.column, macro_depth > 0)
                )
                directives.append(
                    _make_token("source_text", path, token.line, token.column, directive=True)
                )
                continue
            if symbolic_name in {"GA", "DQ"}:
                continue
            text = token.text or ""
            directive = _make_token(
                f'"{text}"' if symbolic_name == "FILENAME" else text,
                path,
                token.line,
                token.column,
                directive=False,
                conditional=macro_depth > 0,
            )
            directives.append(directive)
            file_tokens.append(directive)
            file_symbols.append(f"DIRECTIVE_{symbolic_name}")
            file_indexes.append(token.tokenIndex)
            if token.channel == getattr(lexer, "DIRECTIVES", -99):
                if directive.text not in {"`ifdef", "`ifndef", "`endif"}:
                    token_by_index[token.tokenIndex] = directive
            continue
        value = token.text or ""
        ir_token = _make_token(value, path, token.line, token.column)
        file_tokens.append(ir_token)
        file_symbols.append(symbolic_name)
        file_indexes.append(token.tokenIndex)
        token_by_index[token.tokenIndex] = ir_token
        oversized_token |= len(value) > _MAX_TOKEN_TEXT

    if source_text_tokens:
        from ....rtl_analysis import _tokenize

        for text, start_line, start_column, conditional in source_text_tokens:
            raw_tokens = _tokenize(text)[:_MAX_TOKENS]
            for raw in raw_tokens:
                file_tokens.append(
                    _make_token(
                        raw.value,
                        path,
                        start_line + raw.line - 1,
                        start_column if raw.line == 1 else 0,
                        conditional=conditional,
                    )
                )
                file_symbols.append("FUSE_SOURCE_TOKEN")
                file_indexes.append(None)
                if len(file_tokens) >= _MAX_TOKENS:
                    break
            if len(file_tokens) >= _MAX_TOKENS:
                break

    file_tokens, token_by_index = _coalesce_based_number_tokens(
        file_tokens, file_symbols, file_indexes, token_by_index
    )
    units, omitted_units = _unit_syntax(parser, tree, token_by_index, path=path)
    value = RTLFileIR(
        path=path,
        tokens=tuple(file_tokens[:_MAX_TOKENS]),
        directives=tuple(directives[: _MAX_DIAGNOSTICS * 16]),
        units=units,
        omitted_units=omitted_units,
    )
    reasons: list[ParseDiagnostic] = diagnostics[:]
    if bounded_source.truncated:
        reasons.append(
            _diagnostic(path, "resource-limit", "lexer token limit reached", error_count=1)
        )
    if oversized_token:
        reasons.append(
            _diagnostic(path, "resource-limit", "token text was truncated at the IR limit")
        )
    if omitted_units:
        reasons.append(_diagnostic(path, "resource-limit", "RTL unit limit reached"))
    if directives:
        reasons.append(
            _diagnostic(
                path,
                "unsupported-syntax",
                "preprocessor directives and conditional source are not expanded",
                error_count=0,
                recovered_regions=len(units),
            )
        )
    if time.monotonic() >= parse_deadline:
        reasons.append(_diagnostic(path, "resource-limit", "parser deadline reached"))
    reasons = reasons[:_MAX_DIAGNOSTICS]
    if reasons:
        return ParseResult.partial(PARSER_NAME, value, tuple(reasons))
    return ParseResult.full(PARSER_NAME, value)
