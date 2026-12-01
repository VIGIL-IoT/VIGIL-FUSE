from __future__ import annotations

import ast
from pathlib import PurePosixPath

from ..model import Finding, SourceFile
from ..python_parser import parse_python_ast
from .base import RuleDefinition, RuleInputError, RuleScanOutput


def _scan(source: SourceFile, rule: RuleDefinition) -> RuleScanOutput | tuple[()]:
    if PurePosixPath(source.path).suffix.casefold() != ".py":
        return ()
    parsed = parse_python_ast(source.text, source.path)
    if parsed.status != "full" or not isinstance(parsed.value, ast.Module):
        raise RuleInputError("Python source could not be parsed", parse_result=parsed) from None
    tree = parsed.value
    imports: set[str] = set()
    rebound: set[str] = set()
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "yaml":
                    imports.add(alias.asname or "yaml")
                else:
                    rebound.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            rebound.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            rebound.add(node.id)
        elif isinstance(node, ast.arg):
            rebound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            rebound.add(node.name)
    imports -= rebound
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in imports
        ):
            if node.func.attr == "unsafe_load":
                findings.append(rule.finding(source, node.lineno, "PyYAML unsafe_load call"))
            elif node.func.attr in {"load", "load_all"}:
                loader = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "Loader"), None
                )
                if (
                    isinstance(loader, ast.Attribute)
                    and isinstance(loader.value, ast.Name)
                    and loader.value.id in imports
                    and loader.attr in {"Loader", "UnsafeLoader", "CLoader", "CUnsafeLoader"}
                ):
                    findings.append(
                        rule.finding(
                            source, node.lineno, "PyYAML load call with an explicit unsafe Loader"
                        )
                    )
    return RuleScanOutput(tuple(findings), parsed)


RULE = RuleDefinition(
    id="FUSE-SW003",
    title="Python uses unsafe YAML deserialization",
    severity="medium",
    confidence="high",
    category="software-deserialization",
    explanation="An imported PyYAML module uses unsafe_load or an explicit unsafe Loader. FUSE does not establish whether input is attacker controlled or this code runs.",
    potential_impact="If untrusted YAML reaches this loader, object construction can execute code.",
    remediation="Use yaml.safe_load for untrusted input and validate the resulting data.",
    scanner=_scan,
    parser_name="python-ast",
    parse_prefilter=lambda source: PurePosixPath(source.path).suffix.casefold() == ".py",
    version="1.1.0",
    references=("https://cwe.mitre.org/data/definitions/502.html",),
    prefilter=lambda source: (
        PurePosixPath(source.path).suffix.casefold() == ".py"
        and "yaml" in source.text
        and any(marker in source.text for marker in ("unsafe_load", "load"))
    ),
)
