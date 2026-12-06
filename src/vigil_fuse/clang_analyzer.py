"""Opt-in compiler observations. Native evidence never assigns security verdicts."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .analyzer_runtime import _run, resolve_host_executable
from .execution_contract import _object, decode_message
from .model import AnalyzerStatus, Finding

MAX_BYTES = 1024 * 1024
MEMORY_APIS = frozenset(
    {
        "strcpy",
        "strcat",
        "sprintf",
        "vsprintf",
        "gets",
        "scanf",
        "fscanf",
        "sscanf",
        "memcpy",
        "memmove",
    }
)
SECURITY_APIS = frozenset(
    {
        "esp_tls_conn_new",
        "esp_tls_conn_http_new",
        "esp_http_client_init",
        "esp_mqtt_client_init",
        "esp_https_ota",
        "esp_ota_begin",
        "esp_ota_end",
        "esp_secure_boot_verify_signature",
        "mbedtls_ssl_conf_authmode",
        "mbedtls_ssl_set_hostname",
        "mbedtls_ssl_get_verify_result",
        "mbedtls_pk_parse_key",
        "esp_console_init",
    }
)
CWE_242_REFERENCE = "https://cwe.mitre.org/data/definitions/242.html"
UNBOUNDED_INPUT_RULE_ID = "FUSE-CXX-001"


@dataclass(frozen=True)
class SemanticResult:
    status: AnalyzerStatus
    evidence: dict[str, Any] | None = None
    coverage: tuple[dict[str, str], ...] = ()
    sensitive_calls: tuple[dict[str, Any], ...] = ()
    findings: tuple[Finding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the validated evidence and normalized candidate findings."""
        result = asdict(self)
        result["findings"] = [finding.to_dict() for finding in self.findings]
        return result


def sensitive_calls(document: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    """Select exact direct API calls, without interpreting safety or flow."""
    calls = []
    for observation in document["observations"]:
        name = observation["name"]
        if observation["kind"] != "call" or name not in MEMORY_APIS | SECURITY_APIS:
            continue
        arguments = observation["arguments"]
        calls.append(
            {
                **observation,
                "api_family": "memory" if name in MEMORY_APIS else "embedded-security",
                "argument_count": len(arguments),
                "destination_expression": _destination(name, arguments),
                "size_expression": arguments[2]["expression"]
                if name in {"memcpy", "memmove"} and len(arguments) >= 3
                else None,
            }
        )
    return tuple(calls)


def findings_from_validated_calls(calls: tuple[dict[str, Any], ...]) -> tuple[Finding, ...]:
    """Emit the narrow CWE-242 candidate from contract-validated Clang calls."""
    findings: dict[str, Finding] = {}
    for call in calls:
        if call.get("kind") != "call" or call.get("name") != "gets":
            continue
        file = _text(call.get("file"), 1024)
        line = call.get("line")
        column = call.get("column")
        _number(line, 100_000_000)
        _number(column, 100_000_000)
        fingerprint = hashlib.sha256(
            f"{UNBOUNDED_INPUT_RULE_ID}\0{file}\0{line}\0{column}".encode("utf-8")
        ).hexdigest()
        findings[fingerprint] = Finding(
            id=f"{UNBOUNDED_INPUT_RULE_ID}:{fingerprint[:12]}",
            fingerprint=fingerprint,
            rule_id=UNBOUNDED_INPUT_RULE_ID,
            rule_version="1.0.0",
            analyzer="clang-semantic",
            title="Unbounded gets() input call",
            severity="medium",
            confidence="medium",
            category="memory-safety",
            file=file,
            start_line=line,
            end_line=line,
            evidence=f"Clang AST observed a direct call named gets at column {column}.",
            explanation=(
                "CWE-242 identifies gets() as inherently unsafe because it copies input "
                "without a destination-size bound. This candidate is based on the direct "
                "callee name only; FUSE does not verify declaration ownership or runtime "
                "reachability. Review the declaration and call context before confirmation."
            ),
            potential_impact=(
                "If this is the standard gets() function and it executes on attacker-controlled "
                "input, oversized input can overflow the destination buffer and corrupt or stop "
                "the process."
            ),
            remediation=(
                "Replace gets() with a bounded input API that receives the destination capacity, "
                "handle truncation explicitly, and review the caller's input and execution paths."
            ),
            references=(CWE_242_REFERENCE,),
            applicability="candidate",
            validation_method="static",
            validation_status="not-validated",
            cwe=("CWE-242",),
        )
    return tuple(
        sorted(
            findings.values(),
            key=lambda finding: (
                finding.file.casefold(),
                finding.start_line or 0,
                finding.evidence,
            ),
        )
    )


def _destination(name: str, arguments: list[dict[str, Any]]) -> str | None:
    index = 1 if name == "scanf" else 2 if name in {"sscanf", "fscanf"} else 0
    if name in MEMORY_APIS and len(arguments) > index:
        return str(arguments[index]["expression"])
    return None


def _text(value: object, maximum: int = 256) -> str:
    if not isinstance(value, str) or len(value) > maximum or "\x00" in value:
        raise ValueError("Invalid semantic text")
    return value


def _number(value: object, maximum: int = 10_000_000, minimum: int = 1) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Invalid semantic number")


def _version(value: object) -> str:
    text = _text(value)
    if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?[-+ .a-zA-Z0-9()]*", text):
        raise ValueError("Invalid Clang version")
    return text


def _path(value: object, root: Path) -> str:
    name = _text(value, 1024)
    if not name or "\\" in name or Path(name).is_absolute() or ".." in Path(name).parts:
        raise ValueError("Invalid semantic path")
    resolved = (root / name).resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("Semantic path escapes root")
    return name


def validate_evidence(value: object, root: Path, selected: set[str]) -> dict[str, Any]:
    """Validate every field, including paths and correspondence to selected TUs."""
    document = _object(
        value,
        {
            "schema_version",
            "tool",
            "clang_version",
            "status",
            "translation_units",
            "observations",
            "diagnostic_count",
            "limitations",
        },
    )
    if document["schema_version"] != "1.0" or document["tool"] != "fuse-clang-analyzer":
        raise ValueError("Unsupported semantic producer")
    _version(document["clang_version"])
    if document["status"] not in ("completed", "partial"):
        raise ValueError("Invalid semantic status")
    _number(document["diagnostic_count"], 64, 0)
    units = document["translation_units"]
    if not isinstance(units, list) or not 1 <= len(units) <= 32:
        raise ValueError("Invalid translation units")
    reported = set()
    for item in units:
        unit = _object(item, {"file", "parsed"})
        reported.add(_path(unit["file"], root))
        if type(unit["parsed"]) is not bool:
            raise ValueError("Invalid parse state")
    if reported != selected:
        raise ValueError("Translation units do not match selected build")
    observations = document["observations"]
    if not isinstance(observations, list) or len(observations) > 1024:
        raise ValueError("Invalid observations")
    for item in observations:
        observation = _object(
            item,
            {
                "kind",
                "name",
                "file",
                "line",
                "column",
                "spelling_file",
                "spelling_line",
                "function",
                "definition",
                "arguments",
            },
        )
        if observation["kind"] not in ("call", "function"):
            raise ValueError("Invalid observation kind")
        if _path(observation["file"], root) not in selected:
            raise ValueError("Observation outside selected translation units")
        _path(observation["spelling_file"], root)
        for field in ("line", "column", "spelling_line"):
            _number(observation[field])
        for field in ("name", "function"):
            _text(observation[field])
        if type(observation["definition"]) is not bool:
            raise ValueError("Invalid definition state")
        arguments = observation["arguments"]
        if not isinstance(arguments, list) or len(arguments) > 32:
            raise ValueError("Invalid arguments")
        if observation["kind"] == "function" and arguments:
            raise ValueError("Function record cannot contain call arguments")
        for item in arguments:
            argument = _object(item, {"expression", "literal", "integer_constant"})
            _text(argument["expression"])
            if any(type(argument[key]) is not bool for key in ("literal", "integer_constant")):
                raise ValueError("Invalid constant information")
    limits = document["limitations"]
    if not isinstance(limits, list) or len(limits) > 16:
        raise ValueError("Invalid limitations")
    for limit in limits:
        _text(limit, 512)
    if document["status"] == "completed" and (
        document["diagnostic_count"] or any(not unit["parsed"] for unit in units)
    ):
        raise ValueError("Completed evidence contradicts parse state")
    return document


def inspect_clang(
    executable: str | None = None, *, target: Path | None = None
) -> tuple[str | None, AnalyzerStatus]:
    path = resolve_host_executable(executable or "fuse-clang-analyzer", target=target)
    if path is None:
        return None, AnalyzerStatus(
            "Clang semantic analyzer", "unavailable", detail="not installed"
        )
    try:
        result = _run([path, "--version"], timeout=5, output_limit_bytes=4096)
        probe = _object(
            decode_message(result.stdout.encode()),
            {
                "tool",
                "schema_version",
                "clang_version",
                "compile_commands",
            },
        )
        version = _version(probe["clang_version"])
        if (
            result.returncode
            or probe["tool"] != "fuse-clang-analyzer"
            or probe["schema_version"] != "1.0"
            or probe["compile_commands"] is not True
            or not version
        ):
            raise ValueError("Unsupported semantic probe")
        return path, AnalyzerStatus(
            "Clang semantic analyzer", "completed", version, "compile_commands support: available"
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None, AnalyzerStatus(
            "Clang semantic analyzer", "incompatible", detail="probe failed"
        )


def analyze(
    root: Path,
    compilation_database: Path,
    *,
    executable: str | None = None,
    present_sources: tuple[Path, ...] = (),
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
) -> SemanticResult:
    selected: set[str] = set()
    present: set[str] = set()
    status: AnalyzerStatus | None = None
    selection_finalized = False
    analysis_started = False
    try:
        root = root.resolve(strict=True)
        database = compilation_database.resolve(strict=True)
        if not database.is_relative_to(root):
            raise ValueError("Compilation database must be inside selected root")
        payload = _read_input(database)
        entries = decode_message(payload)
        if not isinstance(entries, list) or not 1 <= len(entries) <= 32:
            raise ValueError("Expected 1..32 compilation entries")
        inputs = {database}
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Invalid compilation entry")
            directory = root / _text(entry.get("directory"), 1024)
            source_name = _text(entry.get("file"), 1024)
            source = (directory / source_name).resolve(strict=True)
            if not source.is_relative_to(root):
                raise ValueError("Source outside input bounds")
            relative_source = source.relative_to(root).as_posix()
            if include and not any(fnmatch.fnmatchcase(relative_source, item) for item in include):
                continue
            if any(fnmatch.fnmatchcase(relative_source, item) for item in exclude):
                continue
            arguments = entry.get("arguments")
            if (
                not isinstance(arguments, list)
                or not 1 <= len(arguments) <= 128
                or any(
                    not isinstance(arg, str) or len(arg) > 1024 or "\x00" in arg
                    for arg in arguments
                )
            ):
                raise ValueError("Invalid bounded arguments array")
            if source.stat().st_size > MAX_BYTES:
                raise ValueError("Source outside input bounds")
            if source.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx"}:
                raise ValueError("Expected a C or C++ translation unit")
            selected.add(relative_source)
            inputs.add(source)
        if len(present_sources) > 32:
            raise ValueError("Too many presence-only sources")
        present = {
            _path(file.resolve(strict=True).relative_to(root).as_posix(), root)
            for file in present_sources
        }
        selection_finalized = True
        if not selected:
            return SemanticResult(
                AnalyzerStatus(
                    "Clang semantic analyzer",
                    "skipped",
                    detail="No compilation database translation units matched path filters",
                ),
                coverage=tuple({"file": name, "state": "PRESENT"} for name in sorted(present)),
            )
        path, status = inspect_clang(executable, target=root)
        if path is None:
            return SemanticResult(
                status,
                coverage=tuple(
                    {"file": name, "state": "NOT_PROCESSED"} for name in sorted(selected)
                )
                + tuple({"file": name, "state": "PRESENT"} for name in sorted(present)),
            )
        digests = {file: _digest(file) for file in inputs}
        analysis_started = True
        result = _run(
            [
                path,
                str(root),
                str(database),
                *(argument for name in sorted(selected) for argument in ("--select", name)),
            ],
            timeout=65,
            cwd=root,
            output_limit_bytes=MAX_BYTES,
            environment_exclude=(
                "CCC_OVERRIDE_OPTIONS",
                "CPATH",
                "C_INCLUDE_PATH",
                "CPLUS_INCLUDE_PATH",
                "OBJC_INCLUDE_PATH",
                "SDKROOT",
                "CL",
                "_CL_",
                "INCLUDE",
                "EXTERNAL_INCLUDE",
            ),
        )
        if result.returncode:
            return SemanticResult(
                AnalyzerStatus(
                    status.name, "failed", status.version, "Native parser rejected input or failed"
                ),
                coverage=tuple({"file": name, "state": "UNKNOWN"} for name in sorted(selected))
                + tuple({"file": name, "state": "PRESENT"} for name in sorted(present)),
            )
        evidence = validate_evidence(decode_message(result.stdout.encode()), root, selected)
        if evidence["clang_version"] != status.version:
            raise ValueError("Analyzer version changed after probe")
        if any(_digest(file) != digest for file, digest in digests.items()):
            raise ValueError("Input changed during analysis")
        coverage = tuple(
            {"file": unit["file"], "state": "BUILD_INCLUDED" if unit["parsed"] else "UNKNOWN"}
            for unit in evidence["translation_units"]
        )
        coverage += tuple({"file": name, "state": "PRESENT"} for name in sorted(present - selected))
        calls = sensitive_calls(evidence)
        return SemanticResult(
            AnalyzerStatus(
                status.name,
                evidence["status"],
                status.version,
                "Validated Clang observations; gets() candidates only, no reachability proof",
            ),
            evidence,
            coverage,
            calls,
            findings_from_validated_calls(calls),
        )
    except subprocess.TimeoutExpired:
        state = "UNKNOWN" if analysis_started else "NOT_PROCESSED"
        return SemanticResult(
            AnalyzerStatus(
                status.name if status else "Clang semantic analyzer",
                "timeout",
                status.version if status else None,
            ),
            coverage=tuple({"file": name, "state": state} for name in sorted(selected))
            + tuple({"file": name, "state": "PRESENT"} for name in sorted(present)),
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        state = "UNKNOWN" if analysis_started else "NOT_PROCESSED"
        return SemanticResult(
            AnalyzerStatus(
                status.name if status else "Clang semantic analyzer",
                "failed",
                status.version if status else None,
                "Invalid, oversized or changed semantic input/output",
            ),
            coverage=(
                tuple({"file": name, "state": state} for name in sorted(selected))
                if selection_finalized
                else ()
            )
            + tuple({"file": name, "state": "PRESENT"} for name in sorted(present)),
        )


def _digest(file: Path) -> str:
    return hashlib.sha256(_read_input(file)).hexdigest()


def _read_input(file: Path) -> bytes:
    with file.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Input exceeds byte limit")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("compilation_database", type=Path)
    parser.add_argument("--executable")
    parser.add_argument("--present-source", action="append", type=Path, default=[])
    args = parser.parse_args()
    result = analyze(
        args.root,
        args.compilation_database,
        executable=args.executable,
        present_sources=tuple(args.present_source),
    )
    print(json.dumps(result.to_dict(), sort_keys=True))
    return 0 if result.evidence is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
