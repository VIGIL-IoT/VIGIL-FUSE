"""Bounded redaction helpers for untrusted external scanner output."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath

_MAX_TEXT_CHARS = 65_536
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:access[_-]?key(?:[_-]?id)?|api[_-]?key|client[_-]?secret|"
    r"credential|password|passwd|private[_-]?key|secret|token)\b\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_AUTHORIZATION = re.compile(r"(?i)(\bauthorization\s*[:=]\s*)(?:basic|bearer)\s+[^\s,;]+")
_BEARER = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/-]{8,}={0,2}")
_GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_URL_CREDENTIAL = re.compile(r"(?i)(://[^/@\s:]+:)[^/@\s]+(@)")
_INCOMPLETE_URL_CREDENTIAL = re.compile(r"(?i)(://[^/@\s:]+:)[^/@\s]*\Z")
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_INCOMPLETE_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*\Z",
    re.DOTALL,
)
_SECRET_OPTION = re.compile(
    r"(?i)^--?(?:access[-_]?key(?:[-_]?id)?|api[-_]?key|authorization|"
    r"client[-_]?secret|credential|password|passwd|private[-_]?key|secret|token)$"
)


@dataclass(frozen=True)
class SecretEvidence:
    secret_hash: str
    redacted_preview: str
    detector_type: str
    location: str | None = None
    verification_state: str = "not-validated"


def redact_sensitive_text(value: str, *, max_chars: int = _MAX_TEXT_CHARS) -> str:
    """Redact common credential forms and bound text retained by callers."""
    if not isinstance(value, str):
        raise TypeError("redaction input must be text")
    if type(max_chars) is not int or not 1 <= max_chars <= _MAX_TEXT_CHARS:
        raise ValueError("redaction text limit is invalid")
    truncated = len(value) > max_chars
    text = value[:max_chars]
    text = _PRIVATE_KEY_BLOCK.sub("[REDACTED PRIVATE KEY]", text)
    text = _AUTHORIZATION.sub(r"\1[REDACTED]", text)
    text = _BEARER.sub(r"\1[REDACTED]", text)
    text = _SECRET_ASSIGNMENT.sub(lambda match: match.group(1) + "[REDACTED]", text)
    text = _GITHUB_TOKEN.sub("[REDACTED TOKEN]", text)
    text = _AWS_ACCESS_KEY.sub("[REDACTED ACCESS KEY]", text)
    text = _URL_CREDENTIAL.sub(r"\1[REDACTED]\2", text)
    if truncated:
        text = _INCOMPLETE_PRIVATE_KEY_BLOCK.sub("[REDACTED PRIVATE KEY]", text)
        text = _INCOMPLETE_URL_CREDENTIAL.sub(r"\1[REDACTED]", text)
        text += "[TRUNCATED]"
    return text


def redact_command_arguments(arguments: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Return bounded argument metadata with value-taking secret flags masked."""
    if len(arguments) > 256:
        raise ValueError("command argument list exceeds metadata limit")
    redacted: list[str] = []
    redact_next = False
    for argument in arguments:
        if not isinstance(argument, str) or "\x00" in argument or len(argument) > 32_768:
            raise ValueError("command argument is invalid")
        if redact_next:
            redacted.append("[REDACTED]")
            redact_next = False
            continue
        if _SECRET_OPTION.fullmatch(argument):
            redacted.append(argument)
            redact_next = True
            continue
        if argument.startswith("--") and "=" in argument:
            option, value = argument.split("=", 1)
            if _SECRET_OPTION.fullmatch(option):
                redacted.append(f"{option}=[REDACTED]")
                continue
        redacted.append(redact_sensitive_text(argument, max_chars=4096))
    if redact_next:
        redacted.append("[MISSING]")
    return tuple(redacted)


def create_secret_evidence(
    secret: str, *, detector_type: str, location: str | None = None
) -> SecretEvidence:
    """Create a digest-only secret record without retaining the detected value."""
    if not isinstance(secret, str) or not secret or len(secret) > 8192:
        raise ValueError("secret value is empty or too large")
    if not isinstance(detector_type, str) or not re.fullmatch(
        r"[A-Za-z0-9_.:-]{1,100}", detector_type
    ):
        raise ValueError("secret detector type is invalid")
    if location is not None and (
        not isinstance(location, str) or len(location) > 2048 or "\x00" in location
    ):
        raise ValueError("secret evidence location is invalid")
    safe_location = _safe_evidence_location(location) if location else None
    return SecretEvidence(
        secret_hash=hashlib.sha256(secret.encode("utf-8")).hexdigest(),
        redacted_preview="[REDACTED]",
        detector_type=detector_type,
        location=safe_location,
    )


def _safe_evidence_location(location: str) -> str:
    safe = redact_sensitive_text(location, max_chars=2048).replace("\\", "/")
    posix = PurePosixPath(safe)
    windows = PureWindowsPath(location)
    if (
        posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or any(part in {".", ".."} for part in posix.parts)
    ):
        return "[outside-target]"
    return safe
