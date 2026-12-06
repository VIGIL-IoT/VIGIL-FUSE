"""Opt-in cryptographic inventory and narrowly scoped TLS observations."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import ssl
import time
from typing import Any
import uuid

from . import __version__
from .analyzer_contract import AnalyzerRequest, SandboxPolicy, run_analyzer
from .model import Confidence, Finding, Severity
from .path_safety import assert_no_path_aliases, resolve_inside_directory
from .text_safety import safe_terminal_text

CRYPTO_REPORT_SCHEMA_VERSION = "1.0"
CRYPTO_POLICY_VERSION = "vigil-crypto-policy-1.0.0"
CBOM_SPEC_VERSION = "1.7"

DEFAULT_MAX_FILES = 20_000
MAX_MAX_FILES = 100_000
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
DEFAULT_MAX_SECONDS = 30
MAX_SECONDS = 300
MAX_OQS_REPORT_BYTES = 8 * 1024 * 1024
MAX_OQS_FINDINGS = 20_000
TLS_TIMEOUT_SECONDS = 5

_IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "third_party",
    "build",
    "dist",
    "target",
    "__pycache__",
}
_SOURCE_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".dart",
    ".env",
    ".go",
    ".gradle",
    ".h",
    ".hpp",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".key",
    ".kt",
    ".lock",
    ".lua",
    ".pem",
    ".php",
    ".pl",
    ".properties",
    ".proto",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".sql",
    ".swift",
    ".tf",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
    ".conf",
    ".config",
    ".crt",
    ".cer",
}
_MANIFEST_NAMES = {
    "cargo.toml",
    "go.mod",
    "package.json",
    "pom.xml",
    "pyproject.toml",
    "requirements.txt",
    "cargo.lock",
    "go.sum",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
}


@dataclass(frozen=True)
class AlgorithmPolicy:
    family: str
    name: str
    aliases: tuple[str, ...]
    quantum_assessment: str
    primitive: str


_ALGORITHM_POLICIES = (
    AlgorithmPolicy(
        "hybrid-kem",
        "hybrid classical + ML-KEM key exchange",
        (
            "X25519MLKEM768",
            "X25519-ML-KEM-768",
            "SECP256R1MLKEM768",
            "SECP384R1MLKEM1024",
        ),
        "hybrid_classical_and_post_quantum",
        "combiner",
    ),
    AlgorithmPolicy(
        "rsa",
        "RSA",
        ("RSASSA", "RSA"),
        "quantum_vulnerable_public_key",
        "pke",
    ),
    AlgorithmPolicy(
        "dh",
        "DH",
        ("DIFFIE-HELLMAN", "DIFFIE-HELLMAN", "FFDH", "DH"),
        "quantum_vulnerable_public_key",
        "key-agree",
    ),
    AlgorithmPolicy(
        "ecdh",
        "ECDH",
        ("ECDH", "X25519", "X448"),
        "quantum_vulnerable_public_key",
        "key-agree",
    ),
    AlgorithmPolicy(
        "ecdsa",
        "ECDSA",
        ("ECDSA", "SECP256R1", "SECP384R1", "SECP521R1"),
        "quantum_vulnerable_public_key",
        "signature",
    ),
    AlgorithmPolicy(
        "eddsa",
        "EdDSA",
        ("EDDSA", "ED25519", "ED448"),
        "quantum_vulnerable_public_key",
        "signature",
    ),
    AlgorithmPolicy(
        "ml-kem",
        "ML-KEM",
        ("ML-KEM", "MLKEM"),
        "post_quantum_standardized",
        "kem",
    ),
    AlgorithmPolicy(
        "ml-dsa",
        "ML-DSA",
        ("ML-DSA", "MLDSA"),
        "post_quantum_standardized",
        "signature",
    ),
    AlgorithmPolicy(
        "slh-dsa",
        "SLH-DSA",
        ("SLH-DSA", "SLHDSA"),
        "post_quantum_standardized",
        "signature",
    ),
    AlgorithmPolicy(
        "dsa",
        "DSA",
        ("DSA",),
        "quantum_vulnerable_public_key",
        "signature",
    ),
    AlgorithmPolicy(
        "pre-standard-kem",
        "pre-standard KEM variant",
        ("KYBER", "CRYSTALS-KYBER"),
        "pre_standard_pqc_variant",
        "kem",
    ),
    AlgorithmPolicy(
        "md5",
        "MD5",
        ("MD5",),
        "non_quantum_weakness_policy_required",
        "hash",
    ),
    AlgorithmPolicy(
        "sha1",
        "SHA-1",
        ("SHA-1", "SHA1"),
        "non_quantum_weakness_policy_required",
        "hash",
    ),
    AlgorithmPolicy(
        "des",
        "DES",
        ("3DES", "TRIPLEDES", "DES"),
        "non_quantum_weakness_policy_required",
        "block-cipher",
    ),
    AlgorithmPolicy(
        "rc4",
        "RC4",
        ("RC4",),
        "non_quantum_weakness_policy_required",
        "stream-cipher",
    ),
    AlgorithmPolicy(
        "aes",
        "AES",
        ("AES",),
        "symmetric_strength_requires_context",
        "block-cipher",
    ),
    AlgorithmPolicy(
        "sha2",
        "SHA-2",
        ("SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA224", "SHA256", "SHA384", "SHA512"),
        "hash_strength_requires_context",
        "hash",
    ),
    AlgorithmPolicy(
        "sha3",
        "SHA-3",
        ("SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"),
        "hash_strength_requires_context",
        "hash",
    ),
    AlgorithmPolicy(
        "chacha20",
        "ChaCha20",
        ("CHACHA20",),
        "symmetric_strength_requires_context",
        "stream-cipher",
    ),
)
_PQC_PARAMETER_CATEGORIES = {
    "ml-kem": {"512": 1, "768": 3, "1024": 5},
    "ml-dsa": {"44": 2, "65": 3, "87": 5},
    "slh-dsa": {
        "128s": 1,
        "128f": 1,
        "192s": 3,
        "192f": 3,
        "256s": 5,
        "256f": 5,
    },
}


def _compile_token_pattern(policy: AlgorithmPolicy, alias: str) -> re.Pattern[str]:
    if policy.family == "hybrid-kem":
        token = re.escape(alias)
    elif policy.family == "slh-dsa":
        token = r"SLH[-_]DSA(?:[-_](?:SHA2|SHAKE))?(?:[-_]?(?:128|192|256)[SF]?)?"
    else:
        token = re.escape(alias)
        if policy.family in {"rsa", "dh", "aes", "ml-kem", "ml-dsa"}:
            token += r"(?:[-_ ]?\d{2,5})?"
    return re.compile(r"(?<![A-Za-z0-9])" + token + r"(?![A-Za-z0-9])", re.I)


_TOKEN_PATTERNS: tuple[tuple[AlgorithmPolicy, re.Pattern[str]], ...] = tuple(
    (policy, _compile_token_pattern(policy, alias))
    for policy in _ALGORITHM_POLICIES
    for alias in policy.aliases
)
_TOKEN_SCAN_POLICIES = {f"p{index}": policy for index, (policy, _) in enumerate(_TOKEN_PATTERNS)}
_TOKEN_SCAN_PATTERN = re.compile(
    "|".join(
        f"(?P<p{index}>{pattern.pattern})" for index, (_, pattern) in enumerate(_TOKEN_PATTERNS)
    ),
    re.I,
)
_PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|"
    r"-----BEGIN (?:RSA |EC |DSA )?ENCRYPTED PRIVATE KEY-----",
    re.I,
)
_PUBLIC_KEY_HEADER = re.compile(r"-----BEGIN (?:RSA )?PUBLIC KEY-----", re.I)
_CERTIFICATE_HEADER = re.compile(r"-----BEGIN (?:X509 )?CERTIFICATE-----", re.I)
_LIBRARY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.I))
    for name, pattern in (
        ("OpenSSL", r"(?<![A-Za-z0-9])(?:openssl|libssl)(?![A-Za-z0-9])"),
        ("BoringSSL", r"(?<![A-Za-z0-9])boringssl(?![A-Za-z0-9])"),
        ("LibreSSL", r"(?<![A-Za-z0-9])libressl(?![A-Za-z0-9])"),
        ("wolfSSL", r"(?<![A-Za-z0-9])wolfssl(?![A-Za-z0-9])"),
        ("mbed TLS", r"(?<![A-Za-z0-9])(?:mbed[-_ ]?tls|mbedtls)(?![A-Za-z0-9])"),
        ("liboqs", r"(?<![A-Za-z0-9])(?:liboqs|oqs-provider)(?![A-Za-z0-9])"),
        ("Bouncy Castle", r"(?<![A-Za-z0-9])(?:bouncycastle|bcprov)(?![A-Za-z0-9])"),
        ("Rustls", r"(?<![A-Za-z0-9])rustls(?![A-Za-z0-9])"),
        ("CIRCL", r"(?<![A-Za-z0-9])(?:cloudflare/circl|circl)(?![A-Za-z0-9])"),
        ("Python cryptography", r"(?<![A-Za-z0-9])(?:pyca/)?cryptography(?![A-Za-z0-9])"),
        ("PyCryptodome", r"(?<![A-Za-z0-9])pycryptodome(?![A-Za-z0-9])"),
        ("pqcrypto", r"(?<![A-Za-z0-9])pqcrypto(?![A-Za-z0-9])"),
    )
)
_ECB = "E" + "C" + "B"
_CRYPTO_RULES: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "FUSE-CRYPTO-PRIVATE-KEY-IN-SOURCE",
        "pattern": _PRIVATE_KEY_HEADER,
        "title": "Private-key PEM material is present in a scanned file",
        "severity": "high",
        "confidence": "high",
        "cwe": ("CWE-321",),
        "reference": "https://cwe.mitre.org/data/definitions/321.html",
        "explanation": "A private-key PEM header was found. The key body is excluded from evidence and reports. The scan cannot determine whether the key is test-only, active, or already exposed elsewhere.",
        "remediation": "Remove private key material from source control, rotate any key that may have been exposed, and use a managed secret or key store.",
    },
    {
        "rule_id": "FUSE-CRYPTO-TLS-VERIFY-DISABLED",
        "pattern": re.compile(
            r"\bverify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b|"
            r"\brejectUnauthorized\s*:\s*false\b|"
            r"danger_accept_invalid_certs\s*\(\s*true\s*\)|\bSSL_VERIFY_NONE\b|"
            r"\bcheck_hostname\s*=\s*False\b|"
            r"\bverify_mode\s*=\s*(?:ssl\.)?CERT_NONE\b",
            re.I,
        ),
        "title": "TLS certificate verification may be disabled",
        "severity": "medium",
        "confidence": "medium",
        "cwe": ("CWE-295",),
        "reference": "https://www.rfc-editor.org/rfc/rfc9525",
        "explanation": "A static option that can disable TLS certificate validation was found. The scan cannot establish whether this code is reachable, test-only, or overridden at runtime.",
        "remediation": "Keep certificate-chain and service-identity verification enabled for production TLS clients.",
    },
    {
        "rule_id": "FUSE-CRYPTO-LEGACY-TLS-VERSION",
        "pattern": re.compile(r"\bTLSv?1[._]?0\b|\bTLSv?1[._]?1\b|\bTLS_1_[01]\b", re.I),
        "title": "Legacy TLS version reference found",
        "severity": "medium",
        "confidence": "low",
        "cwe": ("CWE-326",),
        "reference": "https://www.rfc-editor.org/rfc/rfc9846",
        "explanation": "A TLS 1.0 or TLS 1.1 token was found in source or configuration. A lexical match does not establish that the protocol is enabled or negotiated.",
        "remediation": "Use a current TLS policy and verify the effective endpoint configuration.",
    },
    {
        "rule_id": f"FUSE-CRYPTO-{_ECB}-MODE",
        "pattern": re.compile(
            r"\bAES\s*/\s*" + _ECB + r"\b|\b(?:mode\.)?" + _ECB + r"\b|\bMODE_" + _ECB + r"\b",
            re.I,
        ),
        "title": f"{_ECB} cipher mode reference found",
        "severity": "medium",
        "confidence": "low",
        "cwe": ("CWE-327",),
        "reference": "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
        "explanation": f"A reference to {_ECB} mode was found. The scan cannot establish the data type, code path, or whether the matched text is an active cipher configuration.",
        "remediation": "Review the cryptographic use and select an authenticated encryption mode for new designs.",
    },
)


def classify_algorithm(name: str) -> dict[str, str]:
    """Classify a named primitive without assigning a vulnerability severity."""
    candidate = safe_terminal_text(name)[:160]
    slh_variant = re.search(
        r"(?<![A-Za-z0-9])SLH[-_]DSA(?:[-_](?:SHA2|SHAKE))?[-_]?(128|192|256)([SF])(?![A-Za-z0-9])",
        candidate,
        re.I,
    )
    if slh_variant:
        fields = {
            "algorithm_family": "slh-dsa",
            "canonical_name": slh_variant.group(0).upper().replace("_", "-"),
            "quantum_assessment": "post_quantum_standardized",
            "primitive": "signature",
        }
        _add_parameter_validation(
            fields, "slh-dsa", f"{slh_variant.group(1)}{slh_variant.group(2)}"
        )
        return fields
    for policy, pattern in _TOKEN_PATTERNS:
        match = pattern.search(candidate)
        if match:
            matched_token = match.group(0).upper().replace("_", "-")
            numeric_suffix = re.search(r"[-_ ](\d{2,5})$", matched_token)
            canonical = policy.name
            if policy.family in {"aes", "rsa", "dh", "ml-kem", "ml-dsa"} and numeric_suffix:
                canonical = f"{policy.name}-{numeric_suffix.group(1)}"
            fields = {
                "algorithm_family": policy.family,
                "canonical_name": canonical,
                "quantum_assessment": policy.quantum_assessment,
                "primitive": policy.primitive,
            }
            if policy.family == "hybrid-kem":
                compact = re.sub(r"[-_ ]", "", match.group(0)).casefold()
                hybrid_names = {
                    "x25519mlkem768": "X25519MLKEM768",
                    "secp256r1mlkem768": "SecP256r1MLKEM768",
                    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
                }
                fields["canonical_name"] = hybrid_names[compact]
            if policy.family in {"ml-kem", "ml-dsa", "slh-dsa"}:
                parameter = numeric_suffix.group(1) if numeric_suffix else None
                _add_parameter_validation(fields, policy.family, parameter)
            return fields
    return {
        "algorithm_family": "unknown",
        "canonical_name": candidate or "unknown",
        "quantum_assessment": "unknown",
        "primitive": "unknown",
    }


def _add_parameter_validation(
    fields: dict[str, str], family: str, parameter_set: str | None
) -> None:
    if parameter_set is None:
        fields["parameter_set_status"] = "not-observed"
        return
    category = _PQC_PARAMETER_CATEGORIES[family].get(parameter_set.casefold())
    if category is None:
        fields["parameter_set_status"] = "unrecognized"
        fields["quantum_assessment"] = "unrecognized_standard_parameter_set"
        return
    fields["parameter_set_status"] = "recognized"
    fields["nist_quantum_security_category"] = str(category)


def _observation_id(asset_type: str, name: str, path: str | None, line: int | None) -> str:
    key = "\0".join((asset_type, name.casefold(), path or "", str(line or "")))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _source(engine: str, path: str | None, line: int | None, signal: str) -> dict[str, Any]:
    return {
        "engine": engine,
        "path": path,
        "line": line,
        "signal": signal,
    }


def _asset_observation(
    *,
    name: str,
    asset_type: str,
    source: dict[str, Any],
    algorithm: dict[str, str] | None = None,
    material_type: str | None = None,
    external_assessment: str | None = None,
) -> dict[str, Any]:
    classified = algorithm or classify_algorithm(name)
    path = source.get("path")
    line = source.get("line")
    observation: dict[str, Any] = {
        "id": _observation_id(asset_type, name, path, line),
        "asset_type": asset_type,
        "name": name,
        "algorithm_family": classified["algorithm_family"],
        "primitive": classified["primitive"],
        "quantum_assessment": classified["quantum_assessment"],
        "sources": [source],
    }
    if material_type:
        observation["related_material_type"] = material_type
    if external_assessment:
        observation["external_assessments"] = [external_assessment]
    return observation


def _crypto_finding(
    rule: dict[str, Any], path: str, line: int, *, evidence: str = "static-token-match"
) -> Finding:
    rule_id = str(rule["rule_id"])
    identity = hashlib.sha256(f"{rule_id}\0{path}\0{line}".encode("utf-8")).hexdigest()
    severity: Severity = rule["severity"]
    confidence: Confidence = rule["confidence"]
    cwe = tuple(str(item) for item in rule["cwe"])
    return Finding(
        id=identity[:24],
        fingerprint=identity,
        rule_id=rule_id,
        rule_version="1.0.0",
        analyzer="fuse-crypto-native",
        title=str(rule["title"]),
        severity=severity,
        confidence=confidence,
        category="cryptography-configuration",
        file=path,
        start_line=line,
        end_line=line,
        evidence=evidence,
        explanation=str(rule["explanation"]),
        potential_impact="The matched setting may weaken cryptographic protection if it is active in a production path.",
        remediation=str(rule["remediation"]),
        references=(str(rule["reference"]),),
        applicability="candidate",
        validation_method="static",
        validation_status="not-validated",
        cwe=cwe,
    )


def _merge_observations(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, int | None], dict[str, Any]] = {}
    for observation in observations:
        first_source = observation["sources"][0]
        path = first_source.get("path")
        line = first_source.get("line")
        key = (observation["name"].casefold(), path or "", line)
        prior = merged.get(key)
        if prior is None:
            merged[key] = observation
            continue
        existing_sources = prior["sources"]
        for source in observation["sources"]:
            if source not in existing_sources:
                existing_sources.append(source)
        assessments = prior.setdefault("external_assessments", [])
        for assessment in observation.get("external_assessments", []):
            if assessment not in assessments:
                assessments.append(assessment)
    return sorted(
        merged.values(),
        key=lambda item: (
            (item["sources"][0].get("path") or ""),
            item["sources"][0].get("line") or 0,
            item["name"].casefold(),
        ),
    )


def _candidate_file(path: Path) -> bool:
    name = path.name.casefold()
    return (
        path.suffix.casefold() in _SOURCE_SUFFIXES
        or name in _MANIFEST_NAMES
        or name.startswith(".env.")
    )


def scan_source_tree(
    target: Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_seconds: int = DEFAULT_MAX_SECONDS,
    exclude_path: Path | None = None,
) -> dict[str, Any]:
    """Inventory lexical crypto and library signals from bounded local text inputs."""
    if not 1 <= max_files <= MAX_MAX_FILES:
        raise ValueError(f"max_files must be between 1 and {MAX_MAX_FILES}")
    if not 1 <= max_total_bytes <= MAX_MAX_TOTAL_BYTES:
        raise ValueError(f"max_total_bytes must be between 1 and {MAX_MAX_TOTAL_BYTES}")
    if not 1 <= max_seconds <= MAX_SECONDS:
        raise ValueError(f"max_seconds must be between 1 and {MAX_SECONDS}")

    requested = assert_no_path_aliases(target)
    if not requested.exists():
        raise FileNotFoundError(requested)
    if not (requested.is_dir() or requested.is_file()):
        raise ValueError("crypto inventory target must be a regular file or directory")
    if requested.is_file() and requested.is_symlink():
        raise ValueError("crypto inventory target must not be a symbolic link")
    root = (
        requested.resolve(strict=True)
        if requested.is_dir()
        else requested.parent.resolve(strict=True)
    )
    excluded = exclude_path.resolve(strict=False) if exclude_path is not None else None
    start = time.monotonic()
    counters: Counter[str] = Counter()
    limits_reached: set[str] = set()
    observations: list[dict[str, Any]] = []
    findings: dict[str, Finding] = {}
    candidates_seen = 0
    bytes_read = 0
    complete = True
    stop = False

    def scan_file(path: Path) -> None:
        nonlocal candidates_seen, bytes_read, complete, stop
        if stop:
            return
        relative = path.relative_to(root).as_posix()
        try:
            if path.resolve(strict=False) == excluded:
                counters["excluded_output_files"] += 1
                return
            if path.is_symlink() or not path.is_file():
                counters["skipped_non_regular"] += 1
                return
            assert_no_path_aliases(path)
            if not _candidate_file(path):
                counters["skipped_unsupported_file_types"] += 1
                return
            candidates_seen += 1
            if candidates_seen > max_files:
                limits_reached.add("max_files")
                complete = False
                stop = True
                return
            if time.monotonic() - start > max_seconds:
                limits_reached.add("max_seconds")
                complete = False
                stop = True
                return
            remaining = max_total_bytes - bytes_read
            if remaining <= 0:
                limits_reached.add("max_total_bytes")
                complete = False
                stop = True
                return
            file_limit = min(MAX_FILE_BYTES, remaining)
            with path.open("rb") as input_stream:
                data = input_stream.read(file_limit + 1)
            if len(data) > file_limit:
                if remaining <= MAX_FILE_BYTES:
                    limits_reached.add("max_total_bytes")
                else:
                    counters["skipped_oversized_files"] += 1
                    limits_reached.add("max_file_bytes")
                complete = False
                if remaining <= MAX_FILE_BYTES:
                    stop = True
                return
            bytes_read += len(data)
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                counters["skipped_non_utf8_files"] += 1
                complete = False
                return
            counters["files_scanned"] += 1
            for line_number, line in enumerate(text.splitlines(), start=1):
                for rule in _CRYPTO_RULES:
                    if rule["pattern"].search(line):
                        evidence = (
                            "PEM-private-key-header"
                            if rule["rule_id"] == "FUSE-CRYPTO-PRIVATE-KEY-IN-SOURCE"
                            else "static-configuration-token"
                        )
                        finding = _crypto_finding(rule, relative, line_number, evidence=evidence)
                        findings[finding.fingerprint] = finding
                source = _source("fuse-crypto-lexical", relative, line_number, "algorithm-token")
                seen_algorithms: set[str] = set()
                for match in _TOKEN_SCAN_PATTERN.finditer(line):
                    group_name = match.lastgroup
                    policy = _TOKEN_SCAN_POLICIES.get(group_name or "")
                    if policy is None or policy.family in seen_algorithms:
                        continue
                    seen_algorithms.add(policy.family)
                    classified = classify_algorithm(match.group(0))
                    observations.append(
                        _asset_observation(
                            name=classified["canonical_name"],
                            asset_type="algorithm",
                            source=source,
                            algorithm=classified,
                        )
                    )
                if _PRIVATE_KEY_HEADER.search(line):
                    header = line.strip().removeprefix("-----BEGIN ").removesuffix("-----")
                    algorithm = classify_algorithm(header)
                    observations.append(
                        _asset_observation(
                            name=header or "private key",
                            asset_type="related-crypto-material",
                            source=_source(
                                "fuse-crypto-lexical", relative, line_number, "PEM-key-header"
                            ),
                            algorithm=algorithm,
                            material_type="private-key",
                        )
                    )
                elif _PUBLIC_KEY_HEADER.search(line):
                    observations.append(
                        _asset_observation(
                            name="public key",
                            asset_type="related-crypto-material",
                            source=_source(
                                "fuse-crypto-lexical", relative, line_number, "PEM-key-header"
                            ),
                            material_type="public-key",
                        )
                    )
                if _CERTIFICATE_HEADER.search(line):
                    observations.append(
                        _asset_observation(
                            name="X.509 PEM certificate",
                            asset_type="certificate",
                            source=_source(
                                "fuse-crypto-lexical",
                                relative,
                                line_number,
                                "PEM-certificate-header",
                            ),
                        )
                    )
                if path.name.casefold() in _MANIFEST_NAMES:
                    for library_name, library_pattern in _LIBRARY_PATTERNS:
                        if library_pattern.search(line):
                            observations.append(
                                _asset_observation(
                                    name=library_name,
                                    asset_type="library",
                                    source=_source(
                                        "fuse-crypto-lexical",
                                        relative,
                                        line_number,
                                        "dependency-manifest-token",
                                    ),
                                    algorithm={
                                        "algorithm_family": "library-presence",
                                        "canonical_name": library_name,
                                        "quantum_assessment": "version_and_usage_unknown",
                                        "primitive": "unknown",
                                    },
                                )
                            )
        except (OSError, ValueError):
            counters["file_read_errors"] += 1
            complete = False

    if requested.is_file():
        scan_file(requested)
    else:
        for directory, names, filenames in os.walk(root, topdown=True, followlinks=False):
            current = Path(directory)
            if time.monotonic() - start > max_seconds:
                limits_reached.add("max_seconds")
                complete = False
                break
            names[:] = [
                name
                for name in sorted(names)
                if name.casefold() not in _IGNORED_DIRECTORIES
                and not (current / name).is_symlink()
                and not _is_reparse_point(current / name)
            ]
            for filename in sorted(filenames):
                scan_file(current / filename)
                if stop:
                    break
            if stop:
                break

    collapsed = _merge_observations(observations)
    normalized_findings = [
        finding.to_dict()
        for finding in sorted(
            findings.values(),
            key=lambda item: (item.file, item.start_line or 0, item.rule_id, item.id),
        )
    ]
    assessment_counts = Counter(item["quantum_assessment"] for item in collapsed)
    return {
        "schema_version": CRYPTO_REPORT_SCHEMA_VERSION,
        "producer": {"name": "FUSE Crypto Expansion", "version": __version__},
        "policy_version": CRYPTO_POLICY_VERSION,
        "target": {
            "name": root.name or "target",
            "kind": "file" if requested.is_file() else "directory",
        },
        "scope": {
            "mode": "local-static-inventory",
            "complete": complete and not limits_reached,
            "files_scanned": counters["files_scanned"],
            "candidate_files_seen": min(candidates_seen, max_files),
            "bytes_read": bytes_read,
            "skipped_files": sum(
                count
                for key, count in counters.items()
                if key.startswith("skipped_") or key in {"skipped_non_regular", "file_read_errors"}
            ),
            "file_read_errors": counters["file_read_errors"],
            "limits_reached": sorted(limits_reached),
        },
        "summary": {
            "observation_count": len(collapsed),
            "finding_count": len(normalized_findings),
            "quantum_assessment_counts": dict(sorted(assessment_counts.items())),
        },
        "observations": collapsed,
        "findings": normalized_findings,
        "limitations": [
            "Algorithm and library matches are lexical presence signals, not data-flow, reachability, deployment, or vulnerability conclusions.",
            "PEM headers are recognized without parsing certificate chains or key parameters; binary DER and PKCS#12 assets are not inspected.",
            "Quantum assessments distinguish public-key exposure from standardized post-quantum schemes; symmetric and hash strength depends on primitive, parameters, and policy.",
            "No score, compliance decision, remediation code, or migration deadline is inferred.",
        ],
    }


def _is_reparse_point(path: Path) -> bool:
    try:
        attributes = getattr(os.lstat(path), "st_file_attributes", 0)
    except OSError:
        return False
    reparse_flag = getattr(__import__("stat"), "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _safe_relative_path(value: object, target: Path) -> str | None:
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    normalized = value.replace("\\", "/")
    candidate = PurePosixPath(normalized)
    if candidate.is_absolute() or any(part in {"..", ""} for part in candidate.parts):
        raise ValueError("external finding path is outside the selected directory")
    if re.match(r"^[A-Za-z]:", normalized):
        raise ValueError("external finding path is outside the selected directory")
    _, relative = resolve_inside_directory(target, Path(*candidate.parts))
    return relative


def normalize_oqs_report(payload: str | dict[str, Any], target: Path) -> list[dict[str, Any]]:
    """Normalize the OQS Scanner JSON findings we can map without importing fixes."""
    if isinstance(payload, str):
        encoded = payload.encode("utf-8")
        if len(encoded) > MAX_OQS_REPORT_BYTES:
            raise ValueError("OQS Scanner report exceeds the output limit")
        try:
            document = json.loads(payload)
        except (json.JSONDecodeError, RecursionError) as error:
            raise ValueError("OQS Scanner returned invalid JSON") from error
    else:
        document = payload
    if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
        raise ValueError("OQS Scanner JSON has an unsupported report shape")
    raw_findings = document["findings"]
    if len(raw_findings) > MAX_OQS_FINDINGS:
        raise ValueError("OQS Scanner report exceeds the findings limit")

    observations: list[dict[str, Any]] = []
    for raw in raw_findings:
        if not isinstance(raw, dict):
            raise ValueError("OQS Scanner JSON has an invalid finding")
        location = raw.get("location")
        location = location if isinstance(location, dict) else {}
        raw_path = raw.get("file", location.get("path"))
        path = _safe_relative_path(raw_path, target) if raw_path is not None else None
        line_value = raw.get("line", location.get("startLine"))
        line = line_value if type(line_value) is int and 1 <= line_value <= 10_000_000 else None
        algorithm_value = raw.get("algorithm") or raw.get("targetAlgorithm") or raw.get("ruleId")
        if not isinstance(algorithm_value, str):
            algorithm_value = raw.get("title", "unknown")
        classified = classify_algorithm(algorithm_value)
        if classified["algorithm_family"] == "unknown":
            for candidate in (raw.get("title"), raw.get("message")):
                if isinstance(candidate, str):
                    fallback = classify_algorithm(candidate)
                    if fallback["algorithm_family"] != "unknown":
                        classified = fallback
                        break
        source = _source("oqs-scanner", path, line, "external-finding")
        source["rule_id"] = safe_terminal_text(str(raw.get("ruleId", "")))[:128]
        source["fingerprint"] = safe_terminal_text(str(raw.get("fingerprint", "")))[:128]
        assessment = raw.get("quantumRisk")
        if isinstance(assessment, str):
            safe_assessment = safe_terminal_text(assessment)[:128]
        else:
            safe_assessment = None
        observations.append(
            _asset_observation(
                name=classified["canonical_name"],
                asset_type="algorithm",
                source=source,
                algorithm=classified,
                external_assessment=safe_assessment,
            )
        )
    return _merge_observations(observations)


def run_oqs_scan(
    target: Path,
    image: str,
    *,
    timeout: int = 300,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run the external scanner only in the existing isolated Docker contract."""
    if not 1 <= timeout <= 300:
        raise ValueError("timeout must be between 1 and 300 seconds")
    root = assert_no_path_aliases(target)
    if not root.is_dir():
        raise ValueError("OQS Scanner target must be a directory")
    request = AnalyzerRequest(
        tool="oqs-scanner",
        tool_version="user-pinned-image",
        image=image,
        command=(
            "oqs-scanner",
            "scan",
            "--path",
            "/input0",
            "--scan-type",
            "source",
            "--format",
            "json",
            "--no-config",
            "--offline",
            "--quick",
        ),
        inputs=(root,),
        authorized=True,
    )
    result = run_analyzer(
        request,
        SandboxPolicy(
            network="none",
            filesystem="read-only-input",
            timeout=timeout,
            stdout_limit=MAX_OQS_REPORT_BYTES,
            stderr_limit=1024 * 1024,
            artifact_size=MAX_OQS_REPORT_BYTES,
            temporary_mb=1024,
        ),
    )
    if result.status != "completed":
        reason = result.limitations[0] if result.limitations else result.status
        raise RuntimeError(f"OQS Scanner did not complete: {reason}")
    observations = normalize_oqs_report(result.stdout, root)
    return observations, {
        "name": "oqs-scanner",
        "status": result.status,
        "image_digest": result.tool_digest,
        "findings_imported": len(observations),
        "network": "disabled",
        "target_mount": "read-only",
    }


def _resolve_tls_addresses(
    host: str, port: int, *, allow_private_network: bool
) -> list[tuple[int, str]]:
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if not host or len(host) > 253 or any(character.isspace() for character in host):
        raise ValueError("host must be a DNS name or IP address without a URL or path")
    if any(character in host for character in "/\\@?#%"):
        raise ValueError("host must be a DNS name or IP address without a URL or path")
    try:
        ipaddress.ip_address(host)
        lookup_host = host
    except ValueError:
        try:
            lookup_host = host.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError("host is not a valid DNS name") from error
    try:
        answers = socket.getaddrinfo(lookup_host, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise ValueError("TLS endpoint name resolution failed") from error
    results: list[tuple[int, str]] = []
    for family, _, _, _, sockaddr in answers:
        address = sockaddr[0]
        if not isinstance(address, str):
            continue
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if parsed.is_multicast or parsed.is_unspecified or parsed.is_reserved:
            raise ValueError("TLS endpoint resolves to a non-routable address")
        if not allow_private_network and not parsed.is_global:
            raise ValueError(
                "private, loopback, and link-local TLS targets require --allow-private-network"
            )
        item = (int(family), address)
        if item not in results:
            results.append(item)
    if not results:
        raise ValueError("TLS endpoint did not resolve to an IP address")
    return results


def probe_tls_endpoint(
    host: str,
    port: int = 443,
    *,
    allow_private_network: bool = False,
    timeout: int = TLS_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Make one certificate-verified TLS 1.2+ handshake to an explicit target."""
    if not 1 <= timeout <= TLS_TIMEOUT_SECONDS:
        raise ValueError(f"timeout must be between 1 and {TLS_TIMEOUT_SECONDS} seconds")
    addresses = _resolve_tls_addresses(host, port, allow_private_network=allow_private_network)
    server_name = host.encode("idna").decode("ascii")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    raw_socket = socket.socket(addresses[0][0], socket.SOCK_STREAM)
    raw_socket.settimeout(timeout)
    with raw_socket:
        raw_socket.connect((addresses[0][1], port))
        with context.wrap_socket(raw_socket, server_hostname=server_name) as connection:
            certificate_der = connection.getpeercert(binary_form=True)
            certificate_info = connection.getpeercert() or {}
            negotiated_cipher = connection.cipher()
            if not certificate_der or not negotiated_cipher:
                raise ValueError("TLS handshake omitted certificate or cipher metadata")
            protocol = connection.version() or "unknown"
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    certificate_sha256 = hashlib.sha256(certificate_der).hexdigest()
    protocol_observation = _asset_observation(
        name=protocol,
        asset_type="protocol",
        source=_source("fuse-tls-client", None, None, "verified-single-handshake"),
        algorithm={
            "algorithm_family": "protocol",
            "canonical_name": protocol,
            "quantum_assessment": "key_exchange_group_not_observed",
            "primitive": "unknown",
        },
    )
    return {
        "schema_version": CRYPTO_REPORT_SCHEMA_VERSION,
        "producer": {"name": "FUSE Crypto Expansion", "version": __version__},
        "policy_version": CRYPTO_POLICY_VERSION,
        "target": {"host": host, "port": port, "kind": "tls-endpoint"},
        "observed_at": timestamp,
        "scope": {
            "mode": "single-verified-tls-handshake",
            "complete": True,
            "connections": 1,
            "network": "explicit endpoint only",
        },
        "handshake": {
            "protocol": protocol,
            "cipher_suite": negotiated_cipher[0],
            "cipher_protocol": negotiated_cipher[1],
            "cipher_secret_bits": negotiated_cipher[2],
            "certificate_validated": True,
            "certificate_sha256": certificate_sha256,
            "certificate_subject_alt_name_count": len(certificate_info.get("subjectAltName", ())),
            "key_exchange_group": None,
            "key_exchange_assessed": False,
            "key_exchange_observation_reason": (
                "The Python ssl API used by this build does not expose the negotiated TLS group."
            ),
            "pqc_status": "unknown",
        },
        "observations": [protocol_observation],
        "limitations": [
            "This was one ordinary TLS 1.2+ handshake with certificate and hostname verification; no protocol downgrade or group enumeration was attempted.",
            "The negotiated key-exchange group, server-supported groups, certificate public-key algorithm, and certificate signature algorithm were not exposed by the selected Python ssl API.",
            "A successful handshake does not establish post-quantum readiness or full endpoint posture.",
        ],
    }


def to_cbom(report: dict[str, Any]) -> dict[str, Any]:
    """Convert normalized inventory observations into a CycloneDX 1.7 CBOM."""
    components: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for observation in report.get("observations", []):
        if not isinstance(observation, dict):
            continue
        observation_id = str(observation.get("id", ""))
        if not observation_id or observation_id in seen_ids:
            continue
        seen_ids.add(observation_id)
        asset_type = observation.get("asset_type")
        raw_sources = observation.get("sources")
        if not isinstance(raw_sources, list) and isinstance(observation.get("source"), dict):
            raw_sources = [observation["source"]]
        source: dict[str, Any] = next(
            (item for item in raw_sources or [] if isinstance(item, dict)), {}
        )
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": observation_id,
            "name": str(observation.get("name", "unknown")),
            "properties": [
                {
                    "name": "vigil-fuse:quantum-assessment",
                    "value": str(observation.get("quantum_assessment", "unknown")),
                },
                {
                    "name": "vigil-fuse:policy-version",
                    "value": str(report.get("policy_version", CRYPTO_POLICY_VERSION)),
                },
            ],
        }
        if isinstance(source, dict):
            if source.get("path") is not None:
                component["properties"].append(
                    {"name": "vigil-fuse:location-path", "value": str(source["path"])}
                )
            if source.get("line") is not None:
                component["properties"].append(
                    {"name": "vigil-fuse:location-line", "value": str(source["line"])}
                )
            if source.get("engine") is not None:
                component["properties"].append(
                    {"name": "vigil-fuse:evidence-engine", "value": str(source["engine"])}
                )
        if asset_type == "library":
            component["type"] = "library"
            components.append(component)
            continue
        crypto_properties: dict[str, Any] = {"assetType": asset_type}
        if asset_type == "algorithm":
            primitive = observation.get("primitive", "unknown")
            if primitive not in {
                "drbg",
                "mac",
                "block-cipher",
                "stream-cipher",
                "signature",
                "hash",
                "pke",
                "xof",
                "kdf",
                "key-agree",
                "kem",
                "ae",
                "combiner",
                "unknown",
            }:
                primitive = "unknown"
            crypto_properties["algorithmProperties"] = {
                "primitive": primitive,
                "executionEnvironment": "unknown",
                "implementationPlatform": "unknown",
            }
        elif asset_type == "related-crypto-material":
            material_type = observation.get("related_material_type", "unknown")
            if material_type not in {
                "private-key",
                "public-key",
                "secret-key",
                "key",
                "ciphertext",
                "signature",
                "digest",
                "initialization-vector",
                "nonce",
                "seed",
                "salt",
                "shared-secret",
                "tag",
                "additional-data",
                "password",
                "credential",
                "token",
                "other",
                "unknown",
            }:
                material_type = "unknown"
            crypto_properties["relatedCryptoMaterialProperties"] = {"type": material_type}
        elif asset_type == "certificate":
            crypto_properties["certificateProperties"] = {"certificateFormat": "PEM"}
        elif asset_type == "protocol":
            protocol_properties: dict[str, Any] = {"type": "tls"}
            version_match = re.search(r"TLSv(\d+(?:\.\d+)?)", str(observation.get("name", "")))
            if version_match:
                protocol_properties["version"] = version_match.group(1)
            handshake = report.get("handshake")
            if isinstance(handshake, dict) and isinstance(handshake.get("cipher_suite"), str):
                protocol_properties["cipherSuites"] = [{"name": handshake["cipher_suite"]}]
            crypto_properties["protocolProperties"] = protocol_properties
        else:
            continue
        component["cryptoProperties"] = crypto_properties
        components.append(component)
    observed_at = report.get("observed_at")
    if not isinstance(observed_at, str):
        observed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": observed_at,
            "tools": [
                {"vendor": "VIGIL-IoT", "name": "FUSE Crypto Expansion", "version": __version__}
            ],
            "properties": [
                {
                    "name": "vigil-fuse:policy-version",
                    "value": str(report.get("policy_version", CRYPTO_POLICY_VERSION)),
                },
                {
                    "name": "vigil-fuse:scope-complete",
                    "value": str(report.get("scope", {}).get("complete", False)).lower(),
                },
            ],
        },
        "components": components,
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Serialize concrete static configuration signals as SARIF 2.1.0."""
    severity_levels = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
        "unknown": "note",
    }
    definitions: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in report.get("findings", []):
        if not isinstance(finding, dict):
            continue
        rule_id = finding.get("rule_id")
        if not isinstance(rule_id, str):
            continue
        title = str(finding.get("title", rule_id))
        explanation = str(finding.get("explanation", ""))
        severity = str(finding.get("severity", "unknown"))
        definitions.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": title},
                "fullDescription": {"text": explanation},
                "defaultConfiguration": {"level": severity_levels.get(severity, "note")},
                "properties": {
                    "tags": [
                        f"CWE-{item.split('-', 1)[1]}"
                        for item in finding.get("cwe", [])
                        if isinstance(item, str) and item.startswith("CWE-")
                    ],
                    "precision": finding.get("confidence", "low"),
                },
            },
        )
        location = finding.get("location", {})
        location = location if isinstance(location, dict) else {}
        path = location.get("file")
        if not isinstance(path, str):
            continue
        line = location.get("start_line")
        region = {"startLine": line if type(line) is int and line > 0 else 1}
        results.append(
            {
                "ruleId": rule_id,
                "level": severity_levels.get(severity, "note"),
                "message": {"text": f"{title}. {explanation}".strip()},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": path},
                            "region": region,
                        }
                    }
                ],
                "fingerprints": {"vigil-fuse/v1": str(finding.get("fingerprint", ""))},
                "properties": {
                    "confidence": finding.get("confidence", "low"),
                    "applicability": finding.get("applicability", "unknown"),
                    "validationStatus": finding.get("validation_status", "not-validated"),
                    "evidence": finding.get("evidence", ""),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "FUSE Crypto Expansion",
                        "version": str(report.get("producer", {}).get("version", __version__)),
                        "rules": [definitions[rule_id] for rule_id in sorted(definitions)],
                    }
                },
                "results": results,
                "properties": {
                    "cryptoReportSchema": CRYPTO_REPORT_SCHEMA_VERSION,
                    "cryptoPolicyVersion": report.get("policy_version", CRYPTO_POLICY_VERSION),
                    "scopeComplete": report.get("scope", {}).get("complete", False),
                },
            }
        ],
    }
