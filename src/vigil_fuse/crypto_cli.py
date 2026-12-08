"""Command-line entry points for opt-in crypto inventory and TLS observation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .crypto_expansion import (
    CRYPTO_POLICY_VERSION,
    _ALGORITHM_POLICIES,
    probe_tls_endpoint,
    run_oqs_scan,
    scan_source_tree,
    to_cbom,
    to_sarif,
)
from .path_safety import safe_write_text


def register_commands(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Register the separate crypto command family without changing scan defaults."""
    crypto = commands.add_parser(
        "crypto",
        help="inventory cryptography and inspect TLS endpoints",
        description=(
            "Inventory cryptographic algorithms in source code and dependencies, "
            "and inspect TLS endpoints for certificate and cipher information."
        ),
    )
    actions = crypto.add_subparsers(dest="crypto_action", required=True)

    inventory = actions.add_parser(
        "inventory",
        help="create a bounded local source and dependency crypto inventory",
        description=(
            "Scan a project to identify cryptographic algorithms in source code "
            "and dependencies, with optional post-quantum analysis via OQS Scanner."
        ),
    )
    inventory.add_argument("target", type=Path)
    inventory.add_argument("--max-files", type=int, default=20_000)
    inventory.add_argument("--max-total-bytes", type=int, default=64 * 1024 * 1024)
    inventory.add_argument("--timeout", type=int, default=30, help="local scan budget in seconds")
    inventory.add_argument("--format", choices=("json", "sarif", "cbom"), default="json")
    inventory.add_argument("--output", type=Path)
    inventory.add_argument(
        "--oqs-image",
        help="optionally run oqs-scanner in a digest-pinned local Docker image",
    )
    inventory.add_argument(
        "--authorize-external-scanner",
        action="store_true",
        help="authorize the optional containerized OQS Scanner run",
    )
    inventory.add_argument(
        "--external-timeout", type=int, default=300, help="OQS Scanner timeout in seconds"
    )

    tls = actions.add_parser(
        "tls",
        help="make one certificate-verified TLS 1.2 or newer handshake",
        description=(
            "Perform a TLS 1.2+ handshake to inspect certificate chains, "
            "cipher suites, and cryptographic parameters of an endpoint."
        ),
    )
    tls.add_argument("host", help="authorized DNS name or IP address, without a URL")
    tls.add_argument("--port", type=int, default=443)
    tls.add_argument(
        "--authorized-target",
        action="store_true",
        help="confirm that this TLS endpoint is within your authorized assessment scope",
    )
    tls.add_argument(
        "--allow-private-network",
        action="store_true",
        help="allow private, loopback, and link-local targets after DNS resolution",
    )
    tls.add_argument("--format", choices=("json", "sarif", "cbom"), default="json")
    tls.add_argument("--output", type=Path)

    actions.add_parser(
        "catalog",
        help="show the versioned crypto assessment vocabulary",
        description="Display the cryptographic algorithm classification vocabulary used for assessments.",
    )


def _serialize(report: dict[str, Any], output_format: str) -> str:
    if output_format == "cbom":
        document = to_cbom(report)
    elif output_format == "sarif":
        document = to_sarif(report)
    else:
        document = report
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _write_result(document: str, output: Path | None) -> None:
    if output is None:
        sys.stdout.write(document)
    else:
        destination = safe_write_text(output, document)
        print(f"Crypto report written to {destination}", file=sys.stderr)


def run_command(args: argparse.Namespace) -> int:
    if args.crypto_action == "catalog":
        catalog = {
            "policy_version": CRYPTO_POLICY_VERSION,
            "classifications": [
                {
                    "algorithm_family": item.family,
                    "name": item.name,
                    "quantum_assessment": item.quantum_assessment,
                    "primitive": item.primitive,
                }
                for item in _ALGORITHM_POLICIES
            ],
            "note": "Presence classifications only; no severity, score, compliance decision, or migration deadline is inferred.",
        }
        sys.stdout.write(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n")
        return 0

    if args.crypto_action == "inventory":
        if args.oqs_image and not args.authorize_external_scanner:
            raise ValueError("--oqs-image requires --authorize-external-scanner")
        if args.authorize_external_scanner and not args.oqs_image:
            raise ValueError("--authorize-external-scanner requires --oqs-image")
        report = scan_source_tree(
            args.target,
            max_files=args.max_files,
            max_total_bytes=args.max_total_bytes,
            max_seconds=args.timeout,
            exclude_path=args.output,
        )
        if args.oqs_image:
            external, engine_status = run_oqs_scan(
                args.target, args.oqs_image, timeout=args.external_timeout
            )
            from .crypto_expansion import _merge_observations

            report["observations"] = _merge_observations([*report["observations"], *external])
            report["external_engines"] = [engine_status]
            report["summary"]["observation_count"] = len(report["observations"])
        _write_result(_serialize(report, args.format), args.output)
        return 0

    if args.crypto_action == "tls":
        if not args.authorized_target:
            raise ValueError("crypto tls requires --authorized-target")
        report = probe_tls_endpoint(
            args.host,
            args.port,
            allow_private_network=args.allow_private_network,
        )
        _write_result(_serialize(report, args.format), args.output)
        return 0

    raise ValueError("unknown crypto action")
