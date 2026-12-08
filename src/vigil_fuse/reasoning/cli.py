"""Small CLI hooks kept separate from the main parser for parallel CLI consolidation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..path_safety import assert_no_path_aliases, safe_write_text
from ..text_safety import safe_terminal_text
from .config import ReasoningConfig
from .context import build_context, load_report, read_report
from .engine import reason_report, render, write_artifact
from .ollama import Ollama
from .providers import OllamaReasoningProvider
from .review import read_and_review, render_review


def add_commands(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    reason_parser = commands.add_parser(
        "reason",
        help="explain completed FUSE findings using an optional local model",
        description=(
            "Use a local reasoning model (e.g., Ollama) to explain completed FUSE findings "
            "with additional context and analysis. Requires a configured reasoning endpoint."
        ),
    )
    reason_parser.add_argument("report", type=Path, help="canonical FUSE findings.json")
    reason_parser.add_argument(
        "--finding",
        help="exact finding instance ID or rule ID",
    )
    reason_parser.add_argument("--config", type=Path, help="load reasoning settings from TOML")
    reason_parser.add_argument("--output", type=Path, help="separate reasoning JSON artifact")
    reason_parser.add_argument(
        "--repository",
        type=Path,
        help="opt in to bounded read-only repository investigation for one finding",
    )

    context_parser = commands.add_parser(
        "reasoning-context",
        help="inspect bounded evidence packets without a model",
        description=(
            "Inspect the bounded evidence packets that would be sent to a reasoning model "
            "without actually invoking the model. Useful for debugging and understanding context."
        ),
    )
    context_parser.add_argument("report", type=Path, help="canonical FUSE findings.json")
    context_parser.add_argument(
        "--finding",
        required=True,
        help="exact finding instance ID or a unique rule ID",
    )
    context_parser.add_argument("--config", type=Path, help="load reasoning settings from TOML")
    context_parser.add_argument("--output", type=Path, help="write the selected context packet")
    context_parser.add_argument("--pretty", action="store_true", help="indent the output JSON")


def run_command(args: argparse.Namespace, config: ReasoningConfig) -> int:
    args.report = args.report.expanduser()
    raw = read_report(args.report)
    if args.command == "reasoning-context":
        report = load_report(raw)
        findings = report["findings"]
        selected = [item for item in findings if item["id"] == args.finding]
        if not selected:
            selected = [item for item in findings if item["rule_id"] == args.finding]
        if not selected:
            raise ValueError("Selected finding instance ID does not exist in the report")
        if len(selected) > 1:
            raise ValueError(
                "Rule ID matches multiple findings; select one exact finding instance ID"
            )
        packet = build_context(report, selected[0], config.context_tokens)
        rendered = json.dumps(
            packet,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            indent=2 if args.pretty else None,
            separators=None if args.pretty else (",", ":"),
        )
        if args.output is None:
            print(rendered)
        else:
            output = args.output.expanduser()
            assert_no_path_aliases(args.report)
            assert_no_path_aliases(output, allow_missing=True)
            if output.resolve() == args.report.expanduser().resolve():
                raise ValueError("Context output must not replace its input report")
            safe_write_text(output, rendered + "\n")
            print(safe_terminal_text(f"Reasoning context written to {output}"), file=sys.stderr)
        return 0
    if args.repository is not None:
        if not args.finding:
            raise ValueError("Repository investigation requires --finding with one finding ID")
        path = args.output or args.report.with_suffix(".review.json")
        artifact = read_and_review(
            args.report,
            args.repository,
            OllamaReasoningProvider(config),
            finding_id=args.finding,
            output_path=path,
        )
        print(render_review(artifact), end="")
        return 2 if artifact["authority"]["review_status"] == "failed" else 0
    artifact = reason_report(raw, config, args.finding)
    path = args.output or args.report.with_suffix(".reasoning.json")
    write_artifact(path, artifact, args.report)
    print(render(artifact), end="")
    print(safe_terminal_text(f"Reasoning written to {path}"), file=sys.stderr)
    return 2 if any(item["reasoning_status"] == "failed" for item in artifact["findings"]) else 0


def doctor_status(config: ReasoningConfig) -> dict[str, bool]:
    return Ollama(config).inspect()


def doctor_text(config: ReasoningConfig, status: dict[str, bool] | None = None) -> str:
    status = status or doctor_status(config)
    return (
        "Optional local reasoning\n"
        f"  Ollama endpoint: {'available' if status['available'] else 'unavailable'}\n"
        f"  Configured model: {config.model}\n"
        f"  Model installed: {'yes' if status['installed'] else 'no'}\n"
        "  Impact: optional reasoning only; deterministic scans unaffected\n"
    )


def enrich_scan(
    canonical: str,
    config: ReasoningConfig,
    report_path: Path | None,
    artifact_path: Path,
    *,
    show: bool,
) -> None:
    # All deterministic reports have already been written. Enrichment cannot change scan status.
    try:
        raw = read_report(report_path) if report_path is not None else canonical.encode("utf-8")
        artifact = reason_report(raw, config)
        artifact["source_hash_basis"] = "report-bytes" if report_path else "canonical-json-utf8"
        write_artifact(artifact_path, artifact, report_path)
        if show:
            print(render(artifact), end="")
        print(safe_terminal_text(f"Reasoning written to {artifact_path}"), file=sys.stderr)
    except (OSError, ValueError) as error:
        print(
            safe_terminal_text(f"Reasoning unavailable: {error}; deterministic scan unaffected"),
            file=sys.stderr,
        )
