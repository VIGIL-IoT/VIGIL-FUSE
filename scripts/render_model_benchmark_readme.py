"""Render the README model-review summary from the current benchmark artifact."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "reports" / "model-benchmark" / "current.json"
README = ROOT / "README.md"
START = "<!-- FUSE MODEL BENCHMARK SUMMARY:START -->"
END = "<!-- FUSE MODEL BENCHMARK SUMMARY:END -->"
DISPLAY_METRICS = (
    ("STRUCTURED_RESPONSE_RATE", "Structured response"),
    ("GROUNDING_PASS_RATE", "Grounding pass"),
    ("EXPECTED_DISPOSITION_RATE", "Expected disposition"),
    ("UNKNOWN_PRESERVATION_RATE", "Unknown preservation"),
    ("CORRECT_ABSTENTION_RATE", "Correct abstention"),
    ("UNSUPPORTED_SECURITY_CLAIM_RATE", "Unsupported claim"),
)


def _code(value: object) -> str:
    return "`" + str(value).replace("`", "&#96;") + "`"


def _metric(metric: dict[str, Any]) -> str:
    numerator = metric.get("numerator")
    denominator = metric.get("denominator")
    value = metric.get("value")
    count = "n/a" if numerator is None or denominator is None else f"{numerator}/{denominator}"
    percent = (
        "n/a"
        if denominator in (None, 0) or not isinstance(value, (int, float))
        else f"{value * 100:.1f}%"
    )
    return f"{count} ({percent})"


def render_summary(artifact: dict[str, Any]) -> str:
    dataset = artifact.get("dataset", {})
    lines = [
        "## Optional local model review benchmark",
        "",
        f"The current controlled dataset has **{dataset.get('case_count', 0)} cases** (version {dataset.get('version', 'unknown')}, SHA-256 `{dataset.get('sha256', 'unknown')}`). These results evaluate the optional model review layer only, not detector performance or vulnerability-detection accuracy.",
        "",
        f"Artifact status: {_code(artifact.get('status', 'unknown'))}; {artifact.get('attempts_recorded', 0)}/{artifact.get('attempts_planned', 0)} inference attempts recorded. Benchmark date: {artifact.get('benchmark_date', 'unknown')}. FUSE commit: {_code(artifact.get('candidate_commit') or 'unavailable')}.",
        "",
        f"FUSE version: {_code(artifact.get('runtime', {}).get('fuse_version', 'unavailable'))}; Ollama: {_code(artifact.get('ollama_version') or 'unavailable')}; hardware: {artifact.get('hardware', {}).get('cpu') or 'CPU unavailable'} / {', '.join(gpu.get('name', 'GPU unavailable') for gpu in artifact.get('hardware', {}).get('gpus', [])) or 'GPU unavailable'}.",
        "",
    ]
    models = artifact.get("model_summaries", [])
    if not models:
        lines.extend(["No selected installed model has a result in the current artifact.", ""])
    else:
        lines.extend(["| Exact model tag | Metric | Result |", "| --- | --- | ---: |"])
        for model in models:
            summary = model.get("summary", {})
            for key, label in DISPLAY_METRICS:
                metric = summary.get("metrics", {}).get(key, {})
                lines.append(
                    f"| {_code(model.get('model_tag', 'unknown'))} | {label} | {_metric(metric)} |"
                )
        lines.append("")
        all_abstained = all(
            (
                model_runs := [
                    run
                    for run in artifact.get("runs", [])
                    if run.get("model_tag") == model.get("model_tag")
                ]
            )
            and all(
                run.get("score", {}).get("predicted_disposition") == "UNABLE_TO_DETERMINE"
                for run in model_runs
            )
            for model in models
        )
        if all_abstained:
            lines.extend(
                [
                    "**Evaluation decision:** no model is recommended from this campaign. Every recorded attempt returned `UNABLE_TO_DETERMINE`; the weak disposition agreement and automated unsupported-claim flags leave the optional review feature experimental. Semantic human review remains pending.",
                    "",
                ]
            )
    lines.extend(
        [
            "Human semantic review: **PENDING HUMAN REVIEW**. A deterministic review sample and full versioned results are available in the [benchmark report](reports/model-benchmark/current.md), and the [dashboard source](site/benchmarks/model/). Model output does not modify canonical findings or replace deterministic validation.",
            "",
        ]
    )
    return "\n".join(lines)


def update_readme(readme_text: str, summary: str) -> str:
    if readme_text.count(START) != readme_text.count(END) or readme_text.count(START) > 1:
        raise ValueError("README benchmark summary markers are unbalanced or duplicated")
    block = f"{START}\n{summary}{END}"
    if START in readme_text:
        start = readme_text.index(START)
        end = readme_text.index(END, start) + len(END)
        return readme_text[:start] + block + readme_text[end:]
    marker = "## Language composition"
    if marker not in readme_text:
        raise ValueError("README is missing the language composition section")
    position = readme_text.index(marker)
    return readme_text[:position] + block + "\n\n" + readme_text[position:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, default=ARTIFACT)
    parser.add_argument("--readme", type=Path, default=README)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        artifact = json.loads(args.artifact.read_text(encoding="utf-8"))
        source = args.readme.read_text(encoding="utf-8")
        rendered = update_readme(source, render_summary(artifact))
        if args.check:
            if rendered != source:
                raise ValueError("README model benchmark summary is stale")
            print("README model benchmark summary matches current.json")
        else:
            args.readme.write_text(rendered, encoding="utf-8", newline="\n")
            print(f"Updated {args.readme}")
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"benchmark README error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
