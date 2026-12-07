#!/usr/bin/env python3
"""Validate the static VIGIL-FUSE pitch deck and its local assets."""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DECK = REPOSITORY_ROOT / "pitch"
REMOTE_SCHEME = re.compile(r"^https?://", re.IGNORECASE)
RUNTIME_API = re.compile(r"\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource")


class DeckParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.slides: list[tuple[str, str]] = []
        self.local_references: list[str] = []
        self.remote_runtime: list[str] = []
        self.fragment_references: list[str] = []
        self.heading_counts: Counter[str] = Counter()
        self.labelled_by: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: value or "" for key, value in attrs}
        if "id" in values:
            self.ids.append(values["id"])
        if tag in {"h1", "h2"}:
            self.heading_counts[tag] += 1
        if values.get("aria-labelledby"):
            self.labelled_by.extend(values["aria-labelledby"].split())

        if tag == "section" and "slide" in values.get("class", "").split():
            self.slides.append((values.get("id", ""), values.get("data-kind", "")))

        for attribute in ("href", "src"):
            reference = values.get(attribute, "")
            if not reference:
                continue
            if reference.startswith("#"):
                self.fragment_references.append(reference[1:])
                continue
            if REMOTE_SCHEME.match(reference) or reference.startswith(("mailto:", "tel:", "data:")):
                if attribute == "src" or (
                    tag == "link" and "stylesheet" in values.get("rel", "").split()
                ):
                    self.remote_runtime.append(reference)
                continue
            if attribute == "src" or tag == "link" or tag == "a":
                self.local_references.append(reference)


def validate_pitch_deck(deck_dir: Path = DEFAULT_DECK) -> list[str]:
    errors: list[str] = []
    deck_dir = deck_dir.resolve()
    html_path = deck_dir / "index.html"
    if not html_path.is_file():
        return [f"Missing {html_path}"]

    parser = DeckParser()
    try:
        parser.feed(html_path.read_text(encoding="utf-8"))
        parser.close()
    except (OSError, UnicodeError, ValueError) as exc:
        return [f"Could not parse {html_path}: {exc}"]

    duplicates = [item for item, count in Counter(parser.ids).items() if count > 1]
    if duplicates:
        errors.append("Duplicate HTML ids: " + ", ".join(sorted(duplicates)))

    primary = [item for item in parser.slides if item[1] == "primary"]
    appendix = [item for item in parser.slides if item[1] == "appendix"]
    if len(primary) != 18:
        errors.append(f"Expected 18 primary slides, found {len(primary)}")
    if len(appendix) != 3:
        errors.append(f"Expected 3 appendix slides, found {len(appendix)}")
    expected_ids = [f"slide-{index}" for index in range(1, 22)]
    actual_ids = [item[0] for item in parser.slides]
    if actual_ids != expected_ids:
        errors.append("Slides must have unique, ordered ids slide-1 through slide-21")
    if parser.heading_counts["h1"] != 1:
        errors.append(f"Expected one h1, found {parser.heading_counts['h1']}")
    if parser.heading_counts["h2"] != 20:
        errors.append(
            f"Expected one h2 for each remaining slide, found {parser.heading_counts['h2']}"
        )

    known_ids = set(parser.ids)
    for reference in parser.fragment_references:
        if reference and reference not in known_ids:
            errors.append(f"Broken fragment link: #{reference}")
    for reference in parser.labelled_by:
        if reference not in known_ids:
            errors.append(f"aria-labelledby references missing id: {reference}")

    for reference in parser.local_references:
        path_part = urlsplit(reference).path
        if not path_part:
            continue
        target = (deck_dir / path_part).resolve()
        if not target.is_file():
            errors.append(f"Missing local asset: {reference}")

    if parser.remote_runtime:
        errors.append("Remote runtime assets are not allowed: " + ", ".join(parser.remote_runtime))

    css_path = deck_dir / "styles.css"
    js_path = deck_dir / "deck.js"
    for path in (css_path, js_path, deck_dir / "assets" / "fuse-mark.svg"):
        if not path.is_file():
            errors.append(f"Missing required deck file: {path.relative_to(deck_dir)}")

    if css_path.is_file():
        css = css_path.read_text(encoding="utf-8")
        if not re.search(r"@page\s*\{\s*size:\s*13\.333in\s+7\.5in", css):
            errors.append("Print stylesheet must define a 16:9 page size")
        if re.search(r"@import\s+url\s*\(\s*['\"]?https?://", css, re.IGNORECASE):
            errors.append("External CSS imports are not allowed")

    if js_path.is_file():
        javascript = js_path.read_text(encoding="utf-8")
        if RUNTIME_API.search(javascript):
            errors.append("Deck navigation must not call remote APIs")
        for required in ("keydown", "touchstart", "requestFullscreen", "hashchange"):
            if required not in javascript:
                errors.append(f"Missing navigation support: {required}")

    return errors


def main() -> int:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument(
        "--deck", type=Path, default=DEFAULT_DECK, help="Deck directory to validate"
    )
    arguments = argument_parser.parse_args()

    errors = validate_pitch_deck(arguments.deck)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(
        "Pitch deck valid: 18 primary slides, 3 appendix slides, local assets, navigation, and print layout."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
