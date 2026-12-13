from __future__ import annotations

from html.parser import HTMLParser
import json
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest


ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
DIST = ROOT / "dist"


class SiteReferenceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.references: list[tuple[str, str]] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        element_id = values.get("id")
        if element_id:
            self.ids.add(element_id)
        for attribute in ("href", "src", "poster"):
            value = values.get(attribute)
            if value:
                self.references.append((tag, value))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def _parsed(path: Path) -> SiteReferenceParser:
    parser = SiteReferenceParser()
    parser.feed(path.read_text(encoding="utf-8"))
    return parser


def test_source_keeps_semantic_hero_fallback_and_reduced_motion_path() -> None:
    html = (SITE / "index.html").read_text(encoding="utf-8")
    script = (SITE / "script.js").read_text(encoding="utf-8")
    scene = (SITE / "hero-scene.js").read_text(encoding="utf-8")
    css = (SITE / "styles.css").read_text(encoding="utf-8")

    assert '<main id="main"' in html
    assert "data-scene-fallback" in html
    assert "data-scene-canvas" in html
    assert "selected per scan" in html.lower()
    assert "<noscript>" in html
    assert 'import("./hero-scene.js")' in script
    assert "prefers-reduced-motion: reduce" in script
    assert "prefers-reduced-motion: reduce" in scene
    assert "@media (prefers-reduced-motion: reduce)" in css


def test_source_html_does_not_load_remote_runtime_assets() -> None:
    html_paths = [*(SITE.rglob("*.html")), *(ROOT / "docs" / "diagrams").rglob("*.html")]
    resource_tags = {
        "script",
        "link",
        "img",
        "iframe",
        "source",
        "video",
        "audio",
        "track",
        "object",
        "embed",
    }

    for page in html_paths:
        for tag, reference in _parsed(page).references:
            parsed = urlsplit(reference)
            if tag in resource_tags:
                if parsed.scheme == "data":
                    continue
                assert not parsed.scheme and not parsed.netloc, (
                    f"remote runtime asset in {page}: {reference}"
                )


@pytest.mark.skipif(
    not (DIST / "index.html").is_file(), reason="run npm run build:site before output checks"
)
def test_build_preserves_static_routes_assets_and_current_support_matrix() -> None:
    routes = [
        "index.html",
        "data/support-matrix.json",
        "data/repository-scan-results.json",
        "diagrams/fuse-scan.html",
        "diagrams/fuse-scan.workflow.json",
        "diagrams/fuse-ghidra-pipeline.html",
        "diagrams/fuse-finding-model.html",
        "regression/index.html",
        "fresh-validation/index.html",
        "benchmarks/index.html",
        "benchmarks/fuse/index.html",
        "benchmarks/model/index.html",
        "data/project-benchmark/current.json",
        "data/project-benchmark/analysis-summary.json",
        "data/project-benchmark/controlled-coverage.json",
        "data/project-benchmark/current.md",
        "data/project-benchmark/index.json",
        "data/project-benchmark/charts/scan-throughput.svg",
        "data/project-benchmark/charts/scan-time-vs-size.svg",
        "data/project-benchmark/charts/memory-by-repository.svg",
        "data/project-benchmark/charts/controlled-coverage.svg",
        "data/project-benchmark/charts/rtl-parser-comparison.svg",
    ]
    for route in routes:
        assert (DIST / route).is_file(), route

    project_report_root = ROOT / "reports" / "project-benchmark"
    project_dist_root = DIST / "data" / "project-benchmark"
    snapshot_index = json.loads(
        (project_report_root / "index.json").read_text(encoding="utf-8")
    )
    for snapshot in snapshot_index["snapshots"]:
        for field in ("benchmark_path", "analysis_path", "markdown_path"):
            artifact_path = Path(*snapshot[field].split("/"))
            source = project_report_root / artifact_path
            output = project_dist_root / artifact_path
            assert source.is_file(), source
            assert output.is_file(), output.relative_to(DIST)
            assert output.read_bytes() == source.read_bytes(), output.relative_to(DIST)

    preserved = [
        (SITE / "data" / "support-matrix.json", DIST / "data" / "support-matrix.json"),
        (
            SITE / "data" / "repository-scan-results.json",
            DIST / "data" / "repository-scan-results.json",
        ),
        (SITE / "diagrams" / "fuse-scan.html", DIST / "diagrams" / "fuse-scan.html"),
        (SITE / "styles.css", DIST / "styles.css"),
        (
            ROOT / "reports" / "project-benchmark" / "current.json",
            DIST / "data" / "project-benchmark" / "current.json",
        ),
        (
            ROOT / "reports" / "project-benchmark" / "analysis-summary.json",
            DIST / "data" / "project-benchmark" / "analysis-summary.json",
        ),
        (
            ROOT / "reports" / "project-benchmark" / "current.md",
            DIST / "data" / "project-benchmark" / "current.md",
        ),
        (
            ROOT / "reports" / "project-benchmark" / "index.json",
            DIST / "data" / "project-benchmark" / "index.json",
        ),
        (
            ROOT / "docs" / "figures" / "fuse-finding-model.svg",
            DIST / "assets" / "figures" / "fuse-finding-model.svg",
        ),
        (
            ROOT / "docs" / "figures" / "fuse-trust-boundaries.svg",
            DIST / "assets" / "figures" / "fuse-trust-boundaries.svg",
        ),
        (
            ROOT / "docs" / "diagrams" / "fuse-trust-boundaries.html",
            DIST / "assets" / "diagrams" / "fuse-trust-boundaries.html",
        ),
    ]
    for source, output in preserved:
        assert output.read_bytes() == source.read_bytes(), output.relative_to(DIST)


@pytest.mark.skipif(
    not (DIST / "index.html").is_file(), reason="run npm run build:site before output checks"
)
def test_all_built_local_links_and_resources_resolve() -> None:
    resource_tags = {
        "script",
        "link",
        "img",
        "iframe",
        "source",
        "video",
        "audio",
        "track",
        "object",
        "embed",
    }
    for page in DIST.rglob("*.html"):
        parsed_page = _parsed(page)
        for tag, reference in parsed_page.references:
            parsed = urlsplit(reference)
            if parsed.scheme or parsed.netloc:
                if parsed.scheme == "data":
                    continue
                assert tag not in resource_tags, f"remote runtime asset in {page}: {reference}"
                continue

            if parsed.path.startswith("/"):
                target = DIST / unquote(parsed.path.lstrip("/"))
            else:
                target = page.parent / unquote(parsed.path)
            if not parsed.path:
                target = page
            if target.is_dir():
                target = target / "index.html"
            assert target.is_file(), f"missing local reference in {page}: {reference}"

            if parsed.fragment:
                target_ids = _parsed(target).ids if target.suffix == ".html" else set()
                assert unquote(parsed.fragment) in target_ids, (
                    f"missing fragment in {page}: {reference}"
                )
