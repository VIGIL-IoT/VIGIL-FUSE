from __future__ import annotations

from contextlib import redirect_stdout
import builtins
from dataclasses import replace
from io import StringIO
import os
from pathlib import Path
from unittest.mock import patch

from vigil_fuse.cliui import Session
from vigil_fuse.finding_query import (
    filter_findings,
    filter_review_findings,
    paginate_findings,
    sort_findings,
)
from vigil_fuse.model import (
    AnalyzerStatus,
    CodeFlowLocation,
    DependencyComponent,
    Finding,
    ScanResult,
    VexReview,
)
from vigil_fuse.report_semantics import incomplete_analyzer_names


def make_finding(
    *,
    finding_id: str = "id-1",
    fingerprint: str = "fp-1",
    rule_id: str = "FUSE001",
    severity: str = "medium",
    confidence: str = "medium",
    title: str | None = None,
    file: str = "src/main.c",
    start_line: int | None = 4,
    evidence: str = "safe evidence",
    analyzer: str = "fuse-native",
    component: DependencyComponent | None = None,
    cwe: tuple[str, ...] = (),
    code_flow: tuple[tuple[CodeFlowLocation, ...], ...] = (),
    vex_review: VexReview | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        fingerprint=fingerprint,
        rule_id=rule_id,
        rule_version="1.0",
        analyzer=analyzer,
        title=title or f"Review {rule_id}",
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        category="configuration",
        file=file,
        start_line=start_line,
        end_line=start_line,
        evidence=evidence,
        explanation="The rule matched a review candidate.",
        potential_impact="Impact depends on deployment context.",
        remediation="Review the configuration.",
        applicability="candidate",
        validation_method="static",
        validation_status="not-validated",
        component=component,
        cwe=cwe,
        code_flow=code_flow,
        vex_review=vex_review,
    )


def make_result(findings: tuple[Finding, ...]) -> ScanResult:
    return ScanResult(
        target="project",
        target_kind="directory",
        profile="generic",
        started_at="",
        completed_at="",
        input_manifest_sha256="0" * 64,
        files_discovered=1,
        files_selected=1,
        files_filtered=0,
        files_scanned=1,
        files_skipped_by_reason={},
        rules_available=(),
        rules_enabled=(),
        analyzers=(AnalyzerStatus("fuse-native", "completed", findings=len(findings)),),
        findings=findings,
    )


def test_sort_is_severity_and_confidence_descending_then_stable_identity() -> None:
    findings = [
        make_finding(finding_id="medium", severity="medium", confidence="high"),
        make_finding(finding_id="low-confidence", severity="high", confidence="low"),
        make_finding(finding_id="rule-b", severity="high", confidence="high", rule_id="FUSE002"),
        make_finding(finding_id="rule-a", severity="high", confidence="high", rule_id="FUSE001"),
        make_finding(finding_id="unknown", severity="unknown", confidence="high"),
    ]

    assert [item.id for item in sort_findings(findings)] == [
        "rule-a",
        "rule-b",
        "low-confidence",
        "medium",
        "unknown",
    ]


def test_sort_report_mappings_uses_nested_location_and_fingerprint_tie_break() -> None:
    findings = [
        {
            "id": "second",
            "fingerprint": "z-fingerprint",
            "rule_id": "RULE",
            "severity": "high",
            "confidence": "high",
            "location": {"file": "src/a.c", "start_line": 2},
        },
        {
            "id": "first",
            "fingerprint": "a-fingerprint",
            "rule_id": "RULE",
            "severity": "high",
            "confidence": "high",
            "location": {"file": "src/a.c", "start_line": 2},
        },
    ]

    ordered = sort_findings(findings)
    assert [item["id"] for item in ordered] == ["first", "second"]


def test_composable_filters_cover_review_fields_without_searching_evidence() -> None:
    component = DependencyComponent("openssl", "3.0", "pypi")
    target = make_finding(
        severity="high",
        confidence="high",
        file="firmware/config.c",
        cwe=("CWE-798",),
        component=component,
        evidence="secret-evidence-token",
    )
    other = make_finding(
        finding_id="other",
        fingerprint="other-fp",
        severity="high",
        confidence="low",
        file="src/other.c",
    )

    selected = filter_review_findings(
        [target, other],
        {
            "severity": "HIGH",
            "confidence": "high",
            "file": "firmware/",
            "cwe": "798",
            "component": "OpenSSL",
            "validation": "static",
            "search": "configuration openssl",
        },
    )
    assert selected == [target]
    assert filter_review_findings([target], {"search": "secret-evidence-token"}) == []
    assert filter_review_findings([target], {"rule": "fuse001"}) == [target]


def test_legacy_gui_filter_and_shared_pagination_contract() -> None:
    findings = [
        {"rule_id": "A", "severity": "high", "title": "Credential", "location": {"file": "a.c"}},
        {"rule_id": "B", "severity": "low", "title": "Other", "location": {"file": "b.c"}},
    ]
    assert filter_findings(findings, "credential", "severity", "high") == [findings[0]]
    first, page, max_page = paginate_findings(findings, 99, page_size=1)
    assert (first, page, max_page) == ([findings[1]], 1, 1)


def test_unknown_severity_remains_filterable_as_its_own_value() -> None:
    known = make_finding(finding_id="known", severity="high")
    unknown = make_finding(finding_id="unknown", severity="unknown")
    assert filter_review_findings([known, unknown], {"severity": "unknown"}) == [unknown]


def test_session_list_uses_scan_result_and_composes_filters_without_dispatch() -> None:
    high = make_finding(finding_id="high", severity="high", confidence="high")
    medium = make_finding(finding_id="medium", severity="medium", confidence="high")
    session = Session(Path("project"), result=make_result((medium, high)))

    with redirect_stdout(StringIO()) as output:
        session.execute("/findings severity high confidence high", lambda *a, **k: 99)
        session.execute("/findings search configuration", lambda *a, **k: 99)

    assert session.visible_findings == [high]
    assert "Findings: 1 match / 2 total" in output.getvalue()
    assert "Filters: confidence=high, search=configuration, severity=high" in output.getvalue()
    assert "high" in output.getvalue()
    assert "What this means" not in output.getvalue()


def test_new_scan_result_resets_old_review_filters_and_page() -> None:
    previous = make_finding(finding_id="previous")
    session = Session(
        Path("project"),
        result=make_result((previous,)),
        finding_filters={"severity": "low"},
        finding_page=4,
        visible_findings=[previous],
    )

    current = make_finding(finding_id="current", severity="high")
    session.save_result(make_result((current,)), None)

    assert session.finding_filters == {}
    assert session.finding_page == 0
    assert session.visible_findings == []


def test_session_pages_clamp_and_filter_changes_reset_page() -> None:
    findings = tuple(
        make_finding(
            finding_id=f"id-{index:02}",
            fingerprint=f"fp-{index:02}",
            file=f"src/{index:02}.c",
            start_line=index,
            severity="high",
        )
        for index in range(21)
    )
    session = Session(Path("project"), result=make_result(findings))
    with redirect_stdout(StringIO()):
        session.execute("/findings", lambda *a, **k: 99)
        assert len(session.visible_findings) == 20
        session.execute("/findings next", lambda *a, **k: 99)
        assert session.finding_page == 1
        assert [finding.id for finding in session.visible_findings] == ["id-20"]
        session.execute("/findings page 1", lambda *a, **k: 99)
        assert session.finding_page == 0
        session.execute("/findings page 99", lambda *a, **k: 99)
        assert session.finding_page == 1
        session.execute("/findings severity low", lambda *a, **k: 99)
        assert session.finding_page == 0
        assert session.visible_findings == []
        session.execute("/findings clear severity", lambda *a, **k: 99)
        assert len(session.visible_findings) == 20
        session.execute("/findings clear", lambda *a, **k: 99)
        assert session.finding_filters == {}


def test_finding_selection_is_exact_or_page_local_and_rejects_ambiguity() -> None:
    first = make_finding(finding_id="exact-id", fingerprint="shared-fp", severity="high")
    second = make_finding(finding_id="other-id", fingerprint="shared-fp", severity="low")
    session = Session(Path("project"), result=make_result((second, first)))

    with redirect_stdout(StringIO()) as output:
        session.execute("/findings", lambda *a, **k: 99)
        session.execute("/finding 1", lambda *a, **k: 99)
    assert "ID: exact-id" in output.getvalue()

    with redirect_stdout(StringIO()) as output:
        session.execute("/finding exact-id", lambda *a, **k: 99)
        session.execute("/finding shared-fp", lambda *a, **k: 99)
        session.execute("/finding FUSE001", lambda *a, **k: 99)
        session.execute("/finding 0", lambda *a, **k: 99)
    assert "ID: exact-id" in output.getvalue()
    assert "ambiguous" in output.getvalue()
    assert "No exact finding ID or fingerprint" in output.getvalue()
    assert "outside the current visible page" in output.getvalue()


def test_detail_keeps_judgments_separate_and_bounds_safe_optional_fields() -> None:
    flow = (
        (
            CodeFlowLocation("src/input.c", 12, ("source",)),
            CodeFlowLocation("src/check.c", 28, ("validation",)),
        ),
    )
    finding = make_finding(
        severity="high",
        confidence="low",
        evidence="E" * 1200 + "TAIL-MUST-NOT-APPEAR",
        component=DependencyComponent("openssl", "3.0", "pypi", "pkg:pypi/openssl@3.0"),
        cwe=("CWE-798",),
        code_flow=flow,
        vex_review=VexReview("under-investigation", "needs review", "context supplied by VEX"),
    )
    session = Session(Path("project"), result=make_result((finding,)))

    with redirect_stdout(StringIO()) as output:
        session.execute("/finding 1", lambda *a, **k: 99)
    rendered = output.getvalue()
    assert "Severity: high" in rendered
    assert "Confidence: low" in rendered
    assert "Applicability: candidate" in rendered
    assert "Validation: not-validated (static)" in rendered
    assert "Analyzer coverage: completed" in rendered
    assert "Component: openssl, 3.0, pypi" in rendered
    assert "VEX review: under-investigation" in rendered
    assert "Path 1:" in rendered and "(source)" in rendered
    assert "TAIL-MUST-NOT-APPEAR" not in rendered
    assert "vigil-fuse reason <findings.json> --finding <exact-id>" in rendered


def test_finding_detail_wraps_to_narrow_and_wide_terminal_widths() -> None:
    finding = make_finding(evidence="Long evidence text " * 20)
    session = Session(Path("project"), result=make_result((finding,)))
    for width in (40, 80, 120):
        with (
            redirect_stdout(StringIO()) as output,
            patch(
                "vigil_fuse.cliui.shutil.get_terminal_size",
                return_value=os.terminal_size((width, 24)),
            ),
        ):
            session.execute("/finding 1", lambda *a, **k: 99)
        assert all(len(line) <= width for line in output.getvalue().splitlines())


def test_no_result_and_zero_findings_are_conservative_and_do_not_scan() -> None:
    session = Session(Path("project"))
    with redirect_stdout(StringIO()) as output:
        session.execute("/findings", lambda *a, **k: (_ for _ in ()).throw(AssertionError()))
    assert "Run /scan" in output.getvalue()
    assert "no scan was started" in output.getvalue()

    session.result = make_result(())
    with redirect_stdout(StringIO()) as output:
        session.execute("/findings", lambda *a, **k: 99)
    assert "No findings from the enabled rules." in output.getvalue()
    assert "not a security verdict" in output.getvalue()


def test_skipped_analyzer_is_not_incomplete_but_partial_analyzer_is() -> None:
    skipped_session = Session(
        Path("project"),
        result=replace(make_result(()), analyzers=(AnalyzerStatus("optional", "skipped"),)),
    )
    with redirect_stdout(StringIO()) as output:
        skipped_session.execute("/findings", lambda *a, **k: 99)
    assert "No findings from the enabled rules." in output.getvalue()
    assert "Analysis incomplete" not in output.getvalue()

    partial_session = Session(
        Path("project"),
        result=replace(make_result(()), analyzers=(AnalyzerStatus("semgrep", "partial"),)),
    )
    with redirect_stdout(StringIO()) as output:
        partial_session.execute("/findings", lambda *a, **k: 99)
    assert "No findings from completed analyzers." in output.getvalue()
    assert "Analysis incomplete: semgrep" in output.getvalue()


def test_shared_zero_finding_status_set_flags_every_incomplete_stage() -> None:
    incomplete_statuses = (
        "failed",
        "partial",
        "unavailable",
        "incompatible",
        "blocked",
        "timeout",
    )
    statuses = tuple(
        AnalyzerStatus(f"stage-{status}", status) for status in incomplete_statuses
    ) + (
        AnalyzerStatus("optional", "skipped"),
        AnalyzerStatus("other-target", "unsupported"),
        AnalyzerStatus("ok", "completed"),
    )

    assert incomplete_analyzer_names(statuses) == tuple(
        f"stage-{status}" for status in incomplete_statuses
    )


def test_narrow_terminal_and_no_color_render_plain_ascii_compatible_rows() -> None:
    finding = make_finding(title="Firmware boot configuration")
    session = Session(Path("project"), result=make_result((finding,)))
    for width in (40, 80, 120):
        with (
            redirect_stdout(StringIO()) as output,
            patch(
                "vigil_fuse.cliui.shutil.get_terminal_size",
                return_value=os.terminal_size((width, 24)),
            ),
            patch.dict("os.environ", {"NO_COLOR": "1"}),
        ):
            session.execute("/findings", lambda *a, **k: 99)
        rendered = output.getvalue()
        assert "Firmware boot configuration" in rendered
        assert "\x1b[" not in rendered
        assert all(len(line) <= width for line in rendered.splitlines())


def test_basic_input_mode_keeps_review_commands_available_without_prompt_toolkit() -> None:
    original_import = builtins.__import__

    def import_without_prompt_toolkit(name, *args, **kwargs):
        if name == "prompt_toolkit" or name.startswith("prompt_toolkit."):
            raise ImportError("prompt toolkit disabled for fallback test")
        return original_import(name, *args, **kwargs)

    from vigil_fuse.cliui import run_session

    with (
        redirect_stdout(StringIO()) as output,
        patch("builtins.input", side_effect=["/findings", "/exit"]),
        patch("builtins.__import__", side_effect=import_without_prompt_toolkit),
    ):
        result = run_session(lambda *a, **k: (_ for _ in ()).throw(AssertionError()))

    assert result == 0
    assert "Basic input mode" in output.getvalue()
    assert "No scan result in this session" in output.getvalue()
