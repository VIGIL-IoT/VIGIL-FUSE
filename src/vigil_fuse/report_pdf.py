from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from .analyzer_runtime import resolve_host_executable
from .branding import (
    BRAND_FRAME_COLOR,
    ASCII_MARK,
    ORGANIZATION,
    PRODUCT_NAME,
    PRODUCT_FULL_NAME,
    REPORT_FOOTER_TEXT,
    TAGLINE,
    UNICODE_MARK,
    get_version,
    letter_spaced_mark,
)
from .model import ScanResult
from .report_semantics import (
    advisory_analysis_summary,
    analyzer_presentation_detail,
    incomplete_analyzer_names,
)
from .text_safety import safe_report_text
from .path_safety import (
    assert_no_path_aliases,
    ensure_safe_directory,
    safe_write_bytes,
    safe_write_text,
)


_LATEX_ESCAPES = str.maketrans(
    {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
)


def _latex_text(value: object, *, limit: int = 1600) -> str:
    text = safe_report_text(value, limit=limit) or "Not provided"
    rendered: list[str] = []
    unbroken_length = 0
    for character in text:
        if ord(character) > 127:
            escaped = r"\texttt{U+" + f"{ord(character):04X}" + "}"
        else:
            escaped = character.translate(_LATEX_ESCAPES)
        rendered.append(escaped)
        if character.isspace():
            unbroken_length = 0
            continue
        unbroken_length += 1
        if character in "/\\" or unbroken_length >= 32:
            rendered.append(r"\allowbreak{}")
            unbroken_length = 0
    return "".join(rendered)


def _latex_brand_mark(
    mark: tuple[str, ...], *, font: str, size: tuple[int, int] = (13, 14)
) -> str:
    lines = []
    for line in mark:
        lines.append(
            r"\makebox[\linewidth][c]{"
            + r"\textcolor{frame}{"
            + font
            + rf"\fontsize{{{size[0]}}}{{{size[1]}}}\selectfont "
            + line.replace(" ", r"\ ")
            + "}}"
        )
    return r"\par ".join(lines)


def _latex_rgb(color: str) -> str:
    return ",".join(f"{int(color[index : index + 2], 16) / 255:.4f}" for index in (1, 3, 5))


def _get_zero_finding_message(result: ScanResult) -> str:
    """Generate context-aware message for zero findings."""
    incomplete_analyzers = incomplete_analyzer_names(result.analyzers)
    if incomplete_analyzers:
        return (
            "No findings from completed analyzers. "
            f"Analysis incomplete: {', '.join(incomplete_analyzers)} "
            "did not complete successfully."
        )
    if not result.discovery_complete:
        return (
            "No findings detected in evaluated coverage. "
            "Discovery incomplete; some paths were not evaluated."
        )
    if result.limits_reached:
        return (
            "No findings detected in evaluated coverage. "
            f"Analysis limits reached: {', '.join(result.limits_reached)}."
        )
    return "No findings detected in evaluated coverage."


def _render_report(result: ScanResult, *, xelatex: bool = True) -> str:
    counts = {name: 0 for name in ("critical", "high", "medium", "low", "info", "unknown")}
    for finding in result.findings:
        counts[finding.severity] += 1

    findings = []
    for finding in result.findings:
        location = _latex_text(finding.file)
        if finding.start_line is not None:
            location += f" : {finding.start_line}"
        findings.append(
            "\\Needspace{8\\baselineskip}\n"
            "\\subsection*{\\textcolor{signal}{"
            + _latex_text(finding.severity.upper())
            + "} \\textbar{} "
            + _latex_text(finding.title)
            + "}\n"
            + "\\textbf{Finding ID:} \\texttt{"
            + _latex_text(finding.id)
            + "} \\quad \\textbf{Rule:} \\texttt{"
            + _latex_text(finding.rule_id)
            + "} \\quad \\textbf{Severity:} "
            + _latex_text(finding.severity)
            + " \\quad \\textbf{Confidence:} "
            + _latex_text(finding.confidence)
            + " \\quad \\textbf{Category:} "
            + _latex_text(finding.category)
            + "\\\\[3pt]\n\\textbf{Location:} "
            + location
            + "\\\\[3pt]\n\\textbf{Evidence:} \\begin{quote}\\small "
            + _latex_text(finding.evidence)
            + "\\end{quote}\n\\textbf{Explanation:} "
            + _latex_text(finding.explanation)
            + "\\\\[3pt]\n\\textbf{Potential impact:} "
            + _latex_text(finding.potential_impact)
            + "\\\\[3pt]\n\\textbf{Remediation:} "
            + _latex_text(finding.remediation)
            + "\\\\[3pt]\n\\textbf{References:} "
            + _latex_text("; ".join(finding.references) if finding.references else "None listed")
        )

    finding_section = (
        "\n\\section*{Findings}\n" + "\n\\medskip\n".join(findings)
        if findings
        else "\n\\section*{Findings}\n" + _latex_text(_get_zero_finding_message(result))
    )
    coverage_lines = [
        f"Files discovered: {result.files_discovered}",
        f"Files selected: {result.files_selected}",
        f"Files scanned: {result.files_scanned}",
        f"Files skipped: {result.files_skipped}",
    ]
    if result.files_filtered:
        coverage_lines.append(f"Files filtered by path policy: {result.files_filtered}")
    if result.unsupported_file_types:
        unsupported_count = sum(result.unsupported_file_types.values())
        coverage_lines.append(f"Files not selected by source profile: {unsupported_count}")
        coverage_lines.append("Other FUSE inventory lanes may still recognize these file types.")
    coverage_lines.append("Discovery complete: " + ("yes" if result.discovery_complete else "no"))
    advisory_summary = advisory_analysis_summary(result.analyzers)
    if advisory_summary:
        coverage_lines.append(advisory_summary)
    if result.limits_reached:
        coverage_lines.append("Limits reached: " + ", ".join(result.limits_reached))
    coverage = "\\\\\n".join(_latex_text(line) for line in coverage_lines)
    analyzers = []
    for item in result.analyzers:
        name = safe_report_text(item.name, limit=128) or "Analyzer"
        line = f"{name}: {item.status} - {item.status_explanation}"
        detail = analyzer_presentation_detail(item.detail)
        if detail:
            line += f" (detail: {detail})"
        analyzers.append(line)
    analyzer_section = (
        "\\section*{Analysis stages}\n" + "\\\\\n".join(_latex_text(item) for item in analyzers)
        if analyzers
        else ""
    )
    severity_counts = (
        " \\quad ".join(
            f"\\textbf{{{_latex_text(name.title())}}} {count}"
            for name, count in counts.items()
            if count
        )
        or "No findings"
    )
    unicode_logo = _latex_brand_mark(
        letter_spaced_mark(UNICODE_MARK, gap=2), font=r"\fusemarkfont", size=(13, 14)
    )
    ascii_logo = _latex_brand_mark(ASCII_MARK, font=r"\ttfamily", size=(18, 19))
    if xelatex:
        mark_font_setup = (
            r"""\newif\iffusemarkunicode
\IfFontExistsTF{Consolas}{\newfontfamily\fusemarkfont{Consolas}\fusemarkunicodetrue}{
\IfFontExistsTF{DejaVu Sans Mono}{\newfontfamily\fusemarkfont{DejaVu Sans Mono}\fusemarkunicodetrue}{
\IfFontExistsTF{Menlo}{\newfontfamily\fusemarkfont{Menlo}\fusemarkunicodetrue}{
\IfFontExistsTF{Cascadia Mono}{\newfontfamily\fusemarkfont{Cascadia Mono}\fusemarkunicodetrue}{
\newcommand{\fusemarkfont}{\ttfamily}\fusemarkunicodefalse}}}}
\newcommand{\fusebrandlogo}{\begingroup\setlength{\parskip}{0pt}\iffusemarkunicode
"""
            + unicode_logo
            + r"\else "
            + ascii_logo
            + r"\fi\endgroup}"
        )
        brand_logo = r"\fusebrandlogo"
    else:
        mark_font_setup = ""
        brand_logo = ascii_logo
    font_setup = (
        r"\usepackage{fontspec}"
        "\n"
        r"\setmainfont{Times New Roman}"
        "\n"
        r"\setsansfont{Times New Roman}"
        if xelatex
        else r"\usepackage[T1]{fontenc}"
        "\n"
        r"\usepackage[utf8]{inputenc}"
        "\n"
        r"\usepackage{mathptmx}"
    )

    # Pre-escape branding text for LaTeX
    product_full_name_escaped = _latex_text(PRODUCT_FULL_NAME)
    tagline_escaped = _latex_text(TAGLINE)
    footer_text_escaped = _latex_text(REPORT_FOOTER_TEXT)
    version_escaped = _latex_text(get_version())
    frame_rgb = _latex_rgb(BRAND_FRAME_COLOR)

    return rf"""\documentclass[10pt,a4paper]{{article}}
{font_setup}
{mark_font_setup}
\usepackage{{color}}
\usepackage{{needspace}}
\definecolor{{signal}}{{rgb}}{{0.851,0.169,0.129}}
\definecolor{{frame}}{{rgb}}{{{frame_rgb}}}
\setlength{{\oddsidemargin}}{{-15.6pt}}
\setlength{{\textwidth}}{{481pt}}
\setlength{{\topmargin}}{{-15.6pt}}
\setlength{{\headheight}}{{0pt}}
\setlength{{\headsep}}{{0pt}}
\setlength{{\textheight}}{{720pt}}
\setlength{{\parindent}}{{0pt}}
\setlength{{\parskip}}{{5pt}}
\emergencystretch=2em
\begin{{document}}
\begin{{center}}
{{\setlength{{\fboxsep}}{{6pt}}\setlength{{\fboxrule}}{{0.8pt}}\color{{frame}}
\fbox{{\begin{{minipage}}{{0.86\linewidth}}
\color{{black}}\centering
{{\setlength{{\parskip}}{{0pt}}
{brand_logo}
\par}}
{{\large {product_full_name_escaped}\par}}
{{\small by {_latex_text(ORGANIZATION)} \textbullet{{}} v{version_escaped}\par}}
{{\small {tagline_escaped}\par}}
{{\small\texttt{{{footer_text_escaped}}}}}
\end{{minipage}}}}}}
\par
\vspace{{7pt}}
{{\Large\bfseries Scan report\par}}
\end{{center}}

\textbf{{Target:}} {_latex_text(result.target)}\\
\textbf{{Profile:}} {_latex_text(result.profile)} \quad
\textbf{{Input:}} {_latex_text(result.target_kind)}\\
\textbf{{Started:}} {_latex_text(result.started_at)} \quad
\textbf{{Completed:}} {_latex_text(result.completed_at)}

\section*{{Scan summary}}
\begin{{tabular}}{{ccc}}
{{\Large\color{{signal}}{result.files_scanned}}} & {{\Large\color{{signal}}{len(result.findings)}}} & {{\Large\color{{signal}}{result.files_skipped}}}\\
Files scanned & Findings & Files skipped
\end{{tabular}}

\textbf{{Severity:}} {severity_counts}

\textbf{{Coverage}}\\
{coverage}

{analyzer_section}
{finding_section}

\vfill
{{\footnotesize {PRODUCT_NAME} reports static review leads and analysis coverage. A finding is not a confirmed vulnerability. Severity describes potential impact; confidence describes evidence strength. Review the evidence and limits before making deployment decisions.\par}}
\end{{document}}
"""


def write_pdf_report(
    result: ScanResult, output_dir: Path, *, target: Path | None = None
) -> tuple[Path | None, str | None]:
    """Save a LaTeX report and compile it when a supported engine is available."""
    output_dir = ensure_safe_directory(output_dir)
    tex_path = output_dir / "fuse-report.tex"
    pdf_path = output_dir / "fuse-report.pdf"
    if target is None:
        xelatex = resolve_host_executable("xelatex")
        pdflatex = resolve_host_executable("pdflatex")
    else:
        xelatex = resolve_host_executable("xelatex", target=target)
        pdflatex = resolve_host_executable("pdflatex", target=target)
    engine = xelatex or pdflatex
    source = _render_report(result, xelatex=xelatex is not None)
    safe_write_text(tex_path, source)
    if engine is None:
        return None, "xelatex and pdflatex were not found; the LaTeX source was saved."

    try:
        with tempfile.TemporaryDirectory(prefix="vigil-fuse-report-") as temporary:
            build_dir = Path(temporary)
            assert_no_path_aliases(build_dir)
            safe_write_text(build_dir / tex_path.name, source)
            arguments = [engine]
            if "miktex" in engine.casefold():
                arguments.append("-disable-installer")
            arguments.extend(
                [
                    "-no-shell-escape",
                    "-interaction=nonstopmode",
                    "-halt-on-error",
                    tex_path.name,
                ]
            )
            completed = subprocess.run(
                arguments,
                cwd=build_dir,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
            compiled_pdf = build_dir / "fuse-report.pdf"
            if completed.returncode != 0 or not compiled_pdf.is_file():
                return (
                    None,
                    f"{Path(engine).name} could not build the PDF; the LaTeX source was saved.",
                )
            safe_write_bytes(pdf_path, compiled_pdf.read_bytes())
    except (OSError, subprocess.TimeoutExpired):
        return None, "PDF compilation failed; the LaTeX source was saved."
    note = (
        "XeLaTeX was unavailable; the report uses a Times-compatible font."
        if xelatex is None
        else None
    )
    return pdf_path, note
