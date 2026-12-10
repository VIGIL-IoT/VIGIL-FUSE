from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vigil_fuse.branding import ASCII_MARK, TAGLINE, get_version
from vigil_fuse.model import AnalyzerStatus
from vigil_fuse.report_pdf import _render_report, write_pdf_report
from vigil_fuse.report_semantics import analyzer_presentation_detail


class PDFReportTests(unittest.TestCase):
    def _result(self) -> SimpleNamespace:
        finding = SimpleNamespace(
            id="FUSE-FIND-001",
            severity="high",
            confidence="medium",
            title="Credential & key",
            rule_id="FUSE001",
            category="secrets",
            file="src/config_file.c",
            start_line=12,
            evidence=r"password = \input{unsafe} 100%",
            explanation="A matching credential-like literal was found.",
            potential_impact="A deployed credential may be exposed.",
            remediation="Use a secret store and rotate exposed credentials.",
            references=("https://example.invalid/security-guidance",),
        )
        return SimpleNamespace(
            findings=(finding,),
            files_discovered=14,
            files_scanned=12,
            files_selected=13,
            files_skipped=1,
            files_filtered=0,
            unsupported_file_types={},
            discovery_complete=False,
            limits_reached=("source byte limit",),
            analyzers=(),
            target=r"C:\project\firmware & tests",
            profile="generic",
            target_kind="directory",
            started_at="2026-11-14T10:00:00Z",
            completed_at="2026-11-14T10:00:02Z",
        )

    def test_latex_keeps_severity_and_confidence_separate_and_escapes_input(self) -> None:
        report = _render_report(self._result())

        self.assertIn(r"\textbf{Severity:} high", report)
        self.assertIn(r"\textbf{Confidence:} medium", report)
        self.assertIn("FUSE-FIND-001", report)
        self.assertIn("security-guidance", report)
        self.assertIn(r"\&", report)
        self.assertIn(r"\textbackslash{}\allowbreak{}input", report)
        self.assertIn(r"\%", report)
        self.assertIn("source byte limit", report)
        self.assertIn(r"\setmainfont{Times New Roman}", report)
        self.assertIn(ASCII_MARK[0].replace(" ", r"\ "), report)
        self.assertIn("by VIGIL", report)
        self.assertIn(TAGLINE, report)
        # FOOTER_TEXT gets LaTeX-escaped with line breaks
        self.assertIn("LOCAL ANALYSIS", report)
        self.assertIn("Type", report)
        self.assertIn("help", report)
        self.assertIn("begin", report)
        self.assertIn(f"v{get_version()}", report)

    def test_zero_finding_message_with_incomplete_analyzers(self) -> None:
        """Test zero-finding message when analyzers are incomplete."""
        result = self._result()
        result.findings = ()
        result.analyzers = (AnalyzerStatus("test-analyzer", "failed"),)
        report = _render_report(result)
        self.assertIn("No findings from completed analyzers", report)
        self.assertIn("Analysis incomplete", report)
        self.assertIn("test-analyzer", report)

    def test_zero_findings_treats_skipped_as_omission_and_partial_as_incomplete(self) -> None:
        result = self._result()
        result.findings = ()
        result.discovery_complete = True
        result.limits_reached = ()
        result.analyzers = (AnalyzerStatus("optional", "skipped"),)
        skipped_report = _render_report(result)
        self.assertIn("No findings detected in evaluated coverage", skipped_report)
        self.assertNotIn("Analysis incomplete", skipped_report)

        result.analyzers = (AnalyzerStatus("semgrep", "partial"),)
        partial_report = _render_report(result)
        self.assertIn("Analysis incomplete", partial_report)
        self.assertIn("semgrep", partial_report)

    def test_advisory_summary_distinguishes_not_run_from_completed_zero(self) -> None:
        result = self._result()
        result.findings = ()
        result.discovery_complete = True
        result.limits_reached = ()
        result.analyzers = (AnalyzerStatus("osv-scanner", "skipped", findings=0),)
        skipped_report = _render_report(result)
        self.assertIn("Advisory analysis: OSV-Scanner NOT RUN", skipped_report)
        self.assertNotIn("0 vulnerabilities", skipped_report)

        result.analyzers = (AnalyzerStatus("osv-scanner", "completed", findings=0),)
        completed_report = _render_report(result)
        self.assertIn(
            "Advisory analysis: OSV-Scanner completed; 0 advisories observed in evaluated coverage",
            completed_report,
        )

    def test_zero_finding_message_with_incomplete_discovery(self) -> None:
        """Test zero-finding message when discovery is incomplete."""
        result = self._result()
        result.findings = ()
        result.discovery_complete = False
        result.analyzers = ()
        report = _render_report(result)
        self.assertIn("No findings detected in evaluated coverage", report)
        self.assertIn("Discovery incomplete", report)

    def test_analyzer_status_with_detail(self) -> None:
        """Test analyzer status includes detail field when available."""
        result = self._result()
        result.analyzers = (
            AnalyzerStatus("test-analyzer", "failed", detail="required executable not detected"),
        )
        report = _render_report(result)
        self.assertIn("test-analyzer", report)
        self.assertIn("failed", report)
        self.assertIn("Analyzer returned unusable output or crashed", report)
        self.assertIn("required executable not detected", report)

    def test_analyzer_detail_is_bounded_in_pdf_presentation(self) -> None:
        result = self._result()
        detail = "diagnostic-" * 60
        result.analyzers = (AnalyzerStatus("test-analyzer", "failed", detail=detail),)

        report = _render_report(result)

        self.assertIn("Analyzer returned unusable output or crashed", report)
        bounded_detail = analyzer_presentation_detail(detail)
        self.assertEqual(480, len(bounded_detail or ""))
        self.assertTrue((bounded_detail or "").endswith("…"))
        self.assertLess(report.count("diagnostic-"), 44)
        self.assertIn(r"\texttt{U+2026}", report)

    def test_pdf_explains_source_profile_file_counts_and_breaks_long_content(self) -> None:
        result = self._result()
        result.unsupported_file_types = {".md": 3}
        result.files_filtered = 2
        finding = result.findings[0]
        canonical_path = "C:\\" + "nested-directory_" * 18 + "firmware-image.bin"
        finding.file = canonical_path
        finding.title = "long-title-" * 20

        report = _render_report(result)

        self.assertIn("Files not selected by source profile: 3", report)
        self.assertNotIn("Unsupported file types: 3", report)
        self.assertIn("Files filtered by path policy: 2", report)
        self.assertIn("Other FUSE inventory lanes may still recognize these file types", report)
        self.assertIn(r"\usepackage{needspace}", report)
        self.assertIn(r"\Needspace{4\baselineskip}", report)
        self.assertIn(r"\allowbreak{}", report)
        self.assertEqual(canonical_path, finding.file)

    def test_writer_prefers_xelatex_for_times_new_roman_pdf(self) -> None:
        def compile_xelatex(arguments: list[str], **options: object) -> SimpleNamespace:
            self.assertEqual(Path(arguments[0]).name, "xelatex")
            self.assertIn("-disable-installer", arguments)
            build_dir = Path(str(options["cwd"]))
            self.assertIn(
                r"\setmainfont{Times New Roman}", (build_dir / "fuse-report.tex").read_text()
            )
            (build_dir / "fuse-report.pdf").write_bytes(b"%PDF-1.4 test")
            return SimpleNamespace(returncode=0)

        with (
            TemporaryDirectory() as temporary,
            patch(
                "vigil_fuse.report_pdf.resolve_host_executable",
                side_effect=lambda name: f"/opt/miktex/bin/{name}" if name == "xelatex" else None,
            ),
            patch("vigil_fuse.report_pdf.subprocess.run", side_effect=compile_xelatex),
        ):
            pdf_path, note = write_pdf_report(self._result(), Path(temporary))

            self.assertIsNone(note)
            self.assertTrue(pdf_path and pdf_path.is_file())

    def test_pdflatex_template_uses_times_compatible_fallback(self) -> None:
        report = _render_report(self._result(), xelatex=False)

        self.assertIn(r"\usepackage{mathptmx}", report)
        self.assertNotIn(r"\usepackage{fontspec}", report)

    def test_missing_latex_keeps_source_without_claiming_pdf_exists(self) -> None:
        with (
            TemporaryDirectory() as temporary,
            patch("vigil_fuse.report_pdf.resolve_host_executable", return_value=None),
        ):
            output_dir = Path(temporary)
            pdf_path, note = write_pdf_report(self._result(), output_dir)
            self.assertIsNone(pdf_path)
            self.assertIn("xelatex and pdflatex were not found", note or "")
            self.assertTrue((output_dir / "fuse-report.tex").is_file())
            self.assertFalse((output_dir / "fuse-report.pdf").exists())

    def test_pdf_uses_shared_branding_constants(self) -> None:
        """Verify PDF report header uses shared branding from branding module."""
        report = _render_report(self._result())

        # Check that all branding text from the shared module is present
        # Note: These are LaTeX-escaped in the output
        self.assertIn("Firmware", report)
        self.assertIn("Unified Security Engine", report)
        self.assertIn(TAGLINE, report)
        # FOOTER_TEXT gets LaTeX-escaped with line breaks
        self.assertIn("LOCAL ANALYSIS", report)
        self.assertIn("Type", report)
        self.assertIn("help", report)
        self.assertIn("begin", report)
        self.assertIn(f"v{get_version()}", report)

        # Check ASCII artwork is used
        for line in ASCII_MARK:
            self.assertIn(line.replace(" ", r"\ "), report)


if __name__ == "__main__":
    unittest.main()
