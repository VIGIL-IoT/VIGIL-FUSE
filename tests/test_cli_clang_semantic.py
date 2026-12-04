from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

from vigil_fuse.clang_analyzer import SemanticResult, findings_from_validated_calls
from vigil_fuse.cli import main
from vigil_fuse.model import AnalyzerStatus


class ClangSemanticCliTests(unittest.TestCase):
    def _project(self, root: Path) -> Path:
        root.mkdir()
        (root / "main.c").write_text(
            "void input(void) { char buffer[8]; gets(buffer); }\n", encoding="utf-8"
        )
        database = root / "compile_commands.json"
        database.write_text(
            json.dumps(
                [
                    {
                        "directory": ".",
                        "file": "main.c",
                        "arguments": ["clang", "-c", "main.c"],
                    }
                ]
            ),
            encoding="utf-8",
        )
        return database

    def _semantic_result(self, status: str = "completed") -> SemanticResult:
        findings = findings_from_validated_calls(
            (
                {
                    "kind": "call",
                    "name": "gets",
                    "file": "main.c",
                    "line": 1,
                    "column": 35,
                    "arguments": [],
                },
            )
        )
        return SemanticResult(
            status=AnalyzerStatus(
                "Clang semantic analyzer",
                status,  # type: ignore[arg-type]
                "18.1.3",
                "Validated Clang observations; gets() candidates only",
            ),
            coverage=({"file": "main.c", "state": "BUILD_INCLUDED"},),
            findings=findings,
        )

    def _scan(
        self,
        root: Path,
        database: Path,
        output_format: str,
        *,
        include: tuple[str, ...] = (),
        exclude: tuple[str, ...] = (),
    ) -> tuple[int, str]:
        stdout = StringIO()
        stderr = StringIO()
        arguments = [
            "scan",
            str(root),
            "--compile-commands",
            str(database.relative_to(root)),
            "--clang-semantic",
        ]
        for pattern in include:
            arguments.extend(("--include", pattern))
        for pattern in exclude:
            arguments.extend(("--exclude", pattern))
        arguments.extend(("--format", output_format))
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = main(
                arguments,
                _show_banner=False,
            )
        self._scan_stderr = stderr.getvalue()
        return exit_code, stdout.getvalue()

    def test_semantic_analysis_is_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            stdout = StringIO()
            with (
                redirect_stdout(stdout),
                redirect_stderr(StringIO()),
                patch("vigil_fuse.clang_analyzer.analyze") as analyze,
            ):
                exit_code = main(
                    [
                        "scan",
                        str(root),
                        "--compile-commands",
                        str(database.relative_to(root)),
                        "--format",
                        "json",
                    ],
                    _show_banner=False,
                )

        self.assertEqual(0, exit_code)
        analyze.assert_not_called()

    def test_json_report_contains_normalized_candidate_and_parse_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            with patch(
                "vigil_fuse.clang_analyzer.analyze",
                return_value=self._semantic_result(),
            ) as analyze:
                exit_code, output = self._scan(root, database, "json")

            report = json.loads(output)
            schema_path = (
                Path(__file__).parents[1]
                / "src"
                / "vigil_fuse"
                / "schemas"
                / "fuse-report-1.18.schema.json"
            )
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            Draft202012Validator(schema).validate(report)

        self.assertEqual(0, exit_code)
        analyze.assert_called_once_with(root, database, include=(), exclude=())
        candidate = next(item for item in report["findings"] if item["rule_id"] == "FUSE-CXX-001")
        self.assertEqual("main.c", candidate["location"]["file"])
        analyzer = next(
            item
            for item in report["coverage"]["analyzers"]
            if item["name"] == "Clang semantic analyzer"
        )
        self.assertEqual("completed", analyzer["status"])
        self.assertEqual(1, analyzer["parse_coverage"]["selected_files"])
        self.assertEqual(1, analyzer["parse_coverage"]["fully_parsed_files"])

    def test_cli_path_filters_are_passed_to_the_native_stage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            with patch(
                "vigil_fuse.clang_analyzer.analyze",
                return_value=self._semantic_result(),
            ) as analyze:
                self._scan(
                    root,
                    database,
                    "json",
                    include=("src/**", "main.c"),
                    exclude=("vendor/**",),
                )

        analyze.assert_called_once_with(
            root,
            database,
            include=("src/**", "main.c"),
            exclude=("vendor/**",),
        )

    def test_empty_cli_path_filter_reports_skipped_zero_coverage(self) -> None:
        skipped = SemanticResult(
            status=AnalyzerStatus(
                "Clang semantic analyzer",
                "skipped",
                detail="No compilation database translation units matched path filters",
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            with patch("vigil_fuse.clang_analyzer.analyze", return_value=skipped):
                exit_code, output = self._scan(
                    root,
                    database,
                    "json",
                    include=("vendor/**",),
                )

        report = json.loads(output)
        analyzer = next(
            item
            for item in report["coverage"]["analyzers"]
            if item["name"] == "Clang semantic analyzer"
        )
        self.assertEqual(2, exit_code, self._scan_stderr)
        self.assertEqual("skipped", analyzer["status"])
        self.assertEqual(0, analyzer["parse_coverage"]["selected_files"])
        self.assertEqual(0, analyzer["parse_coverage"]["not_processed_files"])

    def test_sarif_report_contains_the_same_native_candidate_and_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            with patch(
                "vigil_fuse.clang_analyzer.analyze",
                return_value=self._semantic_result(),
            ):
                exit_code, output = self._scan(root, database, "sarif")

        report = json.loads(output)
        run = report["runs"][0]
        finding = next(item for item in run["results"] if item["ruleId"] == "FUSE-CXX-001")
        analyzer = next(
            item
            for item in run["properties"]["analyzers"]
            if item["name"] == "Clang semantic analyzer"
        )
        self.assertEqual(0, exit_code)
        self.assertEqual(
            "main.c", finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        )
        self.assertEqual(1, analyzer["parseCoverage"]["fully_parsed_files"])

    def test_failed_translation_unit_downgrades_completed_analyzer_status(self) -> None:
        semantic = SemanticResult(
            status=AnalyzerStatus("Clang semantic analyzer", "completed", "18.1.3"),
            coverage=({"file": "main.c", "state": "UNKNOWN"},),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            with patch("vigil_fuse.clang_analyzer.analyze", return_value=semantic):
                exit_code, output = self._scan(root, database, "json")

        report = json.loads(output)
        analyzer = next(
            item
            for item in report["coverage"]["analyzers"]
            if item["name"] == "Clang semantic analyzer"
        )
        self.assertEqual(2, exit_code)
        self.assertEqual("partial", analyzer["status"])
        self.assertEqual(1, analyzer["parse_coverage"]["failed_files"])

    def test_partial_analyzer_status_preserves_successfully_parsed_unit_coverage(self) -> None:
        semantic = self._semantic_result(status="partial")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            with patch("vigil_fuse.clang_analyzer.analyze", return_value=semantic):
                exit_code, output = self._scan(root, database, "json")

        report = json.loads(output)
        analyzer = next(
            item
            for item in report["coverage"]["analyzers"]
            if item["name"] == "Clang semantic analyzer"
        )
        self.assertEqual(2, exit_code)
        self.assertEqual("partial", analyzer["status"])
        self.assertEqual(1, analyzer["parse_coverage"]["fully_parsed_files"])
        self.assertEqual(0, analyzer["parse_coverage"]["partially_parsed_files"])

    def test_unavailable_requested_clang_stage_returns_incomplete_exit(self) -> None:
        unavailable = SemanticResult(
            status=AnalyzerStatus(
                "Clang semantic analyzer",
                "unavailable",
                detail="not installed",
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            with patch("vigil_fuse.clang_analyzer.analyze", return_value=unavailable):
                exit_code, output = self._scan(root, database, "json")

        report = json.loads(output)
        analyzer = next(
            item
            for item in report["coverage"]["analyzers"]
            if item["name"] == "Clang semantic analyzer"
        )
        self.assertEqual(2, exit_code, self._scan_stderr)
        self.assertEqual("unavailable", analyzer["status"])

    def test_flag_requires_an_explicit_compilation_database(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            root.mkdir()
            (root / "main.c").write_text("void ok(void) {}\n", encoding="utf-8")
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                with patch("vigil_fuse.cli.scan") as scan:
                    exit_code = main(
                        ["scan", str(root), "--clang-semantic", "--format", "json"],
                        _show_banner=False,
                    )

        self.assertEqual(2, exit_code)
        scan.assert_not_called()

    def test_docker_sandbox_request_fails_closed_for_clang_stage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            stderr = StringIO()
            with (
                redirect_stdout(StringIO()),
                redirect_stderr(stderr),
                patch("vigil_fuse.cli.scan") as scan,
                patch("vigil_fuse.clang_analyzer.analyze") as analyze,
            ):
                exit_code = main(
                    [
                        "scan",
                        str(root),
                        "--compile-commands",
                        str(database.relative_to(root)),
                        "--clang-semantic",
                        "--analyzer-sandbox",
                        "docker",
                        "--format",
                        "json",
                    ],
                    _show_banner=False,
                )

        self.assertEqual(2, exit_code)
        self.assertIn("does not support --clang-semantic", stderr.getvalue())
        scan.assert_not_called()
        analyze.assert_not_called()

    def test_plan_reports_opt_in_native_stage_without_running_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            database = self._project(root)
            stdout = StringIO()
            with redirect_stdout(stdout), redirect_stderr(StringIO()):
                with patch("vigil_fuse.clang_analyzer.analyze") as analyze:
                    exit_code = main(
                        [
                            "scan",
                            str(root),
                            "--compile-commands",
                            str(database.relative_to(root)),
                            "--clang-semantic",
                            "--plan",
                            "--format",
                            "json",
                        ],
                        _show_banner=False,
                    )

        plan = json.loads(stdout.getvalue())
        stage = next(item for item in plan["stages"] if item["name"] == "clang-semantic")
        self.assertEqual(0, exit_code)
        self.assertEqual("planned", stage["status"])
        analyze.assert_not_called()


if __name__ == "__main__":
    unittest.main()
