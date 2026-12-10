from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from vigil_fuse.cli import main
from vigil_fuse.cliui import TerminalProgressSink
from vigil_fuse.analyzers import AdapterResult
from vigil_fuse.analyzer_runtime import _run
from vigil_fuse.model import AnalyzerStatus
from vigil_fuse.profiles import get_profile
from vigil_fuse.scan_events import (
    CompositeScanEventSink,
    ScanEvent,
    RecordingScanEventSink,
    ScanEventTracker,
    ScanEventType,
    StageStatus,
)
from vigil_fuse.scanner import _candidate_paths, scan


class TTYBuffer(StringIO):
    def __init__(self, encoding: str = "utf-8") -> None:
        super().__init__()
        self._encoding = encoding

    @property
    def encoding(self) -> str:
        return self._encoding

    def isatty(self) -> bool:
        return True


class ScanEventTests(unittest.TestCase):
    def test_composite_sink_broadcasts_the_same_versioned_event(self) -> None:
        first, second = RecordingScanEventSink(), RecordingScanEventSink()
        tracker = ScanEventTracker(CompositeScanEventSink(first, second))
        tracker.start_scan("project", "balanced")
        self.assertEqual(first.events, second.events)
        self.assertIs(first.events[0], second.events[0])

    def test_state_machine_records_complete_and_known_unit_progress(self) -> None:
        sink = RecordingScanEventSink()
        tracker = ScanEventTracker(sink)
        tracker.start_scan("sample-project", "balanced")
        tracker.plan_stage("dependencies", "Dependency analysis", analyzer="osv-scanner")
        tracker.start_stage("dependencies", "Dependency analysis")
        tracker.progress(
            "dependencies", completed_units=384, total_units=600, message="packages checked"
        )
        tracker.finish_stage(
            "dependencies",
            StageStatus.COMPLETE,
            coverage_status="completed",
            analyzer="osv-scanner",
        )
        tracker.complete_scan()

        self.assertEqual(sink.events[0].type, ScanEventType.SCAN_STARTED)
        progress = next(
            event for event in sink.events if event.type is ScanEventType.STAGE_PROGRESS
        )
        self.assertEqual((progress.completed_units, progress.total_units), (384, 600))
        self.assertEqual(progress.version, 1)
        self.assertEqual(
            [event.type for event in sink.events[-3:]],
            [
                ScanEventType.STAGE_PROGRESS,
                ScanEventType.STAGE_COMPLETED,
                ScanEventType.SCAN_COMPLETED,
            ],
        )
        self.assertTrue(tracker.active is False)
        completed = sink.events[-1]
        self.assertEqual(tracker.elapsed_seconds, completed.elapsed_seconds)

    def test_heartbeat_reports_running_process_without_claiming_percentage(self) -> None:
        sink = RecordingScanEventSink()
        tracker = ScanEventTracker(sink)
        tracker.start_scan("sample-project", "balanced")
        tracker.plan_stage("syft", "Dependency inventory", analyzer="syft")
        tracker.start_stage("syft", "Dependency inventory")
        tracker.heartbeat("syft", elapsed_seconds=30.0, timeout_seconds=240)

        heartbeat = sink.events[-1]
        self.assertEqual(ScanEventType.STAGE_PROGRESS, heartbeat.type)
        self.assertEqual(StageStatus.RUNNING, heartbeat.status)
        self.assertIsNone(heartbeat.completed_units)
        self.assertIsNone(heartbeat.total_units)
        self.assertEqual(30.0, heartbeat.elapsed_seconds)
        self.assertIn("still running", heartbeat.message or "")
        self.assertIn("240s", heartbeat.message or "")

    def test_cli_surfaces_external_analyzer_process_heartbeats(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "project"
            target.mkdir()
            (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            output = root / "reports"
            progress = StringIO()

            def run_syft(*_: object, **__: object) -> AdapterResult:
                _run([os.sys.executable, "-c", "import time; time.sleep(0.08)"], timeout=1)
                return AdapterResult(AnalyzerStatus("syft", "completed"))

            with (
                patch("vigil_fuse.analyzer_runtime.PROCESS_HEARTBEAT_INTERVAL_SECONDS", 0.01),
                patch("vigil_fuse.cli.generate_sbom", side_effect=run_syft),
                redirect_stdout(StringIO()),
                redirect_stderr(progress),
            ):
                main(
                    [
                        "scan",
                        str(target),
                        "--profile",
                        "generic",
                        "--sbom",
                        "--output-dir",
                        str(output),
                    ]
                )

        progress_text = progress.getvalue().casefold()
        self.assertIn("process still running", progress_text)
        self.assertIn("timeout limit 1s", progress_text)

    def test_distinct_terminal_states_and_invalid_transitions(self) -> None:
        sink = RecordingScanEventSink()
        tracker = ScanEventTracker(sink)
        tracker.start_scan("project", "balanced")
        for index, status in enumerate(
            (
                StageStatus.PARTIAL,
                StageStatus.FAILED,
                StageStatus.TIMEOUT,
                StageStatus.INCOMPATIBLE,
                StageStatus.UNSUPPORTED,
            )
        ):
            stage_id = f"running-{index}"
            tracker.plan_stage(stage_id, stage_id)
            tracker.start_stage(stage_id, stage_id)
            tracker.finish_stage(stage_id, status, coverage_status=status.value)
        for index, status in enumerate((StageStatus.UNAVAILABLE, StageStatus.SKIPPED)):
            stage_id = f"not-run-{index}"
            tracker.plan_stage(stage_id, stage_id)
            tracker.finish_stage(stage_id, status, reason="not requested")

        tracker.complete_scan()
        terminal = [event.status for event in sink.events if event.stage_id]
        for status in (
            StageStatus.PARTIAL,
            StageStatus.FAILED,
            StageStatus.TIMEOUT,
            StageStatus.INCOMPATIBLE,
            StageStatus.UNSUPPORTED,
            StageStatus.UNAVAILABLE,
            StageStatus.SKIPPED,
        ):
            self.assertIn(status, terminal)

        invalid = ScanEventTracker(RecordingScanEventSink())
        invalid.start_scan("project", "balanced")
        invalid.plan_stage("native", "Native rules")
        with self.assertRaisesRegex(ValueError, "cannot finish from pending"):
            invalid.finish_stage("native", StageStatus.COMPLETE)
        invalid.start_stage("native", "Native rules")
        invalid.finish_stage("native", StageStatus.COMPLETE)
        with self.assertRaisesRegex(ValueError, "cannot start from complete"):
            invalid.start_stage("native", "Native rules")

    def test_failure_and_cancellation_close_running_stage(self) -> None:
        for finish, expected_stage, expected_scan in (
            ("fail_scan", StageStatus.FAILED, ScanEventType.SCAN_FAILED),
            ("cancel_scan", StageStatus.CANCELLED, ScanEventType.SCAN_CANCELLED),
        ):
            sink = RecordingScanEventSink()
            tracker = ScanEventTracker(sink)
            tracker.start_scan("project", "balanced")
            tracker.plan_stage("native", "Native rules")
            tracker.start_stage("native", "Native rules")
            tracker.plan_stage("reports", "Report generation")
            getattr(tracker, finish)("interrupted")
            self.assertIn(expected_stage, [event.status for event in sink.events])
            self.assertEqual(sink.events[-1].type, expected_scan)
            pending_status = [
                event.status
                for event in sink.events
                if event.stage_id == "reports" and event.status is not StageStatus.PENDING
            ][-1]
            self.assertEqual(
                pending_status,
                StageStatus.CANCELLED
                if expected_stage is StageStatus.CANCELLED
                else StageStatus.SKIPPED,
            )

    def test_discovery_reports_actual_counts_without_total(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for index in range(101):
                (target / f"source-{index:03}.py").write_text("pass\n", encoding="utf-8")
            progress: list[tuple[int, int]] = []
            candidates, discovered, _, complete, _ = _candidate_paths(
                target,
                get_profile("generic"),
                (),
                (),
                deadline=10**12,
                on_progress=lambda visited, found: progress.append((visited, found)),
            )
        self.assertEqual(len(candidates), 101)
        self.assertEqual(discovered, 101)
        self.assertTrue(complete)
        self.assertEqual(len(progress), 1)
        self.assertEqual(progress[0][0], 100)
        self.assertIsInstance(progress[0][1], int)

    def test_scanner_emits_real_stage_order_and_final_discovery_count(self) -> None:
        sink = RecordingScanEventSink()
        tracker = ScanEventTracker(sink)
        tracker.start_scan("project", "generic")
        for stage_id, name in (
            ("project-identity", "Project identity"),
            ("project-context", "Project and build context"),
            ("discovery", "Discovery and source inventory"),
            ("native-rules", "Native security rules"),
        ):
            tracker.plan_stage(stage_id, name)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "one.py").write_text("pass\n", encoding="utf-8")
            (target / "two.py").write_text("pass\n", encoding="utf-8")
            result = scan(target, event_tracker=tracker)
        tracker.complete_scan()

        completed = [
            event.stage_id
            for event in sink.events
            if event.type in {ScanEventType.STAGE_COMPLETED, ScanEventType.STAGE_PARTIAL}
        ]
        self.assertEqual(
            completed,
            [
                "project-identity",
                "project-context",
                "discovery",
                "firmware-candidates",
                "native-rules",
            ],
        )
        self.assertIn(
            ("github-actions", ScanEventType.STAGE_SKIPPED),
            [(event.stage_id, event.type) for event in sink.events],
        )
        discovery = next(
            event
            for event in sink.events
            if event.stage_id == "discovery"
            and event.type
            in {
                ScanEventType.STAGE_COMPLETED,
                ScanEventType.STAGE_PARTIAL,
            }
        )
        self.assertEqual(discovery.completed_units, result.files_discovered)
        self.assertIsNone(discovery.total_units)

    def test_plain_sink_is_grep_friendly_and_escapes_hostile_text(self) -> None:
        output = StringIO()
        sink = TerminalProgressSink(output)
        sink.emit(
            ScanEvent(
                ScanEventType.SCAN_STARTED,
                target="name\x1b[2J\nforged",
                profile="balanced",
            )
        )
        sink.emit(
            ScanEvent(
                ScanEventType.STAGE_STARTED,
                stage_id="ghidra",
                stage_name="Ghidra analysis",
                status=StageStatus.RUNNING,
            )
        )
        sink.emit(
            ScanEvent(
                ScanEventType.STAGE_UNAVAILABLE,
                stage_id="ghidra",
                stage_name="Ghidra analysis",
                status=StageStatus.UNAVAILABLE,
                reason="not configured",
            )
        )
        text = output.getvalue()
        self.assertIn("[FUSE] ghidra: started", text)
        self.assertIn("[FUSE] ghidra: unavailable", text)
        self.assertIn(r"name\x1b[2J\nforged", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)

    def test_discovery_progress_logs_are_bounded_by_real_path_counts(self) -> None:
        output = StringIO()
        sink = TerminalProgressSink(output)
        for count in (100, 200, 1_100, 1_200):
            sink.emit(
                ScanEvent(
                    ScanEventType.STAGE_PROGRESS,
                    stage_id="discovery",
                    stage_name="Discovery and source inventory",
                    status=StageStatus.RUNNING,
                    completed_units=count,
                )
            )
        text = output.getvalue()
        self.assertEqual(text.count("[FUSE] discovery: running"), 2)
        self.assertIn("100 paths", text)
        self.assertIn("1,100 paths", text)

    def test_tty_ascii_no_color_and_narrow_width(self) -> None:
        output = TTYBuffer("ascii")
        sink = TerminalProgressSink(output)
        stderr = TTYBuffer("ascii")
        stdout = TTYBuffer("ascii")
        with (
            patch("vigil_fuse.cliui.sys.stderr", stderr),
            patch("vigil_fuse.cliui.sys.stdout", stdout),
            patch(
                "vigil_fuse.cliui.shutil.get_terminal_size", return_value=os.terminal_size((35, 24))
            ),
            patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": "1"}),
        ):
            sink.emit(
                ScanEvent(
                    ScanEventType.STAGE_COMPLETED,
                    stage_id="native",
                    stage_name="Native security rules with a very long title",
                    status=StageStatus.COMPLETE,
                )
            )
        line = output.getvalue().rstrip("\n")
        self.assertIn("[+]", line)
        self.assertNotIn("\x1b[", line)
        self.assertLessEqual(len(line), 35)
        self.assertNotIn("✓", line)

    def test_tty_unicode_color_fits_requested_terminal_widths(self) -> None:
        ansi = re.compile(r"\x1b\[[0-9;]*m")
        for width in (35, 60, 80, 120):
            with self.subTest(width=width):
                output, stderr, stdout = TTYBuffer(), TTYBuffer(), TTYBuffer()
                sink = TerminalProgressSink(output)
                with (
                    patch("vigil_fuse.cliui.sys.stderr", stderr),
                    patch("vigil_fuse.cliui.sys.stdout", stdout),
                    patch(
                        "vigil_fuse.cliui.shutil.get_terminal_size",
                        return_value=os.terminal_size((width, 24)),
                    ),
                    patch.dict(os.environ, {"TERM": "xterm"}, clear=True),
                ):
                    sink.emit(
                        ScanEvent(
                            ScanEventType.STAGE_COMPLETED,
                            stage_id="native",
                            stage_name="Native security rules",
                            status=StageStatus.COMPLETE,
                        )
                    )
                line = output.getvalue().rstrip("\n")
                visible = ansi.sub("", line)
                self.assertIn("✓", visible)
                self.assertIn("\x1b[", line)
                self.assertLessEqual(len(visible), width)

    def test_cli_keeps_json_stdout_clean_and_cancels_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "project"
            target.mkdir()
            (target / "sample.py").write_text("pass\n", encoding="utf-8")
            stdout, stderr = TTYBuffer(), TTYBuffer()
            with (
                patch.dict(os.environ, {"TERM": "xterm-256color"}),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                code = main(["scan", str(target), "--format", "json"])
            self.assertIn(code, (0, 2))
            self.assertIn("findings", json.loads(stdout.getvalue()))
            self.assertIn("running | Discovery and source inventory", stderr.getvalue())
            self.assertNotIn("\x1b[", stderr.getvalue())

            sink = RecordingScanEventSink()
            stdout, stderr = StringIO(), StringIO()
            with (
                redirect_stdout(stdout),
                redirect_stderr(stderr),
                patch("vigil_fuse.cli.scan", side_effect=KeyboardInterrupt),
            ):
                code = main(["scan", str(target)], _event_sink=sink)
            self.assertEqual(code, 130)
            self.assertIn(ScanEventType.SCAN_CANCELLED, [event.type for event in sink.events])
            self.assertIn(
                StageStatus.CANCELLED,
                [event.status for event in sink.events if event.stage_id == "reports"],
            )
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_report_failure_names_stage_and_preserves_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "project"
            target.mkdir()
            (target / "sample.py").write_text("pass\n", encoding="utf-8")
            sink = RecordingScanEventSink()
            errors = StringIO()
            with (
                redirect_stderr(errors),
                patch("vigil_fuse.cli._write_reports", side_effect=OSError("disk is read-only")),
            ):
                code = main(["scan", str(target)], _event_sink=sink)
        self.assertEqual(code, 2)
        self.assertIn("disk is read-only", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())
        self.assertIn(ScanEventType.STAGE_FAILED, [event.type for event in sink.events])
        self.assertEqual(sink.events[-1].type, ScanEventType.SCAN_FAILED)


if __name__ == "__main__":
    unittest.main()
