"""Interactive adapter for the existing FUSE command line."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import shutil
import sys
from typing import Callable, TextIO

from .. import __version__
from ..model import ScanResult
from ..profiles import PROFILES
from ..scan_events import ScanEvent, ScanEventSink, ScanEventType, StageStatus
from ..terminal import _paint, _unicode_available, supports_color
from ..text_safety import safe_terminal_text


@dataclass(frozen=True)
class Command:
    name: str
    group: str
    usage: str
    description: str


COMMANDS = (
    Command("scan", "Scanning", "[target] [options]", "Scan a target"),
    Command("plan", "Scanning", "[target] [options]", "Preview scan stages"),
    Command("profile", "Scanning", "[name]", "Show or select a profile"),
    Command("sbom", "Analysis", "[target] [options]", "Scan with SBOM generation"),
    Command(
        "vulnerabilities", "Analysis", "[target] [options]", "Scan dependencies for vulnerabilities"
    ),
    Command("firmware", "Analysis", "<image> [options]", "Scan a firmware image"),
    Command("ghidra", "Analysis", "<binary> [options]", "Analyze one binary with Ghidra"),
    Command("findings", "Review", "", "Review the latest scan findings"),
    Command("baseline", "Review", "<action> [options]", "Run a baseline command"),
    Command("target", "Session", "[directory]", "Show or change the current target"),
    Command("status", "Session", "", "Show session status"),
    Command("doctor", "Session", "[options]", "Check analyzer availability"),
    Command("tools", "Session", "", "Check analyzer availability"),
    Command("clear", "Session", "", "Clear the terminal"),
    Command("version", "Session", "", "Show the FUSE version"),
    Command("help", "Session", "", "Show commands"),
    Command("exit", "Session", "", "Exit the session"),
)
REGISTRY = {command.name: command for command in COMMANDS}


def parse_input(line: str) -> list[str]:
    """Split quotes without interpreting Windows backslashes as escapes."""
    words: list[str] = []
    word: list[str] = []
    quote = ""
    started = False
    for char in line:
        if quote:
            if char == quote:
                quote = ""
            else:
                word.append(char)
        elif char in "\"'":
            quote = char
            started = True
        elif char.isspace():
            if started:
                words.append("".join(word))
                word = []
                started = False
        else:
            word.append(char)
            started = True
    if quote:
        raise ValueError("Unclosed quote")
    if started:
        words.append("".join(word))
    return words


def completions(text: str) -> list[Command]:
    if not text.startswith("/") or any(char.isspace() for char in text):
        return []
    return [command for command in COMMANDS if command.name.startswith(text[1:].lower())]


def composer_rule(width: int, encoding: str) -> str:
    try:
        "â”€".encode(encoding)
        character = "â”€"
    except (UnicodeEncodeError, LookupError):
        character = "-"
    return character * max(width - 1, 0)


def _print(value: object = "", *, file: TextIO | None = None) -> None:
    text = safe_terminal_text(str(value))
    output = file or sys.stdout
    encoding = output.encoding
    if encoding:
        text = text.encode(encoding, errors="backslashreplace").decode(encoding)
    print(text, file=output)


class TerminalProgressSink(ScanEventSink):
    """Render scan events as safe terminal lines or deterministic plain logs."""

    def __init__(
        self,
        stream: TextIO | None = None,
        *,
        color_enabled: bool = True,
        show_completion: bool = True,
    ) -> None:
        self.stream = stream
        self.color_enabled = color_enabled
        self.show_completion = show_completion
        self._last_progress: dict[str, int] = {}

    def _stream(self) -> TextIO:
        return self.stream or sys.stderr

    def emit(self, event: ScanEvent) -> None:
        output = self._stream()
        tty = output.isatty() and os.environ.get("TERM") != "dumb"
        color = tty and self.color_enabled and supports_color()
        unicode_ok = tty and _unicode_available()

        if event.type is ScanEventType.SCAN_STARTED:
            self._line(output, "FUSE / SCAN", tty, color="#A78BFA", color_enabled=color)
            self._line(output, f"Target       {event.target or 'project'}", tty)
            self._line(output, f"Profile      {event.profile or 'config'}", tty)
            return
        if event.type is ScanEventType.STAGE_PLANNED:
            if tty:
                self._write_status(
                    output, StageStatus.PENDING, event.stage_name or "Stage", color, unicode_ok, tty
                )
            return
        if event.type in {
            ScanEventType.SCAN_COMPLETED,
            ScanEventType.SCAN_CANCELLED,
            ScanEventType.SCAN_FAILED,
        }:
            if event.type is ScanEventType.SCAN_COMPLETED and not self.show_completion:
                return
            label = {
                ScanEventType.SCAN_COMPLETED: "SCAN COMPLETE",
                ScanEventType.SCAN_CANCELLED: "SCAN CANCELLED",
                ScanEventType.SCAN_FAILED: "SCAN STOPPED",
            }[event.type]
            detail = self._duration(event.elapsed_seconds)
            self._line(output, f"{label}{f' elapsed={detail}' if not tty and detail else ''}", tty)
            if event.message:
                self._line(output, event.message, tty)
            if event.reason:
                self._line(output, f"Reason: {event.reason}", tty)
            return

        stage = event.stage_name or event.stage_id or "stage"
        status: StageStatus | None
        if event.type in {ScanEventType.STAGE_STARTED, ScanEventType.REPORT_STARTED}:
            status = StageStatus.RUNNING
        elif event.type is ScanEventType.STAGE_PROGRESS:
            status = StageStatus.RUNNING
        else:
            status = event.status
        if status is None:
            return
        if event.type is ScanEventType.STAGE_PROGRESS and event.completed_units is not None:
            progress_id = event.stage_id or ""
            previous = self._last_progress.get(progress_id)
            if previous is not None and event.completed_units - previous < 1_000:
                return
            self._last_progress[progress_id] = event.completed_units

        detail_parts: list[str] = []
        if event.completed_units is not None:
            if (
                event.stage_id == "discovery"
                and event.total_units is None
                and event.type is not ScanEventType.STAGE_PROGRESS
            ):
                detail_parts.append(f"{event.completed_units:,} files")
            elif event.stage_id == "discovery" and event.type is ScanEventType.STAGE_PROGRESS:
                detail_parts.append(f"{event.completed_units:,} paths")
            elif event.total_units is not None:
                percent = event.completed_units * 100 // event.total_units
                detail_parts.append(f"{event.completed_units}/{event.total_units} ({percent}%)")
            else:
                detail_parts.append(f"{event.completed_units} checked")
        if event.message and event.type is ScanEventType.STAGE_PROGRESS:
            detail_parts.append(event.message)
        if event.elapsed_seconds is not None:
            detail_parts.append(self._duration(event.elapsed_seconds))
        if event.reason:
            detail_parts.append(f"reason={event.reason!r}" if not tty else event.reason)
        if (
            event.coverage_status
            and not (status is StageStatus.COMPLETE and event.coverage_status == "completed")
            and event.coverage_status != status.value
        ):
            detail_parts.append(f"coverage={event.coverage_status}")
        detail = "  " + "  ".join(detail_parts) if detail_parts else ""
        if not tty:
            verb = (
                "started"
                if status is StageStatus.RUNNING and event.type is not ScanEventType.STAGE_PROGRESS
                else status.value
            )
            self._line(output, f"[FUSE] {event.stage_id or 'stage'}: {verb}{detail}", False)
            return

        self._write_status(output, status, stage + detail, color, unicode_ok, True)

    @staticmethod
    def _duration(seconds: float | None) -> str:
        if seconds is None:
            return ""
        return f"{seconds:.2f}s"

    @staticmethod
    def _line(
        output: TextIO,
        value: str,
        tty: bool,
        *,
        color: str | None = None,
        color_enabled: bool = False,
    ) -> None:
        rendered = safe_terminal_text(value).replace("\n", r"\n")
        width = max(1, shutil.get_terminal_size(fallback=(80, 24)).columns) if tty else 512
        if len(rendered) > width:
            rendered = rendered[: max(0, width - 3)] + "..."
        if color is not None:
            rendered = _paint(rendered, color, color_enabled, bold=True)
        print(rendered, file=output, flush=True)

    @classmethod
    def _write_status(
        cls,
        output: TextIO,
        status: StageStatus,
        label: str,
        color: bool,
        unicode_ok: bool,
        tty: bool,
    ) -> None:
        symbols = {
            StageStatus.PENDING: " " if unicode_ok else " ",
            StageStatus.RUNNING: "●" if unicode_ok else "*",
            StageStatus.COMPLETE: "✓" if unicode_ok else "+",
            StageStatus.PARTIAL: "~",
            StageStatus.UNAVAILABLE: "–" if unicode_ok else "-",
            StageStatus.SKIPPED: "–" if unicode_ok else "-",
            StageStatus.FAILED: "!",
            StageStatus.CANCELLED: "x",
            StageStatus.INCOMPATIBLE: "–" if unicode_ok else "-",
            StageStatus.UNSUPPORTED: "–" if unicode_ok else "-",
            StageStatus.TIMEOUT: "!",
        }
        status_color = {
            StageStatus.COMPLETE: "#34D399",
            StageStatus.PARTIAL: "#FBBF24",
            StageStatus.RUNNING: "#60A5FA",
            StageStatus.FAILED: "#FB7185",
            StageStatus.TIMEOUT: "#FB7185",
            StageStatus.CANCELLED: "#FBBF24",
        }.get(status, "#94A3B8")
        value = f"[{symbols[status]}] {status.value} | {label}"
        cls._line(output, value, tty, color=status_color, color_enabled=color)


def present_scan_result(
    result: ScanResult, output: Path | None, *, elapsed_seconds: float | None = None
) -> None:
    incomplete = (
        not result.analysis_performed
        or not result.discovery_complete
        or bool(result.files_skipped or result.limits_reached)
        or any(
            item.status
            in {
                "partial",
                "failed",
                "timeout",
                "unavailable",
                "skipped",
                "incompatible",
                "unsupported",
            }
            for item in result.analyzers
        )
    )
    output_stream = sys.stderr
    elapsed = elapsed_seconds
    if elapsed is None:
        elapsed = 0.0
        try:
            elapsed = max(
                0.0,
                (
                    datetime.fromisoformat(result.completed_at.replace("Z", "+00:00"))
                    - datetime.fromisoformat(result.started_at.replace("Z", "+00:00"))
                ).total_seconds(),
            )
        except ValueError:
            pass
    _print(
        "\nSCAN COMPLETE" + (" - review incomplete coverage" if incomplete else ""),
        file=output_stream,
    )
    _print(f"\nFindings  {len(result.findings)}", file=output_stream)
    severity_counts = Counter(f.severity for f in result.findings)
    for level in ("critical", "high", "medium", "low", "info"):
        _print(f"  {level.title():<11}{severity_counts[level]}", file=output_stream)
    coverage: Counter[str] = Counter(item.status for item in result.analyzers)
    _print("\nCoverage", file=output_stream)
    for status, label in (
        ("completed", "Complete"),
        ("partial", "Partial"),
        ("unavailable", "Unavailable"),
        ("skipped", "Skipped"),
        ("failed", "Failed"),
        ("timeout", "Timed out"),
        ("incompatible", "Incompatible"),
        ("unsupported", "Unsupported"),
    ):
        if coverage[status]:
            _print(f"  {label:<12}{coverage[status]}", file=output_stream)
    _print(f"\nElapsed    {elapsed:.2f}s", file=output_stream)
    _print(
        "\nFindings are security signals, not confirmed exploits. Use /findings to review them.",
        file=output_stream,
    )
    if incomplete:
        _print(
            "  Some analysis was incomplete. Check the report coverage section for details.",
            file=output_stream,
        )
    if output is not None:
        if output.is_dir():
            _print("\nReports", file=output_stream)
            for name in ("findings.txt", "findings.json", "findings.sarif"):
                report_path = output / name
                if report_path.is_file():
                    safe_path = str(report_path).replace("\n", r"\n")
                    _print(
                        f"  {safe_path}",
                        file=output_stream,
                    )
        else:
            safe_path = str(output).replace("\n", r"\n")
            _print(
                f"\nReport\n  {safe_path}",
                file=output_stream,
            )
    _print("\nNext\n  /findings\n  /help", file=output_stream)


@dataclass
class Session:
    target: Path
    profile: str | None = None
    last_action: str | None = None
    last_result: str | None = None
    result: ScanResult | None = None
    output: Path | None = None

    def save_result(self, result: ScanResult, output: Path | None) -> None:
        self.result = result
        self.output = output

    def footer(self, width: int) -> str:
        name = safe_terminal_text(self.target.name or str(self.target))
        suffix = f" | profile: {self.profile or 'config'} | ready"
        prefix = "target: "
        if len(prefix) + len(name) + len(suffix) > width:
            suffix = " | ready"
        available = max(0, width - len(prefix) - len(suffix))
        if len(name) > available:
            name = ("..." + name[-(available - 3) :]) if available > 3 else name[:available]
        return (prefix + name + suffix)[:width]

    def help(self) -> None:
        previous = ""
        for command in COMMANDS:
            if command.group != previous:
                _print(f"\n{command.group}")
                previous = command.group
            label = f"/{command.name} {command.usage}".rstrip()
            _print(f"  {label}: {command.description}")

    def status(self) -> None:
        _print(
            f"FUSE {__version__}\nTarget: {self.target}\nProfile: {self.profile or 'config default'}"
        )
        if self.last_action:
            _print(f"Last action: {self.last_action}\nLast result: {self.last_result}")
        if self.result is not None:
            _print(f"Findings: {len(self.result.findings)}")
            _print(f"Scan profile: {self.result.profile}")
        if self.output is not None:
            _print(f"Output: {self.output}")

    def findings(self) -> None:
        if self.result is None:
            _print("No scan result in this session.")
            return
        _print(f"{len(self.result.findings)} findings")
        for finding in self.result.findings:
            location = (
                f"{finding.file}:{finding.start_line}" if finding.start_line else finding.file
            )
            _print(
                f"\n{finding.severity.upper()} / {finding.confidence} confidence\n"
                f"{finding.rule_id}: {finding.title}\n{location}\n"
                f"What this means: {finding.explanation}\n"
                f"What to do: {finding.remediation}"
            )

    def execute(self, line: str, dispatch: Callable[..., int]) -> bool:
        try:
            words = parse_input(line)
            if not words:
                return True
            name = words[0][1:].lower() if words[0].startswith("/") else ""
            if name not in REGISTRY:
                raise ValueError("Unknown command. Type /help for available commands.")
            args = words[1:]
            if name in {"help", "status", "findings", "clear", "version", "exit", "tools"} and args:
                raise ValueError(f"/{name} takes no arguments")
            if name == "exit":
                return False
            if name == "help":
                self.help()
            elif name == "status":
                self.status()
            elif name == "findings":
                self.findings()
            elif name == "version":
                _print(f"FUSE {__version__}")
            elif name == "clear":
                if sys.stdout.isatty() and (os.name == "nt" or os.environ.get("TERM") != "dumb"):
                    if os.name == "nt":
                        if os.system("cls") != 0:
                            _print("Clear failed in this terminal.")
                    else:
                        print("\033[2J\033[H", end="", flush=True)
                else:
                    _print("Clear is unavailable in this terminal.")
            elif name == "target":
                if len(args) > 1:
                    raise ValueError("Usage: /target [directory]")
                if args:
                    path = Path(args[0]).expanduser().resolve()
                    if not path.is_dir():
                        raise ValueError("Target must be an existing directory")
                    self.target = path
                _print(f"Target: {self.target}")
            elif name == "profile":
                if len(args) > 1 or (args and args[0] not in PROFILES):
                    raise ValueError("Choose a profile: " + ", ".join(PROFILES))
                if args:
                    self.profile = args[0]
                _print(f"Profile: {self.profile or 'config default'}")
                if not args:
                    _print("Available: " + ", ".join(PROFILES))
            else:
                argv: list[str]
                if name in {"doctor", "tools", "baseline"}:
                    argv = ["doctor" if name == "tools" else name, *args]
                else:
                    if name in {"firmware", "ghidra"} and (not args or args[0].startswith("-")):
                        raise ValueError(f"/{name} requires an input file")
                    target = (
                        args.pop(0) if args and not args[0].startswith("-") else str(self.target)
                    )
                    argv = ["scan", target, *args]
                    if (
                        self.profile
                        and "--profile" not in args
                        and not any(arg.startswith("--profile=") for arg in args)
                    ):
                        argv.extend(["--profile", self.profile])
                    flag = {
                        "plan": "--plan",
                        "sbom": "--sbom",
                        "vulnerabilities": "--vulnerabilities",
                        "firmware": "--firmware",
                        "ghidra": "--ghidra",
                    }.get(name)
                    if flag:
                        argv.append(flag)
                self.last_action = name
                self.last_result = "running"
                try:
                    code = dispatch(
                        argv,
                        _show_banner=False,
                        _result_callback=self.save_result,
                        _interactive_scan=argv[0] == "scan" and name != "plan",
                    )
                except SystemExit as error:
                    code = error.code if isinstance(error.code, int) else 2
                except KeyboardInterrupt:
                    code = 130
                    _print("Scan cancelled.", file=sys.stderr)
                self.last_result = "completed" if code == 0 else f"exit {code}"
        except (ValueError, OSError) as error:
            _print(f"Error: {error}")
        return True


def run_session(dispatch: Callable[..., int]) -> int:
    session = Session(Path.cwd())
    _print(f"Current target: {session.target}")
    _print("Type /help for commands.")
    use_prompt = False
    try:
        if os.environ.get("TERM") == "dumb":
            raise ImportError
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import Completer, Completion
        from prompt_toolkit.history import InMemoryHistory
        from prompt_toolkit.output import ColorDepth

        class CommandHistory(InMemoryHistory):
            def append_string(self, string: str) -> None:
                # Keep paths and option values out of history.
                name = string.strip().split(maxsplit=1)[0] if string.strip() else ""
                if name.startswith("/") and name[1:].lower() in REGISTRY:
                    super().append_string(name)

        class CommandCompleter(Completer):
            def get_completions(self, document, complete_event):  # type: ignore[no-untyped-def]
                text = document.text_before_cursor
                for command in completions(text):
                    yield Completion(
                        "/" + command.name,
                        start_position=-len(text),
                        display_meta=command.description,
                    )

        prompt: PromptSession[str] = PromptSession(
            history=CommandHistory(), completer=CommandCompleter(), complete_while_typing=True
        )
        use_prompt = True
    except ImportError:
        _print("Basic input mode; install vigil-fuse[cliui] for completion and command history.")
    while True:
        try:
            if not use_prompt:
                _print(session.footer(shutil.get_terminal_size((80, 24)).columns))
            line = (
                prompt.prompt(
                    lambda: [
                        (
                            "fg:#ef4444",
                            composer_rule(
                                shutil.get_terminal_size((80, 24)).columns,
                                sys.stdout.encoding or "ascii",
                            ),
                        ),
                        ("", "\n> "),
                    ],
                    color_depth=ColorDepth.DEPTH_1_BIT if "NO_COLOR" in os.environ else None,
                    bottom_toolbar=lambda: [
                        (
                            "fg:#3b82f6",
                            composer_rule(
                                shutil.get_terminal_size((80, 24)).columns,
                                sys.stdout.encoding or "ascii",
                            ),
                        ),
                        ("", "\n" + session.footer(shutil.get_terminal_size((80, 24)).columns - 1)),
                    ],
                )
                if use_prompt
                else input("> ")
            )
            if not session.execute(line, dispatch):
                return 0
        except EOFError:
            _print()
            return 0
        except KeyboardInterrupt:
            _print("\nCancelled.")
