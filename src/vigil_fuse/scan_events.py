"""Small, versioned scan lifecycle events for CLI and future UI consumers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import math
from typing import Protocol
import time

from .text_safety import safe_report_text


class ScanEventType(StrEnum):
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    SCAN_CANCELLED = "scan_cancelled"
    SCAN_FAILED = "scan_failed"
    STAGE_PLANNED = "stage_planned"
    STAGE_STARTED = "stage_started"
    STAGE_PROGRESS = "stage_progress"
    STAGE_COMPLETED = "stage_completed"
    STAGE_PARTIAL = "stage_partial"
    STAGE_UNAVAILABLE = "stage_unavailable"
    STAGE_SKIPPED = "stage_skipped"
    STAGE_FAILED = "stage_failed"
    STAGE_CANCELLED = "stage_cancelled"
    STAGE_INCOMPATIBLE = "stage_incompatible"
    STAGE_UNSUPPORTED = "stage_unsupported"
    STAGE_TIMEOUT = "stage_timeout"
    REPORT_STARTED = "report_started"
    REPORT_COMPLETED = "report_completed"


class StageStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INCOMPATIBLE = "incompatible"
    UNSUPPORTED = "unsupported"
    TIMEOUT = "timeout"


_TERMINAL_EVENTS = {
    StageStatus.COMPLETE: ScanEventType.STAGE_COMPLETED,
    StageStatus.PARTIAL: ScanEventType.STAGE_PARTIAL,
    StageStatus.UNAVAILABLE: ScanEventType.STAGE_UNAVAILABLE,
    StageStatus.SKIPPED: ScanEventType.STAGE_SKIPPED,
    StageStatus.FAILED: ScanEventType.STAGE_FAILED,
    StageStatus.CANCELLED: ScanEventType.STAGE_CANCELLED,
    StageStatus.INCOMPATIBLE: ScanEventType.STAGE_INCOMPATIBLE,
    StageStatus.UNSUPPORTED: ScanEventType.STAGE_UNSUPPORTED,
    StageStatus.TIMEOUT: ScanEventType.STAGE_TIMEOUT,
}
_ANALYZER_STATES = {
    "completed": StageStatus.COMPLETE,
    "partial": StageStatus.PARTIAL,
    "unavailable": StageStatus.UNAVAILABLE,
    "skipped": StageStatus.SKIPPED,
    "failed": StageStatus.FAILED,
    "timeout": StageStatus.TIMEOUT,
    "incompatible": StageStatus.INCOMPATIBLE,
    "unsupported": StageStatus.UNSUPPORTED,
}


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class ScanEvent:
    """One factual lifecycle update. Version 1 is internal and JSON-friendly."""

    type: ScanEventType
    target: str | None = None
    profile: str | None = None
    stage_id: str | None = None
    stage_name: str | None = None
    status: StageStatus | None = None
    timestamp: str = field(default_factory=_timestamp)
    elapsed_seconds: float | None = None
    completed_units: int | None = None
    total_units: int | None = None
    message: str | None = None
    reason: str | None = None
    analyzer: str | None = None
    coverage_status: str | None = None
    version: int = 1


class ScanEventSink(Protocol):
    """Receives scan events without coupling the scanner to a presentation layer."""

    def emit(self, event: ScanEvent) -> None: ...


class RecordingScanEventSink:
    """In-memory event sink for deterministic lifecycle tests."""

    def __init__(self) -> None:
        self.events: list[ScanEvent] = []

    def emit(self, event: ScanEvent) -> None:
        self.events.append(event)


class CompositeScanEventSink:
    """Send the same immutable event to each configured consumer."""

    def __init__(self, *sinks: ScanEventSink) -> None:
        self._sinks = sinks

    def emit(self, event: ScanEvent) -> None:
        for sink in self._sinks:
            sink.emit(event)


class ScanEventTracker:
    """Validate the small scan/stage state machine while publishing events."""

    def __init__(self, sink: ScanEventSink) -> None:
        self._sink = sink
        self._stages: dict[str, tuple[str, StageStatus, str | None]] = {}
        self._stage_started: dict[str, float] = {}
        self._scan_started: float | None = None
        self._scan_finished = False
        self._elapsed_seconds: float | None = None

    @property
    def active(self) -> bool:
        return self._scan_started is not None and not self._scan_finished

    @property
    def elapsed_seconds(self) -> float | None:
        if self._scan_started is None:
            return None
        if self._elapsed_seconds is not None:
            return self._elapsed_seconds
        end = time.monotonic()
        return max(0.0, end - self._scan_started)

    @property
    def stage_ids(self) -> frozenset[str]:
        return frozenset(self._stages)

    def start_scan(self, target: str, profile: str) -> None:
        if self._scan_started is not None or self._scan_finished:
            raise ValueError("scan has already started")
        self._scan_started = time.monotonic()
        self._sink.emit(ScanEvent(ScanEventType.SCAN_STARTED, target=target, profile=profile))

    def plan_stage(self, stage_id: str, name: str, *, analyzer: str | None = None) -> None:
        if self._scan_started is None or self._scan_finished:
            raise ValueError("stages can only be planned during an active scan")
        if stage_id in self._stages:
            raise ValueError(f"stage {stage_id!r} is already planned")
        self._stages[stage_id] = (name, StageStatus.PENDING, analyzer)
        self._sink.emit(
            ScanEvent(
                ScanEventType.STAGE_PLANNED,
                stage_id=stage_id,
                stage_name=name,
                status=StageStatus.PENDING,
                analyzer=analyzer,
            )
        )

    def start_stage(self, stage_id: str, name: str, *, analyzer: str | None = None) -> None:
        if stage_id not in self._stages:
            self.plan_stage(stage_id, name, analyzer=analyzer)
        planned_name, state, planned_analyzer = self._stages[stage_id]
        if state is not StageStatus.PENDING:
            raise ValueError(f"stage {stage_id!r} cannot start from {state.value}")
        self._stages[stage_id] = (
            planned_name,
            StageStatus.RUNNING,
            analyzer or planned_analyzer,
        )
        self._stage_started[stage_id] = time.monotonic()
        event_type = (
            ScanEventType.REPORT_STARTED if stage_id == "reports" else ScanEventType.STAGE_STARTED
        )
        self._sink.emit(
            ScanEvent(
                event_type,
                stage_id=stage_id,
                stage_name=planned_name,
                status=StageStatus.RUNNING,
                analyzer=analyzer or planned_analyzer,
            )
        )

    def progress(
        self,
        stage_id: str,
        *,
        completed_units: int,
        total_units: int | None = None,
        message: str | None = None,
    ) -> None:
        if self._stages.get(stage_id, ("", None, None))[1] is not StageStatus.RUNNING:
            raise ValueError(f"stage {stage_id!r} is not running")
        if (
            not isinstance(completed_units, int)
            or isinstance(completed_units, bool)
            or completed_units < 0
        ):
            raise ValueError("completed_units must be a non-negative integer")
        if total_units is not None and (
            not isinstance(total_units, int)
            or isinstance(total_units, bool)
            or total_units < 1
            or completed_units > total_units
        ):
            raise ValueError("total_units must be positive and at least completed_units")
        name, _, analyzer = self._stages[stage_id]
        self._sink.emit(
            ScanEvent(
                ScanEventType.STAGE_PROGRESS,
                stage_id=stage_id,
                stage_name=name,
                status=StageStatus.RUNNING,
                completed_units=completed_units,
                total_units=total_units,
                message=message,
                analyzer=analyzer,
            )
        )

    def heartbeat(
        self,
        stage_id: str,
        *,
        elapsed_seconds: float,
        timeout_seconds: float,
    ) -> None:
        """Record that a bounded analyzer process is still running."""
        stage = self._stages.get(stage_id)
        if stage is None or stage[1] is not StageStatus.RUNNING:
            raise ValueError(f"stage {stage_id!r} is not running")
        if (
            type(elapsed_seconds) not in {int, float}
            or not math.isfinite(elapsed_seconds)
            or elapsed_seconds < 0
            or type(timeout_seconds) not in {int, float}
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("heartbeat timing values are invalid")
        name, _, analyzer = stage
        self._sink.emit(
            ScanEvent(
                ScanEventType.STAGE_PROGRESS,
                stage_id=stage_id,
                stage_name=name,
                status=StageStatus.RUNNING,
                elapsed_seconds=float(elapsed_seconds),
                message=f"Process still running; timeout limit {timeout_seconds:g}s.",
                analyzer=analyzer,
            )
        )

    def finish_stage(
        self,
        stage_id: str,
        status: StageStatus,
        *,
        message: str | None = None,
        reason: str | None = None,
        analyzer: str | None = None,
        coverage_status: str | None = None,
        completed_units: int | None = None,
        total_units: int | None = None,
    ) -> None:
        if status not in _TERMINAL_EVENTS:
            raise ValueError(f"{status.value} is not a terminal stage status")
        if stage_id not in self._stages:
            raise ValueError(f"stage {stage_id!r} was not planned")
        name, current, planned_analyzer = self._stages[stage_id]
        if current is StageStatus.PENDING and status not in {
            StageStatus.SKIPPED,
            StageStatus.UNAVAILABLE,
            StageStatus.CANCELLED,
            StageStatus.INCOMPATIBLE,
            StageStatus.UNSUPPORTED,
        }:
            raise ValueError(f"stage {stage_id!r} cannot finish from pending as {status.value}")
        if current not in {StageStatus.PENDING, StageStatus.RUNNING}:
            raise ValueError(f"stage {stage_id!r} cannot finish from {current.value}")
        started = self._stage_started.pop(stage_id, None)
        elapsed = max(0.0, time.monotonic() - started) if started is not None else None
        self._stages[stage_id] = (name, status, analyzer or planned_analyzer)
        event_type = _TERMINAL_EVENTS[status]
        if stage_id == "reports" and status is StageStatus.COMPLETE:
            event_type = ScanEventType.REPORT_COMPLETED
        self._sink.emit(
            ScanEvent(
                event_type,
                stage_id=stage_id,
                stage_name=name,
                status=status,
                elapsed_seconds=elapsed,
                message=message,
                reason=reason,
                analyzer=analyzer or planned_analyzer,
                coverage_status=coverage_status,
                completed_units=completed_units,
                total_units=total_units,
            )
        )

    def finish_from_analyzer(
        self,
        stage_id: str,
        name: str,
        status: str,
        *,
        detail: str | None = None,
        analyzer: str | None = None,
    ) -> None:
        if stage_id not in self._stages:
            self.plan_stage(stage_id, name, analyzer=analyzer)
        if self._stages[stage_id][1] is StageStatus.PENDING:
            self.start_stage(stage_id, name, analyzer=analyzer)
        stage_status = _ANALYZER_STATES.get(status, StageStatus.FAILED)
        self.finish_stage(
            stage_id,
            stage_status,
            message=status,
            reason=safe_report_text(detail, limit=200) if status != "completed" else None,
            analyzer=analyzer,
            coverage_status=status if status != "completed" else None,
        )

    def fail_running_stages(self, status: StageStatus, reason: str | None = None) -> None:
        if status not in {StageStatus.FAILED, StageStatus.CANCELLED}:
            raise ValueError("open stages can only be failed or cancelled")
        for stage_id, (_, current, _) in tuple(self._stages.items()):
            if current is StageStatus.RUNNING:
                self.finish_stage(stage_id, status, reason=reason)

    def _finish_scan(
        self,
        event_type: ScanEventType,
        *,
        message: str | None = None,
        reason: str | None = None,
    ) -> None:
        if self._scan_started is None or self._scan_finished:
            raise ValueError("scan is not active")
        if any(state is StageStatus.RUNNING for _, state, _ in self._stages.values()):
            raise ValueError("cannot finish a scan while a stage is running")
        elapsed = max(0.0, time.monotonic() - self._scan_started)
        self._elapsed_seconds = elapsed
        self._scan_finished = True
        self._sink.emit(
            ScanEvent(event_type, elapsed_seconds=elapsed, message=message, reason=reason)
        )

    def complete_scan(self, message: str | None = None) -> None:
        if any(state is StageStatus.PENDING for _, state, _ in self._stages.values()):
            raise ValueError("cannot complete a scan with pending stages")
        self._finish_scan(ScanEventType.SCAN_COMPLETED, message=message)

    def cancel_scan(self, reason: str | None = None) -> None:
        self.fail_running_stages(StageStatus.CANCELLED, reason)
        for stage_id, (_, state, analyzer) in tuple(self._stages.items()):
            if state is StageStatus.PENDING:
                self.finish_stage(
                    stage_id,
                    StageStatus.CANCELLED,
                    reason="Scan cancelled before this stage started.",
                    analyzer=analyzer,
                )
        self._finish_scan(ScanEventType.SCAN_CANCELLED, reason=reason)

    def fail_scan(self, reason: str | None = None) -> None:
        self.fail_running_stages(StageStatus.FAILED, reason)
        for stage_id, (_, state, analyzer) in tuple(self._stages.items()):
            if state is StageStatus.PENDING:
                self.finish_stage(
                    stage_id,
                    StageStatus.SKIPPED,
                    reason="Scan stopped before this stage started.",
                    analyzer=analyzer,
                )
        self._finish_scan(ScanEventType.SCAN_FAILED, reason=reason)
