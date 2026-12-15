"""Local keyboard-first UI for the frozen 0.7 field-ratification workbench.

Private AI analysis is supplied as a separate local JSON file. The application
does not create or infer reviewer identity, and it records a decision only after
an explicit key press or button activation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import webbrowser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from .manage_field_ratification_workbench import (
        CONFIDENCES,
        PRELIMINARY_DISPOSITIONS,
        _load_index,
        record_decision,
        validate_workbench,
    )
except ImportError:  # Running as ``python scripts/field_ratification_review_ui.py``.
    from manage_field_ratification_workbench import (
        CONFIDENCES,
        PRELIMINARY_DISPOSITIONS,
        _load_index,
        record_decision,
        validate_workbench,
    )


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_ANALYSIS_TYPE = "PRIVATE_AI_SECOND_PASS_ADVISORY"
MAX_ANALYSIS_BYTES = 32 * 1024 * 1024
MAX_SOURCE_CONTEXT_CHARS = 20_000
RECOMMENDATIONS = frozenset(
    {
        "LIKELY_VALID",
        "LIKELY_FALSE_POSITIVE",
        "NEEDS_MORE_EVIDENCE",
        "UNABLE_TO_RATIFY",
    }
)
AGREEMENTS = frozenset({"AGREE", "DISAGREE", "PARTIAL_DISAGREEMENT"})
VIEWS = (
    "Priority",
    "Disagreements",
    "P2 suspected",
    "Needs more evidence",
    "Likely valid",
    "Likely false positive",
    "Unreviewed",
    "Reviewed",
    "Low confidence",
)


class ReviewUIError(ValueError):
    """Raised when the private analysis and frozen workbench do not agree."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ReviewUIError(f"Required JSON file does not exist: {path}")
    if path.stat().st_size > MAX_ANALYSIS_BYTES:
        raise ReviewUIError("Private AI analysis exceeds the 32 MiB safety limit")
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReviewUIError(f"Could not read review JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ReviewUIError("Review JSON must contain a JSON object")
    return value


def _expected_decision(preliminary: str, outcome: str) -> str:
    if outcome == "UNABLE_TO_RATIFY":
        return "UNABLE_TO_RATIFY"
    if outcome not in PRELIMINARY_DISPOSITIONS or outcome == "UNABLE_TO_DETERMINE":
        raise ReviewUIError(f"Unsupported ratification outcome: {outcome}")
    prefix = "RATIFY" if outcome == preliminary else "REVISE"
    return f"{prefix}_{outcome}"


def _outcome_for_key(key: str, recommendation: str) -> str:
    choices = {
        "1": recommendation,
        "2": "LIKELY_VALID",
        "3": "LIKELY_FALSE_POSITIVE",
        "4": "NEEDS_MORE_EVIDENCE",
        "5": "UNABLE_TO_RATIFY",
    }
    try:
        outcome = choices[key]
    except KeyError as exc:
        raise ReviewUIError("Decision key must be one of 1, 2, 3, 4, or 5") from exc
    if outcome not in RECOMMENDATIONS:
        raise ReviewUIError(f"Unsupported recommendation for key 1: {outcome}")
    return outcome


def load_private_analysis(analysis_path: Path, root: Path = ROOT) -> dict[str, Any]:
    """Load advisory data only when its frozen inputs match the live workbench."""
    analysis = _read_json(analysis_path)
    if analysis.get("schema_version") != "1.0":
        raise ReviewUIError("Unsupported private analysis schema_version")
    if analysis.get("analysis_type") != EXPECTED_ANALYSIS_TYPE:
        raise ReviewUIError("The supplied file is not a private second-pass advisory")
    if analysis.get("packet_count") != 150:
        raise ReviewUIError("Private analysis must cover exactly 150 packets")
    if analysis.get("human_decisions") != "NONE: this file contains recommendations only":
        raise ReviewUIError("Private analysis must not contain or claim human decisions")

    validation = validate_workbench(root)
    if validation["packet_count"] != 150 or validation["privacy"] != "clear":
        raise ReviewUIError("Canonical workbench validation did not pass")
    live_index = _load_index(root)
    expected_hashes = live_index["input_hashes"]
    if analysis.get("input_hashes") != expected_hashes:
        raise ReviewUIError("Private analysis does not match the workbench input hashes")
    for key in ("queue_file", "preliminary_file"):
        source = root / expected_hashes[key]
        if _sha256(source) != expected_hashes[key.replace("_file", "_sha256")]:
            raise ReviewUIError(f"Frozen workbench input changed: {key}")

    canonical = {packet["packet_id"]: packet for packet in live_index["packets"]}
    cases = analysis.get("cases")
    if not isinstance(cases, list) or len(cases) != len(canonical):
        raise ReviewUIError("Private analysis case list must contain exactly 150 packets")
    analyzed_ids = [case.get("packet_id") for case in cases if isinstance(case, dict)]
    if len(analyzed_ids) != 150 or len(set(analyzed_ids)) != 150:
        raise ReviewUIError("Private analysis must contain 150 unique packet IDs")
    if set(analyzed_ids) != set(canonical):
        raise ReviewUIError("Private analysis packet IDs do not match the frozen queue")

    for case in cases:
        packet = canonical[case["packet_id"]]
        if case.get("preliminary_disposition") != packet["preliminary_disposition"]:
            raise ReviewUIError(f"Preliminary label mismatch for {packet['packet_id']}")
        if case.get("source_url") != packet["source_url"]:
            raise ReviewUIError(f"Pinned source URL mismatch for {packet['packet_id']}")
        if case.get("pinned_commit") != packet["repository_commit"]:
            raise ReviewUIError(f"Pinned source commit mismatch for {packet['packet_id']}")
        for case_field, packet_field in (
            ("finding_id", "finding_id"),
            ("rule_id", "rule_id"),
            ("rule_version", "rule_version"),
            ("repository", "repository"),
            ("source_path", "file"),
            ("line_start", "line_start"),
            ("line_end", "line_end"),
        ):
            if case.get(case_field) != packet.get(packet_field):
                raise ReviewUIError(f"Canonical metadata mismatch for {packet['packet_id']}")
        if case.get("recommended_decision") not in RECOMMENDATIONS:
            raise ReviewUIError(f"Invalid recommendation for {packet['packet_id']}")
        if case.get("recommended_confidence") not in CONFIDENCES:
            raise ReviewUIError(f"Invalid recommendation confidence for {packet['packet_id']}")
        if case.get("agreement") not in AGREEMENTS:
            raise ReviewUIError(f"Invalid agreement category for {packet['packet_id']}")
        raw = case.get("raw_provenance")
        if not isinstance(raw, dict) or raw.get("status") != packet["raw_record_status"]:
            raise ReviewUIError(f"Raw provenance mismatch for {packet['packet_id']}")
        if raw.get("audit_match") != packet.get("raw_record_match"):
            raise ReviewUIError(f"Raw audit match mismatch for {packet['packet_id']}")
        bundle_ref = packet.get("raw_record_bundle_reference")
        bundle_present = bool(bundle_ref and (root / bundle_ref).is_file())
        if raw.get("bundle_file_present_locally") is not bundle_present:
            raise ReviewUIError(f"Raw bundle availability mismatch for {packet['packet_id']}")
        if not isinstance(case.get("review_priority"), int) or case["review_priority"] not in range(
            1, 6
        ):
            raise ReviewUIError(f"Invalid review priority for {packet['packet_id']}")
        if not isinstance(case.get("reason"), str) or len(case["reason"]) > 4000:
            raise ReviewUIError(f"Invalid recommendation rationale for {packet['packet_id']}")
        if not isinstance(case.get("source_sha256"), str) or len(case["source_sha256"]) != 64:
            raise ReviewUIError(f"Invalid pinned-source digest for {packet['packet_id']}")
        context = case.get("source_context")
        if not isinstance(context, str) or len(context) > MAX_SOURCE_CONTEXT_CHARS:
            raise ReviewUIError(f"Invalid or oversized source context for {packet['packet_id']}")
        parsed_url = urlsplit(case["source_url"])
        if parsed_url.scheme != "https" or parsed_url.hostname != "github.com":
            raise ReviewUIError(
                f"Pinned source must be an HTTPS GitHub URL for {packet['packet_id']}"
            )
        if any(
            field in case for field in ("human_decision", "human_notes", "reviewer", "reviewed_at")
        ):
            raise ReviewUIError("AI recommendations cannot contain human decision fields")
    return analysis


class ReviewSession:
    """Testable controller around the canonical single-packet recorder."""

    def __init__(self, root: Path, analysis_path: Path):
        self.root = root.resolve()
        self.analysis_path = analysis_path.resolve()
        self.analysis = load_private_analysis(self.analysis_path, self.root)
        self.by_id = {case["packet_id"]: case for case in self.analysis["cases"]}
        self.skipped_ids: list[str] = []
        self.blocked = False
        self.last_validation: dict[str, Any] | None = None
        self.validate()

    def current_index(self) -> dict[str, Any]:
        return _load_index(self.root)

    def validate(self) -> dict[str, Any]:
        if self.blocked:
            raise ReviewUIError("Recording is paused because workbench validation failed")
        try:
            result = validate_workbench(self.root)
        except Exception as exc:
            self.blocked = True
            raise ReviewUIError(f"Workbench validation failed; recording is paused: {exc}") from exc
        if result.get("packet_count") != 150 or result.get("privacy") != "clear":
            self.blocked = True
            raise ReviewUIError("Workbench validation failed; recording is paused")
        self.last_validation = result
        return result

    def progress(self) -> dict[str, Any]:
        self.validate()
        index = self.current_index()
        p2_packets = [case for case in self.analysis["cases"] if case["p2_suspected"]]
        reviewed_p2 = sum(
            1
            for case in p2_packets
            if next(p for p in index["packets"] if p["packet_id"] == case["packet_id"])[
                "human_decision"
            ]
            is not None
        )
        return {**index["human_review"], "p2_total": len(p2_packets), "p2_reviewed": reviewed_p2}

    def packets(self, view: str = "Priority", search: str = "") -> list[dict[str, Any]]:
        if view not in VIEWS:
            raise ReviewUIError(f"Unknown review filter: {view}")
        self.validate()
        live = {packet["packet_id"]: packet for packet in self.current_index()["packets"]}
        rows: list[dict[str, Any]] = []
        needle = search.casefold().strip()
        for packet_id, advisory in self.by_id.items():
            packet = live[packet_id]
            reviewed = packet["human_decision"] is not None
            if view == "Reviewed" and not reviewed:
                continue
            if view != "Reviewed" and reviewed:
                continue
            if view == "Disagreements" and advisory["agreement"] == "AGREE":
                continue
            if view == "P2 suspected" and not advisory["p2_suspected"]:
                continue
            if (
                view == "Needs more evidence"
                and advisory["recommended_decision"] != "NEEDS_MORE_EVIDENCE"
            ):
                continue
            if view == "Likely valid" and advisory["recommended_decision"] != "LIKELY_VALID":
                continue
            if (
                view == "Likely false positive"
                and advisory["recommended_decision"] != "LIKELY_FALSE_POSITIVE"
            ):
                continue
            if view == "Low confidence" and advisory["recommended_confidence"] != "LOW":
                continue
            if needle:
                haystack = " ".join(
                    str(value)
                    for value in (
                        packet_id,
                        advisory["repository"],
                        advisory["rule_id"],
                        advisory["source_path"],
                    )
                ).casefold()
                if needle not in haystack:
                    continue
            rows.append({"packet": packet, "advisory": advisory})
        return sorted(
            rows,
            key=lambda row: (
                row["advisory"]["review_priority"],
                row["packet"]["packet_id"],
            ),
        )

    def next_packet(
        self,
        current_id: str | None,
        direction: int = 1,
        view: str = "Priority",
        search: str = "",
        skipped_ids: set[str] | None = None,
    ) -> str | None:
        rows = self.packets(view, search)
        packet_ids = [row["packet"]["packet_id"] for row in rows]
        skipped = skipped_ids or set()
        available = [packet_id for packet_id in packet_ids if packet_id not in skipped]
        if not available and packet_ids:
            available = packet_ids
        if not available:
            return None
        if current_id not in available:
            return available[0] if direction >= 0 else available[-1]
        position = available.index(current_id)
        next_position = max(0, min(len(available) - 1, position + (1 if direction >= 0 else -1)))
        return available[next_position]

    def record(
        self,
        packet_id: str,
        key: str,
        reviewer: str,
        confidence: str,
        notes: str | None = None,
        replace: bool = False,
    ) -> dict[str, Any]:
        self.validate()
        if not reviewer.strip():
            raise ReviewUIError("Enter the human reviewer handle before recording a decision")
        if key not in {"1", "2", "3", "4", "5"}:
            raise ReviewUIError("Decision key must be one of 1, 2, 3, 4, or 5")
        if confidence not in CONFIDENCES:
            raise ReviewUIError(f"Confidence must be one of: {', '.join(CONFIDENCES)}")
        if packet_id not in self.by_id:
            raise ReviewUIError(f"Unknown packet ID: {packet_id}")
        live = next(
            packet for packet in self.current_index()["packets"] if packet["packet_id"] == packet_id
        )
        if live["human_decision"] is not None and not replace:
            raise ReviewUIError(
                f"{packet_id} already has a decision; explicit revision is required"
            )
        if replace and live["human_decision"] is None:
            raise ReviewUIError("Revision mode requires an existing human decision")
        advisory = self.by_id[packet_id]
        outcome = _outcome_for_key(key, advisory["recommended_decision"])
        decision = _expected_decision(live["preliminary_disposition"], outcome)
        try:
            result = record_decision(
                root=self.root,
                packet_id=packet_id,
                decision=decision,
                confidence=confidence,
                reviewer=reviewer,
                notes=notes,
                replace=replace,
            )
            self.validate()
        except Exception as exc:
            try:
                validate_workbench(self.root)
            except Exception as validation_exc:
                self.blocked = True
                raise ReviewUIError(
                    f"Recording stopped because workbench validation failed: {validation_exc}"
                ) from validation_exc
            if isinstance(exc, ReviewUIError):
                raise
            raise ReviewUIError(str(exc)) from exc
        return result


def _format_recommendation(value: str) -> str:
    return value.replace("_", " ").title()


def _short_source(source: str, maximum_lines: int = 15) -> str:
    lines = source.splitlines()
    if len(lines) <= maximum_lines:
        return source
    half = maximum_lines // 2
    return "\n".join(lines[:half] + ["... source context collapsed ..."] + lines[-half:])


def _notes_for_decision(key: str, draft: str, user_edited: bool) -> str | None:
    if key == "1" or user_edited:
        return draft.strip() or None
    return None


def _note_changed(original: str, current: str) -> bool:
    return current != original


def _next_available_packet_id(
    rows: list[dict[str, Any]], current_id: str | None, excluded_ids: set[str]
) -> str | None:
    packet_ids = [row["packet"]["packet_id"] for row in rows]
    if not packet_ids:
        return None
    if current_id in packet_ids:
        start = packet_ids.index(current_id) + 1
        ordered_ids = packet_ids[start:] + packet_ids[:start]
    else:
        ordered_ids = packet_ids
    return next((packet_id for packet_id in ordered_ids if packet_id not in excluded_ids), None)


def _filter_deferred_rows(
    rows: list[dict[str, Any]], view: str, skipped_ids: set[str]
) -> tuple[list[dict[str, Any]], bool]:
    if view == "Reviewed" or not skipped_ids:
        return rows, False
    available = [row for row in rows if row["packet"]["packet_id"] not in skipped_ids]
    if available:
        return available, False
    return rows, bool(rows)


def _raw_provenance_message(raw: dict[str, Any]) -> str:
    status = raw.get("status")
    bundle_present = bool(raw.get("bundle_file_present_locally"))
    if status == "RAW_RECORD_MATCHED":
        if bundle_present:
            return (
                "The audit records an exact fingerprint, rule, path, and line match. "
                "A referenced raw campaign report bundle is present locally, but this review UI does not parse or display it.\n\n"
                "The exact pinned source context is shown on the card. Treat this as an audit metadata match, "
                "not as direct inspection of the original raw finding object."
            )
        return (
            "The audit records an exact fingerprint, rule, path, and line match. "
            "The raw campaign report file is not present in this checkout, so the original finding object cannot be displayed.\n\n"
            "The exact pinned source context is shown on the card. Treat this as an audit metadata match, "
            "not as direct inspection of the original raw report."
        )
    if bundle_present:
        return (
            "A referenced raw report bundle is present locally but has not been opened or validated against this packet by the review UI. "
            "The review card uses the exact pinned source context and retains this provenance limitation."
        )
    return (
        "The original campaign report was unavailable locally for this packet. "
        "The review card uses the pinned source context and clearly retains this evidence gap."
    )


class ReviewWindow:
    """Tk front end. It does not mutate data during construction or rendering."""

    def __init__(self, tk: Any, ttk: Any, messagebox: Any, root: Any, session: ReviewSession):
        self.tk = tk
        self.ttk = ttk
        self.messagebox = messagebox
        self.root = root
        self.session = session
        self.current_id: str | None = None
        self.full_source = False
        self.notes_modified = False
        self.editing_notes = False
        self.revision_enabled_for: str | None = None
        self.view_var = tk.StringVar(value="Priority")
        self.search_var = tk.StringVar(value="")
        self.reviewer_var = tk.StringVar(value="")
        self.confidence_var = tk.StringVar(value="MEDIUM")
        self.status_var = tk.StringVar(value="No decision is recorded until you choose 1-5.")
        self.progress_var = tk.StringVar(value="")

        self.root.title("VIGIL-FUSE 0.7 Field Ratification")
        self.root.geometry("1440x920")
        self.root.minsize(1060, 720)
        self.root.configure(background="#101820")
        self._build()
        self.refresh_list(select_first=True)
        self.refresh_progress()
        self.root.bind_all("<KeyPress>", self._on_key, add="+")

    def _build(self) -> None:
        outer = self.ttk.Frame(self.root, padding=12)
        outer.pack(fill="both", expand=True)

        top = self.ttk.Frame(outer)
        top.pack(fill="x")
        self.ttk.Label(
            top, text="0.7 HUMAN FIELD RATIFICATION", font=("Segoe UI", 18, "bold")
        ).pack(side="left")
        self.ttk.Label(
            top,
            textvariable=self.progress_var,
            font=("Segoe UI", 9, "bold"),
            justify="right",
            wraplength=950,
        ).pack(side="right", fill="x", expand=True)

        controls = self.ttk.Frame(outer, padding=(0, 10, 0, 8))
        controls.pack(fill="x")
        self.ttk.Label(controls, text="Queue").pack(side="left")
        self.view_box = self.ttk.Combobox(
            controls, textvariable=self.view_var, values=VIEWS, width=24, state="readonly"
        )
        self.view_box.pack(side="left", padx=(6, 16))
        self.view_box.bind(
            "<<ComboboxSelected>>", lambda _event: self.refresh_list(select_first=True)
        )
        self.ttk.Label(controls, text="Search repo, rule, or packet").pack(side="left")
        self.search_box = self.ttk.Entry(controls, textvariable=self.search_var, width=32)
        self.search_box.pack(side="left", padx=6)
        self.search_box.bind("<Return>", lambda _event: self.refresh_list(select_first=True))
        self.ttk.Button(
            controls, text="Find", command=lambda: self.refresh_list(select_first=True)
        ).pack(side="left")
        self.ttk.Button(controls, text="Validate", command=self._validate_clicked).pack(
            side="right"
        )

        body = self.ttk.Panedwindow(outer, orient="horizontal")
        body.pack(fill="both", expand=True)
        left = self.ttk.Frame(body, width=310, padding=(0, 0, 10, 0))
        right = self.ttk.Frame(body, padding=(10, 0, 0, 0))
        body.add(left, weight=1)
        body.add(right, weight=4)

        self.packet_list = self.tk.Listbox(
            left, activestyle="dotbox", font=("Consolas", 10), width=37
        )
        list_scroll = self.ttk.Scrollbar(left, orient="vertical", command=self.packet_list.yview)
        self.packet_list.configure(yscrollcommand=list_scroll.set)
        self.packet_list.pack(side="left", fill="both", expand=True)
        list_scroll.pack(side="right", fill="y")
        self.packet_list.bind("<<ListboxSelect>>", self._selected_from_list)

        self.card_header = self.ttk.Label(
            right, text="", font=("Segoe UI", 15, "bold"), wraplength=1000
        )
        self.card_header.pack(anchor="w", fill="x")
        self.metadata = self.ttk.Label(right, text="", justify="left", wraplength=1050)
        self.metadata.pack(anchor="w", fill="x", pady=(6, 7))

        rec_frame = self.ttk.LabelFrame(
            right, text="Independent second-pass recommendation", padding=8
        )
        rec_frame.pack(fill="x", pady=(0, 7))
        self.recommendation = self.ttk.Label(
            rec_frame, text="", font=("Segoe UI", 11, "bold"), justify="left", wraplength=1000
        )
        self.recommendation.pack(anchor="w", fill="x")
        self.reason = self.ttk.Label(rec_frame, text="", justify="left", wraplength=1000)
        self.reason.pack(anchor="w", fill="x", pady=(4, 0))
        self.agreement_detail = self.ttk.Label(rec_frame, text="", justify="left", wraplength=1000)
        self.agreement_detail.pack(anchor="w", fill="x", pady=(4, 0))
        self.group_text = self.ttk.Label(rec_frame, text="", justify="left", wraplength=1000)
        self.group_text.pack(anchor="w", fill="x", pady=(4, 0))

        evidence = self.ttk.Panedwindow(right, orient="horizontal")
        evidence.pack(fill="both", expand=True)
        source_frame = self.ttk.LabelFrame(evidence, text="Pinned source context", padding=6)
        unknown_frame = self.ttk.LabelFrame(
            evidence, text="Build, runtime, unknowns, raw provenance", padding=6
        )
        evidence.add(source_frame, weight=3)
        evidence.add(unknown_frame, weight=2)

        self.source_text = self.tk.Text(source_frame, height=12, wrap="none", font=("Consolas", 9))
        source_y = self.ttk.Scrollbar(
            source_frame, orient="vertical", command=self.source_text.yview
        )
        source_x = self.ttk.Scrollbar(
            source_frame, orient="horizontal", command=self.source_text.xview
        )
        self.source_text.configure(
            yscrollcommand=source_y.set, xscrollcommand=source_x.set, state="disabled"
        )
        self.source_text.grid(row=0, column=0, sticky="nsew")
        source_y.grid(row=0, column=1, sticky="ns")
        source_x.grid(row=1, column=0, sticky="ew")
        source_frame.rowconfigure(0, weight=1)
        source_frame.columnconfigure(0, weight=1)

        self.context_text = self.tk.Text(
            unknown_frame, height=12, wrap="word", font=("Segoe UI", 9), state="disabled"
        )
        context_scroll = self.ttk.Scrollbar(
            unknown_frame, orient="vertical", command=self.context_text.yview
        )
        self.context_text.configure(yscrollcommand=context_scroll.set)
        self.context_text.grid(row=0, column=0, sticky="nsew")
        context_scroll.grid(row=0, column=1, sticky="ns")
        unknown_frame.rowconfigure(0, weight=1)
        unknown_frame.columnconfigure(0, weight=1)

        source_actions = self.ttk.Frame(source_frame)
        source_actions.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        self.ttk.Button(source_actions, text="V View source", command=self._toggle_source).pack(
            side="left"
        )
        self.ttk.Button(
            source_actions, text="Open pinned URL", command=self._open_pinned_source
        ).pack(side="left", padx=6)
        self.ttk.Button(source_actions, text="R Raw evidence", command=self._show_raw).pack(
            side="left"
        )

        bottom = self.ttk.Frame(right, padding=(0, 9, 0, 0))
        bottom.pack(fill="x")
        identity = self.ttk.Frame(bottom)
        identity.pack(fill="x", pady=(0, 5))
        self.ttk.Label(identity, text="Reviewer handle (enter manually; never inferred)").pack(
            side="left"
        )
        self.reviewer_entry = self.ttk.Entry(identity, textvariable=self.reviewer_var, width=24)
        self.reviewer_entry.pack(side="left", padx=6)
        self.ttk.Label(identity, text="Confidence").pack(side="left", padx=(12, 0))
        self.confidence_box = self.ttk.Combobox(
            identity,
            textvariable=self.confidence_var,
            values=CONFIDENCES,
            width=10,
            state="readonly",
        )
        self.confidence_box.pack(side="left", padx=6)
        self.revision_button = self.ttk.Button(
            identity, text="Enable revision for reviewed packet", command=self._enable_revision
        )
        self.revision_button.pack(side="right")

        self.note_label = self.ttk.Label(
            bottom,
            text="AI-prepared note draft. It is visible and is stored on key 1 only; other decisions omit it unless edited.",
            wraplength=1050,
        )
        self.note_label.pack(anchor="w")
        note_row = self.ttk.Frame(bottom)
        note_row.pack(fill="x", pady=(3, 6))
        self.note_text = self.tk.Text(
            note_row, height=3, wrap="word", font=("Segoe UI", 9), state="disabled"
        )
        note_scroll = self.ttk.Scrollbar(note_row, orient="vertical", command=self.note_text.yview)
        self.note_text.configure(yscrollcommand=note_scroll.set)
        self.note_text.pack(side="left", fill="x", expand=True)
        note_scroll.pack(side="right", fill="y")
        self.note_text.bind("<KeyPress>", self._mark_note_modified)
        self.note_text.bind("<<Paste>>", self._mark_note_modified)
        self.note_text.bind("<<Cut>>", self._mark_note_modified)

        decisions = self.ttk.Frame(bottom)
        decisions.pack(fill="x")
        self.decision_buttons: list[Any] = []
        captions = (
            "1 Accept recommendation",
            "2 Likely valid",
            "3 Likely false positive",
            "4 Needs more evidence",
            "5 Unable to ratify",
        )
        for key, caption in enumerate(captions, start=1):
            button = self.ttk.Button(
                decisions,
                text=caption,
                command=lambda choice=str(key): self._record(choice),
            )
            button.pack(side="left", padx=(0, 5))
            self.decision_buttons.append(button)

        nav = self.ttk.Frame(bottom, padding=(0, 5, 0, 0))
        nav.pack(fill="x")
        self.ttk.Button(nav, text="P Previous", command=lambda: self._move(-1)).pack(side="left")
        self.ttk.Button(nav, text="S Skip", command=self._skip).pack(side="left", padx=5)
        self.ttk.Button(nav, text="N Next", command=lambda: self._move(1)).pack(side="left")
        self.ttk.Button(nav, text="E Edit note", command=self._edit_note).pack(side="left", padx=5)
        self.ttk.Button(nav, text="Q Quit", command=self.root.destroy).pack(side="right")
        self.ttk.Label(bottom, textvariable=self.status_var).pack(anchor="w", pady=(5, 0))

    def _live_packet(self, packet_id: str) -> dict[str, Any]:
        return next(
            packet
            for packet in self.session.current_index()["packets"]
            if packet["packet_id"] == packet_id
        )

    def refresh_progress(self) -> None:
        try:
            progress = self.session.progress()
        except ReviewUIError as exc:
            self.status_var.set(str(exc))
            return
        outcomes = progress["human_outcomes"]
        confidence = progress["human_confidence"]
        self.progress_var.set(
            f"Reviewed {progress['human_reviewed']} / 150   |   Remaining {progress['human_unreviewed']}"
            f"   |   Unchanged {progress['ratified_unchanged']}   |   Revised {progress['revised']}"
            f"   |   P2 {progress['p2_reviewed']} / {progress['p2_total']}\n"
            f"Valid {outcomes['LIKELY_VALID']}   |   False positive {outcomes['LIKELY_FALSE_POSITIVE']}"
            f"   |   Needs evidence {outcomes['NEEDS_MORE_EVIDENCE']}"
            f"   |   Unable {outcomes['UNABLE_TO_RATIFY']}   |   Confidence H/M/L "
            f"{confidence['HIGH']}/{confidence['MEDIUM']}/{confidence['LOW']}"
        )

    def refresh_list(self, select_first: bool = False) -> None:
        try:
            view = self.view_var.get()
            rows = self.session.packets(view, self.search_var.get())
        except ReviewUIError as exc:
            self.status_var.set(str(exc))
            return
        rows, deferred_queue_exhausted = _filter_deferred_rows(
            rows, view, set(self.session.skipped_ids)
        )
        if deferred_queue_exhausted:
            self.session.skipped_ids.clear()
            self.status_var.set(
                "All remaining packets were deferred; returning to the deferred queue."
            )
        self.rows = rows
        self.packet_list.delete(0, "end")
        for row in rows:
            packet = row["packet"]
            advisory = row["advisory"]
            prefix = f"{advisory['review_priority']} "
            marker = "✓" if packet["human_decision"] else " "
            label = f"{marker} {prefix}{packet['packet_id'][-3:]}  {advisory['rule_id']}"
            self.packet_list.insert("end", label)
        if not rows:
            self.current_id = None
            self._clear_card()
            self.status_var.set("No packets match this filter.")
            return
        selected_index = next(
            (i for i, row in enumerate(rows) if row["packet"]["packet_id"] == self.current_id), None
        )
        if select_first or selected_index is None:
            selected_index = 0
        self.packet_list.selection_clear(0, "end")
        self.packet_list.selection_set(selected_index)
        self.packet_list.see(selected_index)
        self._show_row(rows[selected_index])

    def _selected_from_list(self, _event: Any = None) -> None:
        selection = self.packet_list.curselection()
        if selection and selection[0] < len(self.rows):
            self._show_row(self.rows[selection[0]])

    def _set_text(self, widget: Any, value: str, editable: bool = False) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="normal" if editable else "disabled")

    def _show_row(self, row: dict[str, Any]) -> None:
        packet = row["packet"]
        advisory = row["advisory"]
        self.current_id = packet["packet_id"]
        self.full_source = False
        self.notes_modified = False
        self.editing_notes = False
        self.revision_enabled_for = None
        self.confidence_var.set(advisory["recommended_confidence"])
        self.card_header.configure(
            text=f"{packet['packet_id']}  |  {packet['finding_id']}  |  Review priority {advisory['review_priority']} ({advisory['review_priority_label'].replace('_', ' ').lower()})"
        )
        self.metadata.configure(
            text=(
                f"Rule: {advisory['rule_id']} {advisory['rule_version']}    Repository: {advisory['repository']}\n"
                f"File: {advisory['source_path']}:{advisory['line_start']}-{advisory['line_end']}    "
                f"Pinned commit: {advisory['pinned_commit']}    Source role: {advisory['source_role']}\n"
                f"Preliminary: {_format_recommendation(advisory['preliminary_disposition'])} "
                f"({advisory['preliminary_confidence']})    Agreement: {advisory['agreement']}\n"
                f"Build inclusion: {advisory['build_inclusion']}    Configuration: {advisory['configuration_activation']}    "
                f"Runtime: {advisory['runtime_reachability']}"
            )
        )
        self.recommendation.configure(
            text=f"{_format_recommendation(advisory['recommended_decision'])}  |  {advisory['recommended_confidence']} confidence"
        )
        self.reason.configure(text=advisory["reason"])
        self.agreement_detail.configure(
            text=f"Preliminary comparison: {advisory['agreement']} - {advisory['agreement_reason']}"
        )
        self.note_label.configure(
            text="AI-prepared note draft. It is visible and is stored on key 1 only; other decisions omit it unless edited."
        )
        self.revision_button.configure(text="Enable revision for reviewed packet")
        groups = [
            group
            for group in self.session.analysis["root_cause_groups"]
            if group["id"] in advisory["related_root_cause_groups"]
        ]
        group_lines = [
            f"Related pattern: {group['title']} ({group['packet_count']} packets; representative {group['representative_packet']}; materially equivalent: {'yes' if group['materially_equivalent'] else 'no'})"
            for group in groups
        ]
        if advisory["p2_suspected"]:
            group_lines.insert(
                0,
                f"P2 suspected: {advisory['p2_root_cause']} ({len(next(g for g in self.session.analysis['root_cause_groups'] if g['id'] == advisory['p2_root_cause'])['packet_ids'])} occurrences in this root cause)",
            )
        self.group_text.configure(
            text="\n".join(group_lines) if group_lines else "No repeated root-cause group assigned."
        )
        self._set_text(self.source_text, _short_source(advisory["source_context"]))
        unknowns = advisory.get("relevant_unknowns", [])
        raw = advisory["raw_provenance"]
        raw_detail = _raw_provenance_message(raw)
        p2_detail = (
            f"P2 detector triage: suspected, root cause {advisory['p2_root_cause']}."
            if advisory["p2_suspected"]
            else "P2 detector triage: none recorded for this packet."
        )
        context = (
            f"Preliminary rationale:\n{advisory['preliminary_rationale']}\n\n"
            f"Source observation:\n{advisory['source_observation']}\n\n"
            f"Relevant unknowns:\n"
            + ("\n".join(f"• {item}" for item in unknowns) if unknowns else "None listed")
            + f"\n\nRaw provenance:\n{raw_detail}\n"
            + f"Audit status: {raw['status']} | Exact audit match: {raw['audit_match']} | Bundle present locally: {'yes' if raw['bundle_file_present_locally'] else 'no'}\n\n"
            + p2_detail
        )
        self._set_text(self.context_text, context)
        self._set_text(self.note_text, advisory["reason"])
        self.initial_note = advisory["reason"]
        self.notes_modified = False
        if packet["human_decision"] is not None:
            self.status_var.set(
                f"Existing decision: {packet['human_decision']} by {packet['reviewer']} at {packet['reviewed_at']}. Read-only until you explicitly enable revision."
            )
            for button in self.decision_buttons:
                button.configure(state="disabled")
            self.revision_button.configure(state="normal")
        else:
            self.status_var.set(
                "Choose a decision key or button. Reviewer identity is required and will not be inferred."
            )
            for button in self.decision_buttons:
                button.configure(state="normal")
            self.revision_button.configure(state="disabled")

    def _clear_card(self) -> None:
        self.card_header.configure(text="")
        self.metadata.configure(text="")
        self.recommendation.configure(text="")
        self.reason.configure(text="")
        self.group_text.configure(text="")
        self._set_text(self.source_text, "")
        self._set_text(self.context_text, "")
        self._set_text(self.note_text, "")

    def _selected_advisory(self) -> dict[str, Any] | None:
        return self.session.by_id.get(self.current_id) if self.current_id else None

    def _toggle_source(self) -> None:
        advisory = self._selected_advisory()
        if not advisory:
            return
        self.full_source = not self.full_source
        source = advisory["source_context"]
        self._set_text(self.source_text, source if self.full_source else _short_source(source))
        self.status_var.set(
            "Showing full cached context."
            if self.full_source
            else "Showing collapsed source context."
        )

    def _open_pinned_source(self) -> None:
        advisory = self._selected_advisory()
        if advisory:
            url = advisory["source_url"]
            if urlsplit(url).scheme == "https" and urlsplit(url).hostname == "github.com":
                webbrowser.open_new_tab(url)

    def _show_raw(self) -> None:
        advisory = self._selected_advisory()
        if not advisory:
            return
        status = advisory["raw_provenance"]
        self.messagebox.showinfo(
            "Raw evidence provenance", _raw_provenance_message(status), parent=self.root
        )

    def _mark_note_modified(self, _event: Any = None) -> None:
        if self.editing_notes:
            self.root.after_idle(self._refresh_note_dirty_state)

    def _refresh_note_dirty_state(self) -> None:
        if not self.editing_notes:
            return
        current = self.note_text.get("1.0", "end-1c")
        self.notes_modified = _note_changed(self.initial_note, current)
        self.note_label.configure(
            text=(
                "Edited note draft. Visible and optional; a manually selected outcome stores this only if it differs from the prepared note."
                if self.notes_modified
                else "AI-prepared note draft. It is visible and is stored on key 1 only; other decisions omit it unless edited."
            )
        )

    def _edit_note(self) -> None:
        self.editing_notes = True
        self.note_text.configure(state="normal")
        self.note_text.focus_set()
        self.status_var.set(
            "Edit the visible note. Press Escape to finish editing; 1-5 shortcuts pause while editing."
        )

    def _finish_note_edit(self) -> None:
        if self.editing_notes:
            current = self.note_text.get("1.0", "end-1c")
            self.notes_modified = _note_changed(self.initial_note, current)
            self.editing_notes = False
            self.note_text.configure(state="disabled")
            self.root.focus_set()
            self.status_var.set(
                "Note editing finished. Choose a decision key or button when ready."
            )

    def _enable_revision(self) -> None:
        if not self.current_id:
            return
        packet = self._live_packet(self.current_id)
        if packet["human_decision"] is None:
            return
        confirmed = self.messagebox.askyesno(
            "Enable revision",
            f"Enable an explicit replacement for {self.current_id}? The previous decision will be retained in audit history.",
            parent=self.root,
        )
        if not confirmed:
            return
        self.revision_enabled_for = self.current_id
        for button in self.decision_buttons:
            button.configure(state="normal")
        self.revision_button.configure(text="Revision enabled for this packet")
        self.status_var.set(
            "Revision enabled for this packet only. Select one explicit decision to replace it."
        )

    def _record(self, key: str) -> None:
        if not self.current_id:
            return
        if self.editing_notes:
            self._finish_note_edit()
        packet = self._live_packet(self.current_id)
        was_reviewed = packet["human_decision"] is not None
        replace = was_reviewed and self.revision_enabled_for == self.current_id
        if packet["human_decision"] is not None and not replace:
            self.messagebox.showwarning(
                "Decision is read-only",
                "Enable revision explicitly before replacing it.",
                parent=self.root,
            )
            return
        note = self.note_text.get("1.0", "end-1c").strip()
        try:
            self.session.record(
                packet_id=self.current_id,
                key=key,
                reviewer=self.reviewer_var.get(),
                confidence=self.confidence_var.get(),
                notes=_notes_for_decision(key, note, self.notes_modified),
                replace=replace,
            )
        except ReviewUIError as exc:
            self.messagebox.showerror("Decision not recorded", str(exc), parent=self.root)
            self.refresh_progress()
            return
        packet_id = self.current_id
        self.revision_enabled_for = None
        self.notes_modified = False
        self.status_var.set(
            f"Saved {packet_id}. Workbench validation passed; moving to the next packet."
        )
        self.refresh_progress()
        if not was_reviewed:
            excluded = set(self.session.skipped_ids) | {packet_id}
            next_id = _next_available_packet_id(self.rows, packet_id, excluded)
            if next_id is not None:
                self.current_id = next_id
        self.refresh_list(select_first=False)

    def _validate_clicked(self) -> None:
        try:
            self.session.validate()
            self.refresh_progress()
        except ReviewUIError as exc:
            self.messagebox.showerror("Validation failed", str(exc), parent=self.root)
            return
        self.messagebox.showinfo(
            "Workbench validation", "150-packet workbench validation passed.", parent=self.root
        )

    def _move(self, direction: int) -> None:
        if not getattr(self, "rows", None):
            return
        current_index = next(
            (i for i, row in enumerate(self.rows) if row["packet"]["packet_id"] == self.current_id),
            0,
        )
        next_index = max(0, min(len(self.rows) - 1, current_index + direction))
        self.packet_list.selection_clear(0, "end")
        self.packet_list.selection_set(next_index)
        self.packet_list.see(next_index)
        self._show_row(self.rows[next_index])

    def _skip(self) -> None:
        if not self.current_id:
            return
        if self.current_id not in self.session.skipped_ids:
            self.session.skipped_ids.append(self.current_id)
        rows = self.session.packets(self.view_var.get(), self.search_var.get())
        next_id = _next_available_packet_id(rows, self.current_id, set(self.session.skipped_ids))
        if next_id is None and self.session.skipped_ids:
            self.session.skipped_ids.clear()
            self.status_var.set(
                "All remaining packets were deferred; returning to the deferred queue."
            )
            self.refresh_list(select_first=True)
            return
        if next_id is None:
            return
        self.current_id = next_id
        self.refresh_list(select_first=False)

    def _on_key(self, event: Any) -> str | None:
        focus = self.root.focus_get()
        if self.editing_notes:
            if event.keysym == "Escape":
                self._finish_note_edit()
                return "break"
            if event.keysym == "Return" and event.state & 0x4:
                self._finish_note_edit()
                return "break"
            return None
        if focus in {self.reviewer_entry, self.confidence_box, self.search_box}:
            return None
        key = event.char.lower()
        if key in {"1", "2", "3", "4", "5"}:
            self._record(key)
            return "break"
        actions = {
            "v": self._toggle_source,
            "r": self._show_raw,
            "p": lambda: self._move(-1),
            "n": lambda: self._move(1),
            "s": self._skip,
            "e": self._edit_note,
            "q": self.root.destroy,
        }
        action = actions.get(key)
        if action:
            action()
            return "break"
        return None


def run_ui(root_path: Path, analysis_path: Path) -> int:
    try:
        import tkinter as tk
        from tkinter import messagebox, ttk
    except ImportError as exc:
        raise ReviewUIError("Tkinter is unavailable in this Python installation") from exc
    session = ReviewSession(root_path, analysis_path)
    try:
        window = tk.Tk()
    except tk.TclError as exc:
        raise ReviewUIError(f"Tkinter could not open a desktop window: {exc}") from exc
    ReviewWindow(tk, ttk, messagebox, window, session)
    window.mainloop()
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Open the local 0.7 field-ratification UI using private AI advisory data."
    )
    parser.add_argument(
        "--root", type=Path, default=ROOT, help="Repository or isolated workbench root"
    )
    parser.add_argument(
        "--analysis-file", type=Path, required=True, help="Local private AI advisory JSON"
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate frozen inputs and the private advisory without opening the UI or recording a decision",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        session = ReviewSession(args.root, args.analysis_file)
        if args.validate_only:
            progress = session.progress()
            print(
                "Validated 150 unique packets; frozen hashes, pinned links, and workbench integrity match."
            )
            print(
                f"Human ratification: {progress['human_reviewed']} / 150; "
                f"remaining {progress['human_unreviewed']}. No decision was recorded."
            )
            return 0
        # The same session was validated above. run_ui creates a fresh read-only session
        # before showing the window; constructing the UI has no recording side effect.
        return run_ui(args.root, args.analysis_file)
    except ReviewUIError as exc:
        print(f"review UI error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
