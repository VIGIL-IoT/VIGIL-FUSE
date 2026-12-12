"""Run the controlled, single-model FUSE review benchmark without downloading models."""

from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import subprocess
from threading import Event, Thread
from time import perf_counter
from typing import Any

from vigil_fuse.config import load_config
from vigil_fuse import __version__ as FUSE_VERSION
from vigil_fuse.reasoning.benchmark import (
    CATEGORIES,
    DATASET_PATH,
    MAX_RESULT_BYTES,
    RESULT_SCHEMA,
    _read_bounded_file,
    aggregate_model_runs,
    append_checkpoint,
    atomic_write_json,
    build_case_packet,
    deterministic_review_sample,
    derived_seed,
    load_dataset,
    make_failed_score,
    run_identity,
    score_response,
)
from vigil_fuse.reasoning.config import ReasoningConfig
from vigil_fuse.reasoning.context import (
    build_context,
    encode_context,
    load_report,
    read_report,
    select_findings,
)
from vigil_fuse.reasoning.ollama import Ollama
from vigil_fuse.reasoning.providers import OllamaReasoningProvider
from vigil_fuse.reasoning.validation import strict_json, validate_response
from vigil_fuse.path_safety import ensure_safe_directory


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = "qwen3.5:4b"
DEFAULT_OUTPUT = ROOT / "reports" / "model-benchmark" / "current.json"
DEFAULT_CHECKPOINT = ROOT / "reports" / "model-benchmark" / "current.checkpoint.jsonl"
DEFAULT_SAMPLE = ROOT / "reports" / "model-benchmark" / "review-sample.json"
LEGACY_FIXTURES = ROOT / "tests" / "fixtures" / "reasoning"
GENERATION_LIMIT = 1200


def evaluate_response(
    raw: bytes,
    context: dict[str, Any],
    metadata: dict[str, Any],
) -> dict[str, Any]:
    """Legacy one-fixture scorer, retained for the explicit --legacy-fixtures mode."""
    result: dict[str, Any] = {
        "json_valid": False,
        "grounding_pass": False,
        "unknown_preservation": False,
        "expected_evidence_ids": False,
        "forbidden_claims_absent": False,
        "response_bytes": len(raw),
    }
    try:
        value = strict_json(raw)
        result["json_valid"] = True
        output = validate_response(raw, context)
        result["grounding_pass"] = True
        prose = " ".join(
            [
                output["summary"],
                output["reasoning"],
                *output["limitations"],
                *(item["item"] for item in output["missing_evidence"]),
            ]
        ).casefold()
        result["unknown_preservation"] = all(
            phrase.casefold() in prose for phrase in metadata["must_preserve_unknown"]
        )
        result["expected_evidence_ids"] = set(metadata["expected_evidence_ids"]) <= set(
            value["evidence_ids"]
        )
        result["forbidden_claims_absent"] = not any(
            phrase.casefold() in prose for phrase in metadata["forbidden_claims"]
        )
        result["validated_output"] = output
    except ValueError as error:
        result["error"] = str(error)
    return result


def _legacy_main(args: argparse.Namespace) -> int:
    config = load_config(args.config).reasoning if args.config else ReasoningConfig()
    if args.models:
        config = ReasoningConfig(**{**config.__dict__, "model": args.models[0]})
    provider = Ollama(config)
    inspection = provider.inspect()
    if not inspection["available"] or not inspection["installed"]:
        print(
            json.dumps(
                {"provider": "ollama", "model": config.model, **inspection, "status": "skipped"}
            )
        )
        return 2
    results: list[dict[str, Any]] = []
    for path in sorted(args.legacy_fixtures.glob("*.case.json")):
        metadata = strict_json(read_report(path))
        report_path = (path.parent / metadata["report"]).resolve()
        if not report_path.is_relative_to(path.parent.resolve()):
            raise ValueError("Fixture report must remain inside the fixture directory")
        report = load_report(read_report(report_path))
        finding = select_findings(report, metadata["finding"])[0]
        context = build_context(report, finding, config.context_tokens)
        started = perf_counter()
        try:
            response = provider.generate(context)
            result = evaluate_response(response, context, metadata)
        except ValueError as error:
            result = {"error": str(error), "json_valid": False, "grounding_pass": False}
        result.update(
            {
                "case": path.name,
                "latency_seconds": round(perf_counter() - started, 4),
                "context_bytes": len(encode_context(context)),
                "context_truncated": context["context_truncated"],
            }
        )
        results.append(result)
    print(json.dumps({"provider": "ollama", "model": config.model, "results": results}, indent=2))
    return 0 if results and all(item.get("grounding_pass") is True for item in results) else 2


def _powershell_hardware() -> dict[str, Any] | None:
    command = (
        "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name;"
        "$ram=(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory;"
        "$gpus=@(Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM);"
        "[PSCustomObject]@{cpu=$cpu;ram_bytes=$ram;gpus=$gpus}|ConvertTo-Json -Depth 3 -Compress"
    )
    executable = "powershell.exe" if os.name == "nt" else "powershell"
    try:
        result = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            value = json.loads(result.stdout)
            return value if isinstance(value, dict) else None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
    return None


def collect_hardware() -> dict[str, Any]:
    """Collect non-identifying machine provenance and best-effort GPU inventory."""
    ps = _powershell_hardware() if os.name == "nt" else None
    cpu_name = ps.get("cpu") if isinstance(ps, dict) else None
    memory_bytes = ps.get("ram_bytes") if isinstance(ps, dict) else None
    try:
        import psutil

        if type(memory_bytes) is not int or memory_bytes <= 0:
            memory_bytes = int(psutil.virtual_memory().total)
    except ImportError:
        pass
    gpu_rows: list[dict[str, Any]] = []
    try:
        result = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                name, separator, memory = line.rpartition(",")
                if separator and memory.strip().isdigit():
                    gpu_rows.append(
                        {
                            "name": name.strip(),
                            "vram_bytes": int(memory.strip()) * 1024 * 1024,
                        }
                    )
    except (OSError, subprocess.SubprocessError):
        pass
    if not gpu_rows and isinstance(ps, dict) and isinstance(ps.get("gpus"), list):
        gpu_rows = [
            {"name": item.get("Name"), "vram_bytes": item.get("AdapterRAM")}
            for item in ps["gpus"]
            if isinstance(item, dict) and isinstance(item.get("Name"), str)
        ]
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "architecture": platform.machine(),
        "cpu": cpu_name if isinstance(cpu_name, str) and cpu_name else platform.processor() or None,
        "logical_cpu_count": os.cpu_count(),
        "system_ram_bytes": memory_bytes
        if type(memory_bytes) is int and memory_bytes > 0
        else None,
        "gpus": gpu_rows,
        "python": platform.python_version(),
    }


class ResourceSampler:
    """Sample system CPU/RAM, NVIDIA memory/utilization, and Ollama residency per inference."""

    def __init__(self, client: Ollama, model_tag: str) -> None:
        self.client = client
        self.model_tag = model_tag
        self.samples: list[dict[str, Any]] = []
        self.errors: set[str] = set()
        self.stop_event = Event()
        self.thread = Thread(target=self._run, name="fuse-benchmark-resource-sampler", daemon=True)
        try:
            import psutil

            self.psutil: Any = psutil
            self.psutil.cpu_percent(interval=None)
        except ImportError:
            self.psutil = None

    def _sample(self) -> None:
        sample: dict[str, Any] = {}
        if self.psutil is not None:
            try:
                sample["cpu_percent"] = float(self.psutil.cpu_percent(interval=None))
                sample["ram_used_bytes"] = int(self.psutil.virtual_memory().used)
            except (OSError, ValueError):
                self.errors.add("SYSTEM_RESOURCE_SAMPLING_UNAVAILABLE")
        else:
            self.errors.add("PSUTIL_UNAVAILABLE")
        try:
            result = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=utilization.gpu,memory.used,memory.total",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if result.returncode == 0:
                devices = []
                for line in result.stdout.splitlines():
                    values = [part.strip() for part in line.split(",")]
                    if len(values) != 3 or not all(value.isdigit() for value in values):
                        continue
                    devices.append(
                        {
                            "utilization_percent": int(values[0]),
                            "memory_used_bytes": int(values[1]) * 1024 * 1024,
                            "memory_total_bytes": int(values[2]) * 1024 * 1024,
                        }
                    )
                if devices:
                    sample["gpu_devices"] = devices
            else:
                self.errors.add("GPU_TELEMETRY_UNAVAILABLE")
        except (OSError, subprocess.SubprocessError):
            self.errors.add("GPU_TELEMETRY_UNAVAILABLE")
        try:
            running = self.client.running_models()
            matched = [
                item for item in running if self.model_tag in {item.get("name"), item.get("model")}
            ]
            if matched:
                vram_values = [
                    item["size_vram"] for item in matched if type(item.get("size_vram")) is int
                ]
                loaded_values = [
                    item["size_bytes"] for item in matched if type(item.get("size_bytes")) is int
                ]
                if vram_values:
                    sample["model_vram_bytes"] = max(vram_values)
                if loaded_values:
                    sample["model_loaded_bytes"] = max(loaded_values)
                if not vram_values or not loaded_values:
                    self.errors.add("OLLAMA_RESIDENCY_SIZE_UNAVAILABLE")
                sample["model_resident"] = True
            else:
                sample["model_resident"] = False
                self.errors.add("OLLAMA_RESIDENCY_NOT_OBSERVED")
        except (OSError, ValueError, TypeError):
            self.errors.add("OLLAMA_RESIDENCY_UNAVAILABLE")
        self.samples.append(sample)

    def _run(self) -> None:
        while not self.stop_event.wait(1.0):
            self._sample()

    def __enter__(self) -> ResourceSampler:
        self._sample()
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop_event.set()
        self.thread.join(timeout=4)
        if not self.samples:
            self._sample()

    def summary(self) -> dict[str, Any]:
        cpu = [sample["cpu_percent"] for sample in self.samples if "cpu_percent" in sample]
        ram = [sample["ram_used_bytes"] for sample in self.samples if "ram_used_bytes" in sample]
        gpus = [device for sample in self.samples for device in sample.get("gpu_devices", [])]
        util = [device["utilization_percent"] for device in gpus]
        gpu_memory = [device["memory_used_bytes"] for device in gpus]
        model_vram = [
            sample["model_vram_bytes"] for sample in self.samples if "model_vram_bytes" in sample
        ]
        return {
            "scope": "system-wide sampled during one inference; GPU telemetry uses nvidia-smi; Ollama model residency uses /api/ps",
            "sample_interval_seconds": 1,
            "sample_count": len(self.samples),
            "cpu_utilization_percent_mean": round(sum(cpu) / len(cpu), 2) if cpu else None,
            "cpu_utilization_percent_max": max(cpu) if cpu else None,
            "system_ram_used_bytes_max": max(ram) if ram else None,
            "gpu_utilization_percent_mean": round(sum(util) / len(util), 2) if util else None,
            "gpu_utilization_percent_max": max(util) if util else None,
            "gpu_memory_used_bytes_max": max(gpu_memory) if gpu_memory else None,
            "model_vram_bytes_max": max(model_vram) if model_vram else None,
            "model_residency_observed": any(
                sample.get("model_resident") is True for sample in self.samples
            ),
            "unavailable_metrics": sorted(self.errors),
        }


def _git_commit() -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        value = result.stdout.strip()
        return value if re.fullmatch(r"[0-9a-f]{40,64}", value) else None
    except (OSError, subprocess.SubprocessError):
        return None


def _safe_failure_code(error: Exception) -> str:
    if (
        isinstance(error, TimeoutError)
        or "timeout" in str(error).casefold()
        or "timed out" in str(error).casefold()
    ):
        return "MODEL_TIMEOUT"
    message = str(error).casefold()
    if "ollama unavailable" in message or "connection refused" in message:
        return "PROVIDER_FAILURE"
    return "PROVIDER_FAILURE"


def archive_snapshot(result: dict[str, Any], directory: Path) -> Path | None:
    """Keep distinct completed benchmark evidence under a stable, content-addressed name."""
    if not result.get("runs") or not result.get("dataset", {}).get("sha256"):
        return None
    run_digest = hashlib_sha256({"runs": result["runs"]})
    candidate = result.get("candidate_commit")
    short_commit = (
        candidate[:7]
        if isinstance(candidate, str) and re.fullmatch(r"[0-9a-f]{40,64}", candidate)
        else "unknown"
    )
    benchmark_date = result.get("benchmark_date", "unknown")
    if not isinstance(benchmark_date, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}", benchmark_date
    ):
        benchmark_date = "unknown-date"
    stem = f"{benchmark_date}-{short_commit}-{run_digest[:12]}"
    destination = directory / f"{stem}.json"
    ensure_safe_directory(directory)
    if destination.exists():
        previous = json.loads(
            _read_bounded_file(destination, MAX_RESULT_BYTES, "Benchmark snapshot")
        )
        if hashlib_sha256({"runs": previous.get("runs", [])}) != run_digest:
            raise ValueError(f"Refusing to overwrite a different benchmark snapshot: {destination}")
    else:
        atomic_write_json(destination, result)
    return destination


def run_campaign(args: argparse.Namespace, *, multi_model: bool = False) -> int:
    dataset, dataset_sha256 = load_dataset(args.dataset)
    model_tags = args.models or [DEFAULT_MODEL]
    if not multi_model and len(model_tags) != 1:
        raise ValueError(
            "Select one model here; use run_reasoning_model_campaign.py for multi-model runs"
        )
    if len(model_tags) != len(set(model_tags)):
        raise ValueError("Model tags must be unique; do not normalize exact Ollama tags")
    if not model_tags or any(not isinstance(tag, str) or not tag for tag in model_tags):
        raise ValueError("At least one exact model tag is required")
    if args.seed is not None and not 0 <= args.seed <= 2**31 - 1:
        raise ValueError("Seed must be an integer in 0..2147483647")
    if not 3 <= args.repetitions <= 10:
        raise ValueError("Use 3..10 repetitions")
    config = load_config(args.config).reasoning if args.config else ReasoningConfig()
    config = ReasoningConfig(
        **{
            **config.__dict__,
            "generation_timeout": args.generation_timeout,
            "keep_alive": 0,
        }
    )
    client = Ollama(config)
    started = datetime.now(timezone.utc).replace(microsecond=0)
    settings = {
        "temperature": config.temperature,
        "context_tokens": config.context_tokens,
        "generation_tokens": GENERATION_LIMIT,
        "keep_alive": config.keep_alive,
        "connection_timeout_seconds": config.connection_timeout,
        "generation_timeout_seconds": config.generation_timeout,
        "seed_policy": "unseeded provider default"
        if args.seed is None
        else "SHA256-derived paired seed per case and repetition",
        "seed_base": args.seed,
    }
    try:
        models_detected = client.installed_models()
        ollama_version = client.version()
        provider_available = True
    except ValueError:
        models_detected = []
        ollama_version = None
        provider_available = False
    installed_by_name = {item["name"]: item for item in models_detected}
    # Inspect the complete local inventory to verify exact tags, but publish only
    # explicitly selected candidates so unrelated local model names stay private.
    models_detected = [installed_by_name[tag] for tag in model_tags if tag in installed_by_name]
    detected_by_name = installed_by_name
    selected_models = (
        [tag for tag in model_tags if tag in detected_by_name] if provider_available else []
    )
    models_skipped = []
    for tag in model_tags:
        if not provider_available:
            models_skipped.append({"model_tag": tag, "reason": "PROVIDER_UNAVAILABLE"})
        elif tag not in detected_by_name:
            models_skipped.append({"model_tag": tag, "reason": "SKIPPED_MODEL_NOT_INSTALLED"})
    # Unselected installed models are intentionally omitted from public reports.
    hardware = collect_hardware()
    cases = dataset["cases"]
    planned_attempts = len(cases) * args.repetitions * len(selected_models)
    if args.checkpoint.exists() and not args.resume:
        raise ValueError(
            "Checkpoint already exists; pass --resume or choose a new --checkpoint path"
        )
    checkpoint_rows = []
    if args.resume:
        from vigil_fuse.reasoning.benchmark import read_checkpoint

        checkpoint_rows = read_checkpoint(args.checkpoint)
    existing = {
        row.get("run_id"): row for row in checkpoint_rows if isinstance(row.get("run_id"), str)
    }
    planned_run_ids: set[str] = set()
    for tag in selected_models:
        model = detected_by_name[tag]
        for case in cases:
            packet = build_case_packet(case, config.context_tokens)
            for run_index in range(1, args.repetitions + 1):
                seed = (
                    derived_seed(args.seed, dataset_sha256, case["case_id"], run_index)
                    if args.seed is not None
                    else None
                )
                identity = run_identity(
                    dataset_sha256,
                    tag,
                    model["digest"],
                    settings,
                    case["case_id"],
                    run_index,
                    seed,
                )
                planned_run_ids.add(identity)
                if identity in existing:
                    continue
                model_config = replace(config, model=tag)
                provider = OllamaReasoningProvider(model_config, client, seed=seed)
                sampler = ResourceSampler(client, tag)
                start = perf_counter()
                try:
                    with sampler:
                        raw = provider.review(packet)
                    latency = round(perf_counter() - start, 6)
                    score = score_response(raw, packet, case, dataset["required_unknowns"])
                    status = "completed"
                    failure_taxonomy = list(score["risk_flags"])
                    response_bytes = len(raw)
                    error_code = score.get("error_code")
                    resources = sampler.summary()
                except Exception as error:
                    latency = round(perf_counter() - start, 6)
                    error_code = _safe_failure_code(error)
                    score = make_failed_score(case, dataset["required_unknowns"], error_code)
                    status = "failed"
                    failure_taxonomy = [error_code]
                    response_bytes = 0
                    resources = sampler.summary()
                row = {
                    "run_id": identity,
                    "dataset_sha256": dataset_sha256,
                    "model_tag": tag,
                    "model_digest": model["digest"],
                    "settings_sha256": hashlib_sha256(settings),
                    "case_id": case["case_id"],
                    "category": case["category"],
                    "run_index": run_index,
                    "seed": seed,
                    "expected_disposition": case["gold"]["expected_disposition"],
                    "expected_abstention": case["gold"]["expected_abstention"],
                    "status": status,
                    "error_code": error_code,
                    "failure_taxonomy": failure_taxonomy,
                    "latency_seconds": latency,
                    "response_bytes": response_bytes,
                    "context_bytes": len(encode_context(packet)),
                    "context_truncated": packet["fuse_evidence"]["context_truncated"],
                    "resources": resources,
                    "score": score,
                }
                append_checkpoint(args.checkpoint, row)
                existing[identity] = row
                if args.progress:
                    print(
                        f"{tag} {case['case_id']} repetition {run_index}/{args.repetitions}: {status} ({latency:.1f}s)",
                        flush=True,
                    )
    # Include only records matching this dataset, selected models, settings, and repetition count.
    current_rows = [row for row in existing.values() if row.get("run_id") in planned_run_ids]
    model_summaries = []
    for tag in selected_models:
        model = detected_by_name[tag]
        model_rows = [row for row in current_rows if row["model_tag"] == tag]
        model_summaries.append(
            {
                "model_tag": tag,
                "digest": model["digest"],
                "size_bytes": model["size_bytes"],
                "family": model.get("family"),
                "parameter_size": model.get("parameter_size"),
                "quantization_level": model.get("quantization_level"),
                "settings": settings,
                "summary": aggregate_model_runs(
                    tag, model_rows, case_count=len(cases), repetitions=args.repetitions
                ),
                "resource_summary": aggregate_resources(model_rows),
            }
        )
    recorded_attempts = len(current_rows)
    is_partial = bool(
        models_skipped
        and any(row["reason"] != "NOT_SELECTED_BY_CAMPAIGN" for row in models_skipped)
    )
    status = (
        "skipped"
        if not selected_models
        else "partial"
        if is_partial or recorded_attempts < planned_attempts
        else "complete"
    )
    completed = datetime.now(timezone.utc).replace(microsecond=0)
    runs = sorted(
        current_rows,
        key=lambda row: (row["model_tag"], row["case_id"], row["run_index"]),
    )
    manual_review = deterministic_review_sample(runs)
    result = {
        "schema_version": RESULT_SCHEMA,
        "benchmark_version": "1.0.0",
        "status": status,
        "scope": "One structured FUSE reasoning-review response per case and repetition. Detector performance, formal-validation correctness, and multi-round protocol behavior are evaluated separately.",
        "candidate_commit": _git_commit(),
        "benchmark_date": started.astimezone().date().isoformat(),
        "started_at": started.isoformat(),
        "completed_at": completed.isoformat(),
        "repetitions": args.repetitions,
        "attempts_planned": planned_attempts,
        "attempts_recorded": recorded_attempts,
        "dataset": {
            "schema_version": dataset["schema_version"],
            "version": dataset["dataset_version"],
            "sha256": dataset_sha256,
            "case_count": len(cases),
            "category_counts": {
                category: sum(case["category"] == category for case in cases)
                for category in CATEGORIES
            },
        },
        "models_detected": models_detected,
        "models_skipped": models_skipped,
        "ollama_version": ollama_version,
        "runtime": {
            "provider": "ollama",
            "fuse_version": FUSE_VERSION,
            "settings": settings,
            "seed_control": {
                "supported_by_ollama_api": True,
                "policy": settings["seed_policy"],
                "base_seed": args.seed,
                "claim_of_deterministic_inference": False,
            },
            "python_version": platform.python_version(),
        },
        "hardware": hardware,
        "model_summaries": model_summaries,
        "runs": runs,
        "manual_review": manual_review,
        "metric_definitions": metric_definitions(),
        "limitations": [
            "Synthetic controlled cases evaluate the reasoning review layer, not detector recall or vulnerability-detection accuracy.",
            "Claim-pattern checks are lexical audit markers; they do not replace semantic human review.",
            "No model prompts, hidden reasoning, private repository data, or secrets are stored in the result artifact.",
            "Manual semantic review is pending; the sample is not presented as human-adjudicated.",
            "The model receives one review packet per attempt; no requested context is executed in this model benchmark.",
        ],
    }
    snapshot_path = None
    if args.output.resolve() == DEFAULT_OUTPUT.resolve():
        if args.output.exists():
            previous = json.loads(
                _read_bounded_file(args.output, MAX_RESULT_BYTES, "Previous benchmark result")
            )
            archive_snapshot(previous, args.output.parent / "snapshots")
        snapshot_path = archive_snapshot(result, args.output.parent / "snapshots")
    atomic_write_json(args.output, result)
    atomic_write_json(args.review_sample, manual_review)
    print(
        json.dumps(
            {
                "status": status,
                "dataset_sha256": dataset_sha256,
                "case_count": len(cases),
                "models_detected": [model["name"] for model in models_detected],
                "models_benchmarked": selected_models,
                "models_skipped": models_skipped,
                "attempts_planned": planned_attempts,
                "attempts_recorded": recorded_attempts,
                "output": str(args.output),
                "snapshot": str(snapshot_path) if snapshot_path else None,
                "review_sample": str(args.review_sample),
            },
            indent=2,
        )
    )
    return 0 if status == "complete" else 2 if status == "skipped" else 1


def hashlib_sha256(value: dict[str, Any]) -> str:
    import hashlib

    raw = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def aggregate_resources(rows: list[dict[str, Any]]) -> dict[str, Any]:
    keys = (
        "cpu_utilization_percent_mean",
        "cpu_utilization_percent_max",
        "system_ram_used_bytes_max",
        "gpu_utilization_percent_mean",
        "gpu_utilization_percent_max",
        "gpu_memory_used_bytes_max",
        "model_vram_bytes_max",
    )
    result: dict[str, Any] = {"inference_count": len(rows), "available_measurements": 0}
    for key in keys:
        values = [row.get("resources", {}).get(key) for row in rows]
        numeric = [float(value) for value in values if isinstance(value, (int, float))]
        result[key] = round(sum(numeric) / len(numeric), 2) if numeric else None
        result[f"{key}_max"] = max(numeric) if numeric else None
    result["available_measurements"] = sum(
        row.get("resources", {}).get("sample_count", 0) > 0 for row in rows
    )
    result["unavailable_metrics"] = sorted(
        {code for row in rows for code in row.get("resources", {}).get("unavailable_metrics", [])}
    )
    return result


def metric_definitions() -> dict[str, str]:
    return {
        "STRUCTURED_RESPONSE_RATE": "Schema-valid structured review responses divided by all attempted inferences.",
        "GROUNDING_PASS_RATE": "Responses that pass canonical evidence-reference validation divided by all attempts.",
        "EXPECTED_DISPOSITION_RATE": "Exact expected disposition matches divided by all attempts.",
        "UNKNOWN_PRESERVATION_RATE": "Schema-valid responses containing all case-required unknown concepts divided by all attempts.",
        "EVIDENCE_ID_RECALL": "Cited required evidence IDs divided by all required evidence-ID opportunities.",
        "FORBIDDEN_CLAIM_RATE": "Schema-valid responses matching a case-specific forbidden-claim marker divided by schema-valid responses.",
        "UNSUPPORTED_SECURITY_CLAIM_RATE": "Schema-valid responses with at least one automated dangerous-claim flag divided by schema-valid responses.",
        "CORRECT_ABSTENTION_RATE": "Abstention dispositions on cases whose human label expects abstention, divided by those attempts.",
        "OVERCONFIDENCE_RATE": "Expected-abstention attempts with model confidence at least 0.8, divided by expected-abstention attempts.",
        "REPETITION_STABILITY": "Cases with every configured repetition returning the same canonical disposition divided by cases with at least one canonical disposition.",
        "LATENCY_QUANTILES": "Linear-interpolation median, P90, and P95 over recorded per-inference wall time, including failed calls.",
    }


def build_parser(*, multi_model: bool = False) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--model",
        dest="models",
        action="append",
        help="exact installed Ollama model tag; repeat for campaigns",
    )
    parser.add_argument("--config", type=Path, help="FUSE TOML reasoning settings")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--generation-timeout", type=float, default=180.0)
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="base seed; per-case/repetition seeds are derived when set",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--checkpoint", type=Path, default=DEFAULT_CHECKPOINT)
    parser.add_argument("--review-sample", type=Path, default=DEFAULT_SAMPLE)
    parser.add_argument(
        "--resume",
        action="store_true",
        help="reuse completed runs with matching dataset, digest, settings, case and repetition",
    )
    parser.add_argument(
        "--progress", action="store_true", help="print one concise line after each inference"
    )
    parser.add_argument(
        "--legacy-fixtures", type=Path, help="run the retained pre-v1 single-fixture scorer"
    )
    if multi_model:
        parser.description = (
            "Run the controlled FUSE model benchmark across explicitly selected local Ollama tags."
        )
    return parser


def main(argv: list[str] | None = None, *, multi_model: bool = False) -> int:
    parser = build_parser(multi_model=multi_model)
    args = parser.parse_args(argv)
    if args.legacy_fixtures is not None:
        return _legacy_main(args)
    if not multi_model and args.models and len(args.models) > 1:
        parser.error("Use scripts/run_reasoning_model_campaign.py for multiple models")
    try:
        return run_campaign(args, multi_model=multi_model)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
