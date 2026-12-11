"""Bounded, non-executing Docker readiness probes for ``doctor``."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Mapping
from typing import TypedDict
from urllib.parse import urlsplit

from .analyzer_runtime import AnalyzerOutputLimitError, run_bounded_host_tool
from .setup.manager import ToolCheck
from .text_safety import safe_report_text

DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS = 3
DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES = 4096
_IMAGE_ID_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
_DOCKER_VERSION_PATTERN = re.compile(r"^\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?$")


class DockerImageReadiness(TypedDict):
    analyzer: str
    reference: str
    status: str
    local_image_id: str | None
    detail: str


class DockerReadiness(TypedDict):
    cli: dict[str, str | None]
    context: dict[str, str | None]
    daemon: dict[str, str | None]
    images: list[DockerImageReadiness]
    live_validation: str
    summary_status: str


def _run_probe(arguments: list[str]) -> tuple[str, str | None, str]:
    try:
        result = run_bounded_host_tool(
            arguments,
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT", None, "The local Docker readiness probe exceeded 3 seconds."
    except AnalyzerOutputLimitError:
        return "OUTPUT_LIMIT", None, "The local Docker readiness probe exceeded its output bound."
    except OSError:
        return "UNAVAILABLE", None, "The local Docker readiness probe could not run."

    output = safe_report_text(result.stdout, limit=128)
    if result.returncode != 0:
        return (
            "UNREACHABLE",
            None,
            "Docker returned a non-zero status for the local readiness probe.",
        )
    if not output:
        return "UNVERIFIED", None, "Docker returned no usable readiness value."
    return "REACHABLE", output, "The bounded Docker CLI probe completed successfully."


def _is_local_docker_endpoint(endpoint: str | None) -> bool:
    if endpoint is None:
        return False
    try:
        parsed = urlsplit(endpoint.strip())
    except ValueError:
        return False
    if parsed.netloc:
        return False
    if parsed.scheme == "unix":
        return bool(parsed.path.startswith("/"))
    if parsed.scheme == "npipe":
        return parsed.path.startswith("//./pipe/")
    return False


def inspect_docker_readiness(
    check: ToolCheck | None, images: Mapping[str, str] | None = None
) -> DockerReadiness:
    """Report Docker CLI, daemon, and optional image readiness without starting containers."""
    executable = check.executable if check is not None else None
    cli_status = "PRESENT" if executable else "NOT_FOUND"
    cli_version_status = (
        "COMPATIBLE"
        if check is not None and check.status == "AVAILABLE"
        else "INCOMPATIBLE"
        if check is not None and check.status == "WRONG_VERSION"
        else "UNCONFIRMED"
        if executable
        else "NOT_APPLICABLE"
    )
    result: DockerReadiness = {
        "cli": {
            "status": cli_status,
            "version_status": cli_version_status,
            "version": check.version if check is not None else None,
            "executable": executable,
            "check_status": check.status if check is not None else None,
        },
        "context": {
            "status": "NOT_CHECKED",
            "name": None,
            "detail": "Docker CLI is not available; the current context was not inspected."
            if not executable
            else "",
        },
        "daemon": {
            "status": "NOT_PROBED",
            "version": None,
            "detail": "Docker CLI is not available; daemon readiness was not probed."
            if not executable
            else "",
        },
        "images": [],
        "live_validation": "NOT_RUN",
        "summary_status": "BLOCKED",
    }
    if executable is None:
        for analyzer, reference in (images or {}).items():
            result["images"].append(
                {
                    "analyzer": analyzer,
                    "reference": reference,
                    "status": "NOT_CHECKED",
                    "local_image_id": None,
                    "detail": "Docker CLI is not available; no image was checked or pulled.",
                }
            )
        result["summary_status"] = "BLOCKED"
        return result

    context_status, context_name, context_detail = _run_probe([executable, "context", "show"])
    if (
        context_status != "REACHABLE"
        or context_name is None
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", context_name) is None
    ):
        result["context"] = {
            "status": "UNVERIFIED",
            "name": None,
            "detail": "Docker's current context could not be identified safely.",
        }
        result["daemon"] = {
            "status": "NOT_PROBED",
            "version": None,
            "detail": "The Docker context was not verified; no daemon was contacted.",
        }
        for analyzer, reference in (images or {}).items():
            result["images"].append(
                {
                    "analyzer": analyzer,
                    "reference": reference,
                    "status": "NOT_CHECKED",
                    "local_image_id": None,
                    "detail": "Docker context was not verified; no image was checked or pulled.",
                }
            )
        return result

    context_name = context_name.strip()
    endpoint_status, endpoint, endpoint_detail = _run_probe(
        [
            executable,
            "--context",
            context_name,
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
            context_name,
        ]
    )
    if endpoint_status != "REACHABLE" or endpoint is None:
        result["context"] = {
            "status": "UNVERIFIED",
            "name": context_name,
            "detail": "Docker's current context endpoint could not be verified locally.",
        }
        result["daemon"] = {
            "status": "NOT_PROBED",
            "version": None,
            "detail": endpoint_detail,
        }
        for analyzer, reference in (images or {}).items():
            result["images"].append(
                {
                    "analyzer": analyzer,
                    "reference": reference,
                    "status": "NOT_CHECKED",
                    "local_image_id": None,
                    "detail": "Docker context endpoint was not verified; no image was checked or pulled.",
                }
            )
        return result
    if not _is_local_docker_endpoint(endpoint):
        result["context"] = {
            "status": "REMOTE_SKIPPED",
            "name": context_name,
            "detail": "The current Docker context is not a local socket; doctor did not connect to it.",
        }
        result["daemon"] = {
            "status": "NOT_PROBED",
            "version": None,
            "detail": "Remote Docker contexts are not probed by doctor.",
        }
        for analyzer, reference in (images or {}).items():
            result["images"].append(
                {
                    "analyzer": analyzer,
                    "reference": reference,
                    "status": "NOT_CHECKED",
                    "local_image_id": None,
                    "detail": "The current Docker context is not local; no image was checked or pulled.",
                }
            )
        result["summary_status"] = "BLOCKED"
        return result

    result["context"] = {
        "status": "LOCAL",
        "name": context_name,
        "detail": "The selected Docker context uses a local Unix socket or Windows named pipe.",
    }

    daemon_status, daemon_version, daemon_detail = _run_probe(
        [executable, "--context", context_name, "info", "--format", "{{.ServerVersion}}"]
    )
    if daemon_status == "REACHABLE":
        daemon_detail = "The local Docker daemon answered a bounded readiness probe."
    if daemon_status == "REACHABLE" and (
        daemon_version is None or _DOCKER_VERSION_PATTERN.fullmatch(daemon_version) is None
    ):
        daemon_status = "UNVERIFIED"
        daemon_version = None
        daemon_detail = "Docker did not return a recognized daemon version."
    result["daemon"] = {
        "status": daemon_status,
        "version": daemon_version,
        "detail": daemon_detail,
    }

    for analyzer, reference in (images or {}).items():
        if daemon_status != "REACHABLE":
            status = "NOT_CHECKED"
            local_image_id = None
            detail = "Docker daemon is not reachable; no image was checked or pulled."
        else:
            image_status, image_id, image_detail = _run_probe(
                [
                    executable,
                    "--context",
                    context_name,
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}}",
                    reference,
                ]
            )
            if image_status == "REACHABLE" and image_id and _IMAGE_ID_PATTERN.fullmatch(image_id):
                status = "AVAILABLE"
                local_image_id = image_id
                detail = "The digest-pinned image is available in the local Docker image store."
            elif image_status == "UNREACHABLE":
                status = "NOT_PRESENT"
                local_image_id = None
                detail = "The image is not available locally; doctor did not pull it."
            elif image_status == "REACHABLE":
                status = "UNVERIFIED"
                local_image_id = None
                detail = "Docker did not return a valid local image ID."
            else:
                status = image_status
                local_image_id = None
                detail = image_detail
        result["images"].append(
            {
                "analyzer": analyzer,
                "reference": reference,
                "status": status,
                "local_image_id": local_image_id,
                "detail": detail,
            }
        )
    if cli_version_status == "INCOMPATIBLE" or daemon_status != "REACHABLE":
        result["summary_status"] = "BLOCKED"
    elif cli_version_status != "COMPATIBLE":
        result["summary_status"] = "DAEMON_REACHABLE_VERSION_UNCONFIRMED"
    elif not result["images"]:
        result["summary_status"] = "DAEMON_REACHABLE_IMAGE_UNCHECKED"
    elif all(image["status"] == "AVAILABLE" for image in result["images"]):
        result["summary_status"] = "LOCAL_IMAGES_AVAILABLE"
    elif any(image["status"] == "NOT_PRESENT" for image in result["images"]):
        result["summary_status"] = "LOCAL_IMAGE_MISSING"
    else:
        result["summary_status"] = "IMAGE_CHECK_INCOMPLETE"
    return result
