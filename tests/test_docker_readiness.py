from __future__ import annotations

import subprocess
from unittest.mock import call, patch

from vigil_fuse.cli import main
from vigil_fuse.docker_readiness import (
    DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
    DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
    inspect_docker_readiness,
)
from vigil_fuse.setup.manager import ToolCheck


def _docker_check() -> ToolCheck:
    return ToolCheck(
        id="docker",
        display_name="Docker",
        category="OPTIONAL_HEAVY",
        status="AVAILABLE",
        version="28.5.1",
        executable="C:/Program Files/Docker/docker.exe",
    )


def test_doctor_separates_cli_from_unreachable_daemon_and_image() -> None:
    responses = (
        subprocess.CompletedProcess([], 0, stdout="desktop-linux\n", stderr=""),
        subprocess.CompletedProcess(
            [], 0, stdout="npipe:////./pipe/dockerDesktopLinuxEngine\n", stderr=""
        ),
        subprocess.TimeoutExpired("docker info", 3),
    )
    with patch(
        "vigil_fuse.docker_readiness.run_bounded_host_tool",
        side_effect=responses,
    ) as run:
        readiness = inspect_docker_readiness(
            _docker_check(), {"trivy": "ghcr.io/a/trivy@sha256:" + "a" * 64}
        )

    assert readiness["cli"]["status"] == "PRESENT"
    assert readiness["cli"]["version"] == "28.5.1"
    assert readiness["context"]["status"] == "LOCAL"
    assert readiness["context"]["name"] == "desktop-linux"
    assert readiness["daemon"]["status"] == "TIMEOUT"
    assert readiness["images"][0]["status"] == "NOT_CHECKED"
    assert readiness["live_validation"] == "NOT_RUN"
    assert readiness["summary_status"] == "BLOCKED"
    assert run.call_args_list == [
        call(
            ["C:/Program Files/Docker/docker.exe", "context", "show"],
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        ),
        call(
            [
                "C:/Program Files/Docker/docker.exe",
                "--context",
                "desktop-linux",
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
                "desktop-linux",
            ],
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        ),
        call(
            [
                "C:/Program Files/Docker/docker.exe",
                "--context",
                "desktop-linux",
                "info",
                "--format",
                "{{.ServerVersion}}",
            ],
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        ),
    ]


def test_doctor_checks_local_image_without_starting_or_pulling_containers() -> None:
    image_reference = "ghcr.io/a/trivy@sha256:" + "a" * 64
    image_id = "sha256:" + "b" * 64
    responses = (
        subprocess.CompletedProcess([], 0, stdout="desktop-linux\n", stderr=""),
        subprocess.CompletedProcess(
            [], 0, stdout="npipe:////./pipe/dockerDesktopLinuxEngine\n", stderr=""
        ),
        subprocess.CompletedProcess([], 0, stdout="28.5.1\n", stderr=""),
        subprocess.CompletedProcess([], 0, stdout=image_id + "\n", stderr=""),
    )
    with patch("vigil_fuse.docker_readiness.run_bounded_host_tool", side_effect=responses) as run:
        readiness = inspect_docker_readiness(_docker_check(), {"trivy": image_reference})

    assert readiness["daemon"]["status"] == "REACHABLE"
    assert readiness["daemon"]["version"] == "28.5.1"
    assert readiness["images"] == [
        {
            "analyzer": "trivy",
            "reference": image_reference,
            "status": "AVAILABLE",
            "local_image_id": image_id,
            "detail": "The digest-pinned image is available in the local Docker image store.",
        }
    ]
    assert readiness["live_validation"] == "NOT_RUN"
    assert readiness["summary_status"] == "LOCAL_IMAGES_AVAILABLE"
    assert run.call_args_list == [
        call(
            ["C:/Program Files/Docker/docker.exe", "context", "show"],
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        ),
        call(
            [
                "C:/Program Files/Docker/docker.exe",
                "--context",
                "desktop-linux",
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
                "desktop-linux",
            ],
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        ),
        call(
            [
                "C:/Program Files/Docker/docker.exe",
                "--context",
                "desktop-linux",
                "info",
                "--format",
                "{{.ServerVersion}}",
            ],
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        ),
        call(
            [
                "C:/Program Files/Docker/docker.exe",
                "--context",
                "desktop-linux",
                "image",
                "inspect",
                "--format",
                "{{.Id}}",
                image_reference,
            ],
            timeout=DOCKER_DOCTOR_PROBE_TIMEOUT_SECONDS,
            output_limit_bytes=DOCKER_DOCTOR_OUTPUT_LIMIT_BYTES,
        ),
    ]
    assert all(
        "run" not in command.args[0] and "pull" not in command.args[0]
        for command in run.call_args_list
    )


def test_doctor_does_not_mark_image_available_without_valid_local_image_id() -> None:
    responses = (
        subprocess.CompletedProcess([], 0, stdout="default\n", stderr=""),
        subprocess.CompletedProcess([], 0, stdout="unix:///var/run/docker.sock\n", stderr=""),
        subprocess.CompletedProcess([], 0, stdout="28.5.1\n", stderr=""),
        subprocess.CompletedProcess([], 0, stdout="not-an-image-id\n", stderr=""),
    )
    with patch("vigil_fuse.docker_readiness.run_bounded_host_tool", side_effect=responses):
        readiness = inspect_docker_readiness(
            _docker_check(), {"trivy": "ghcr.io/a/trivy@sha256:" + "a" * 64}
        )

    assert readiness["images"][0]["status"] == "UNVERIFIED"
    assert readiness["images"][0]["local_image_id"] is None
    assert readiness["summary_status"] == "IMAGE_CHECK_INCOMPLETE"


def test_doctor_requires_recognized_docker_server_version() -> None:
    responses = (
        subprocess.CompletedProcess([], 0, stdout="default\n", stderr=""),
        subprocess.CompletedProcess([], 0, stdout="unix:///var/run/docker.sock\n", stderr=""),
        subprocess.CompletedProcess([], 0, stdout="daemon ready", stderr=""),
    )
    with patch(
        "vigil_fuse.docker_readiness.run_bounded_host_tool",
        side_effect=responses,
    ):
        readiness = inspect_docker_readiness(_docker_check())

    assert readiness["daemon"]["status"] == "UNVERIFIED"
    assert readiness["daemon"]["version"] is None
    assert readiness["summary_status"] == "BLOCKED"


def test_doctor_skips_remote_docker_context_without_connecting() -> None:
    responses = (
        subprocess.CompletedProcess([], 0, stdout="production\n", stderr=""),
        subprocess.CompletedProcess([], 0, stdout="ssh://operator@example.invalid\n", stderr=""),
    )
    with patch("vigil_fuse.docker_readiness.run_bounded_host_tool", side_effect=responses) as run:
        readiness = inspect_docker_readiness(
            _docker_check(), {"trivy": "ghcr.io/a/trivy@sha256:" + "a" * 64}
        )

    assert readiness["context"]["status"] == "REMOTE_SKIPPED"
    assert readiness["daemon"]["status"] == "NOT_PROBED"
    assert readiness["images"][0]["status"] == "NOT_CHECKED"
    assert readiness["summary_status"] == "BLOCKED"
    assert [command.args[0][1:] for command in run.call_args_list] == [
        ["context", "show"],
        [
            "--context",
            "production",
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
            "production",
        ],
    ]
    assert all(
        "info" not in command.args[0] and "image" not in command.args[0]
        for command in run.call_args_list
    )


def test_doctor_never_checks_images_when_cli_is_missing() -> None:
    readiness = inspect_docker_readiness(None, {"trivy": "ghcr.io/a/trivy@sha256:" + "a" * 64})

    assert readiness["cli"]["status"] == "NOT_FOUND"
    assert readiness["context"]["status"] == "NOT_CHECKED"
    assert readiness["daemon"]["status"] == "NOT_PROBED"
    assert readiness["images"][0]["status"] == "NOT_CHECKED"
    assert readiness["live_validation"] == "NOT_RUN"
    assert readiness["summary_status"] == "BLOCKED"


def test_doctor_forwards_digest_pinned_image_for_local_readiness_check() -> None:
    image_reference = "ghcr.io/a/trivy@sha256:" + "a" * 64
    with patch("vigil_fuse.cli._doctor", return_value=0) as doctor:
        assert main(["doctor", "--sandbox-image", f"trivy={image_reference}"]) == 0

    assert doctor.call_args.kwargs["sandbox_images"] == {"trivy": image_reference}
