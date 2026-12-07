from __future__ import annotations

import json
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from vigil_fuse.cli import _producer_execution_requests, finalize_producer_routes, main
from vigil_fuse.model import AnalyzerStatus
from vigil_fuse.producer_federation import ProducerRoute, route_profile


class ProducerFederationExecutionTests(unittest.TestCase):
    def test_selected_routes_enable_only_their_existing_adapters(self) -> None:
        routes = (
            ProducerRoute(
                "iac.configuration",
                "trivy",
                "selected",
                "medium",
                execution_mode="docker",
            ),
            ProducerRoute(
                "secret.current-tree",
                "trivy",
                "selected",
                "medium",
                execution_mode="docker",
            ),
            ProducerRoute(
                "dependency.inventory",
                "syft",
                "unavailable",
                "medium",
                reason="Syft is unavailable.",
                execution_mode="docker",
            ),
        )

        requests = _producer_execution_requests(routes)

        self.assertTrue(requests["iac"])
        self.assertTrue(requests["trivy_secrets"])
        self.assertFalse(requests["sbom"])
        self.assertFalse(requests["vulnerabilities"])
        self.assertFalse(requests["ghidra"])
        self.assertFalse(requests["trivy_sca_inventory"])
        self.assertFalse(requests["trivy_sca_advisory"])

    def test_trivy_sca_cache_availability_is_capability_specific(self) -> None:
        unavailable = route_profile(
            "standard",
            target_kind="directory",
            available={"trivy": True, "syft": True, "osv-scanner": True},
            capability_available={
                ("trivy", "dependency.inventory"): False,
                ("trivy", "dependency.advisory"): False,
            },
            execution_mode="docker",
        )
        fallback = {
            route.capability_id: route
            for route in unavailable
            if route.capability_id.startswith("dependency.")
        }
        self.assertEqual(fallback["dependency.inventory"].producer_id, "syft")
        self.assertEqual(fallback["dependency.advisory"].producer_id, "osv-scanner")
        self.assertIn("local database cache", fallback["dependency.inventory"].reason or "")

        available = route_profile(
            "standard",
            target_kind="directory",
            available={"trivy": True, "syft": True, "osv-scanner": True},
            capability_available={
                ("trivy", "dependency.inventory"): True,
                ("trivy", "dependency.advisory"): True,
            },
            execution_mode="docker",
        )
        selected = {
            route.capability_id: route
            for route in available
            if route.capability_id.startswith("dependency.")
        }
        self.assertEqual(selected["dependency.inventory"].producer_id, "trivy")
        self.assertEqual(selected["dependency.advisory"].producer_id, "trivy")

    def test_selected_route_requires_a_normalized_run(self) -> None:
        route = ProducerRoute("source.pattern", "semgrep", "selected", "low", execution_mode="host")

        with self.assertRaisesRegex(ValueError, "Selected producer route has no matching run"):
            finalize_producer_routes((route,), (), plan_only=False)

    def test_execution_state_is_derived_from_run_status(self) -> None:
        route = ProducerRoute("source.pattern", "semgrep", "selected", "low", execution_mode="host")
        run = SimpleNamespace(
            producer_id="semgrep", capability_id="source.pattern", status="partial"
        )

        finalized = finalize_producer_routes((route,), (run,), plan_only=False)

        self.assertEqual(finalized[0].execution_status, "executed")
        self.assertEqual(finalized[0].status, "selected")

    def test_unavailable_fallback_route_with_run_is_promoted_as_fallback(self) -> None:
        route = ProducerRoute(
            "dependency.inventory",
            "syft",
            "unavailable",
            "medium",
            reason="Trivy SCA requires an explicitly supplied local database cache.",
            execution_mode="docker",
        )
        run = SimpleNamespace(
            producer_id="syft", capability_id="dependency.inventory", status="completed"
        )

        finalized = finalize_producer_routes((route,), (run,), plan_only=False)

        self.assertEqual(finalized[0].status, "selected")
        self.assertTrue(finalized[0].fallback)

    def test_unavailable_route_promotion_preserves_preflight_reason(self) -> None:
        route = ProducerRoute(
            "dependency.inventory",
            "syft",
            "unavailable",
            "medium",
            reason="Trivy SCA requires an explicitly supplied local database cache.",
            execution_mode="docker",
        )
        run = SimpleNamespace(
            producer_id="syft", capability_id="dependency.inventory", status="completed"
        )

        finalized = finalize_producer_routes((route,), (run,), plan_only=False)

        self.assertIn("local database cache", finalized[0].reason or "")

    def test_standard_profile_executes_selected_offline_trivy_routes(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            output = root / "reports"
            image = "registry.example/trivy@sha256:" + "a" * 64
            stdout = StringIO()
            stderr = StringIO()

            with (
                patch(
                    "vigil_fuse.cli._optional_analyzer_available",
                    side_effect=lambda name, _sandbox, *, target=None: name == "trivy",
                ),
                patch("vigil_fuse.cli.analyzer_sandbox_context", return_value=nullcontext()),
                patch(
                    "vigil_fuse.cli.run_trivy_config",
                    return_value=SimpleNamespace(
                        status=AnalyzerStatus("trivy-config", "completed", version="test"),
                        findings=(),
                        artifacts=(),
                    ),
                ) as config_run,
                patch(
                    "vigil_fuse.cli.run_trivy_secrets",
                    return_value=SimpleNamespace(
                        status=AnalyzerStatus("trivy-secrets", "completed", version="test"),
                        findings=(),
                        artifacts=(),
                    ),
                ) as secrets_run,
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                main(
                    [
                        "scan",
                        str(root),
                        "--producer-profile",
                        "standard",
                        "--analyzer-sandbox",
                        "docker",
                        "--sandbox-image",
                        f"trivy={image}",
                        "--no-network",
                        "--output-dir",
                        str(output),
                        "--format",
                        "json",
                    ]
                )

            report = json.loads((output / "findings.json").read_text(encoding="utf-8"))
            federation = report["producer_federation"]
            self.assertFalse(federation["plan_only"])
            states = {
                route["capability"]: route["execution_status"] for route in federation["routes"]
            }
            self.assertEqual(states["iac.configuration"], "executed")
            self.assertEqual(states["secret.current-tree"], "executed")
            self.assertEqual(len(federation["runs"]), 2)
            config_run.assert_called_once()
            secrets_run.assert_called_once()

    def test_profile_executes_trivy_sca_as_separate_capability_runs(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.mkdir()
            (target / "package-lock.json").write_text("{}", encoding="utf-8")
            cache = root / "trivy-cache"
            cache.mkdir()
            output = root / "reports"
            image = "registry.example/trivy@sha256:" + "a" * 64
            stdout = StringIO()
            stderr = StringIO()
            sca_result = SimpleNamespace(
                status=AnalyzerStatus("trivy-sca-inventory", "completed", version="test"),
                capability_statuses=(
                    AnalyzerStatus("trivy-sca-advisory", "partial", version="test"),
                ),
                findings=(),
                artifacts=(),
                software_components=(),
                component_inventory_complete=True,
            )

            with (
                patch(
                    "vigil_fuse.cli._optional_analyzer_available",
                    side_effect=lambda name, _sandbox, *, target=None: name == "trivy",
                ),
                patch("vigil_fuse.cli.analyzer_sandbox_context", return_value=nullcontext()),
                patch(
                    "vigil_fuse.cli.run_trivy_config",
                    return_value=SimpleNamespace(
                        status=AnalyzerStatus("trivy-config", "completed", version="test"),
                        findings=(),
                        artifacts=(),
                    ),
                ),
                patch(
                    "vigil_fuse.cli.run_trivy_secrets",
                    return_value=SimpleNamespace(
                        status=AnalyzerStatus("trivy-secrets", "completed", version="test"),
                        findings=(),
                        artifacts=(),
                    ),
                ),
                patch("vigil_fuse.cli.run_trivy_sca", return_value=sca_result) as sca_run,
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                main(
                    [
                        "scan",
                        str(target),
                        "--producer-profile",
                        "standard",
                        "--analyzer-sandbox",
                        "docker",
                        "--sandbox-image",
                        f"trivy={image}",
                        "--trivy-cache-dir",
                        str(cache),
                        "--no-network",
                        "--output-dir",
                        str(output),
                        "--format",
                        "json",
                    ]
                )

            report = json.loads((output / "findings.json").read_text(encoding="utf-8"))
            federation = report["producer_federation"]
            route_states = {
                route["capability"]: route["execution_status"] for route in federation["routes"]
            }
            run_capabilities = {run["capability"] for run in federation["runs"]}
            self.assertEqual(route_states["dependency.inventory"], "executed")
            self.assertEqual(route_states["dependency.advisory"], "executed")
            self.assertIn("dependency.inventory", run_capabilities)
            self.assertIn("dependency.advisory", run_capabilities)
            self.assertEqual(
                len(
                    [
                        run
                        for run in federation["runs"]
                        if run["producer_id"] == "trivy"
                        and run["capability"].startswith("dependency.")
                    ]
                ),
                2,
            )
            self.assertEqual(sca_run.call_args.kwargs["cache_dir"], cache)
            self.assertTrue(sca_run.call_args.kwargs["include_inventory"])
            self.assertTrue(sca_run.call_args.kwargs["include_advisories"])


if __name__ == "__main__":
    unittest.main()
