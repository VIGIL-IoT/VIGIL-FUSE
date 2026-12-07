from __future__ import annotations

import unittest

from vigil_fuse.model import AnalysisArtifact, AnalyzerStatus
from vigil_fuse.producer_federation import producer_runs_from_analyzers


class SyftProducerArtifactTests(unittest.TestCase):
    def test_syft_run_references_emitted_cyclonedx_artifact(self) -> None:
        artifact = AnalysisArtifact(
            "components.cdx.json",
            "application/vnd.cyclonedx+json",
            "a" * 64,
        )

        runs = producer_runs_from_analyzers(
            analyzers=(AnalyzerStatus("syft", "completed", version="1.55.0"),),
            findings=(),
            artifacts=(artifact,),
            input_identity="directory:sha256:" + "b" * 64,
            input_sha256="b" * 64,
            execution_modes={"syft": "docker"},
        )

        self.assertEqual(len(runs), 1)
        self.assertEqual(
            [item.to_dict() for item in runs[0].artifacts],
            [
                {
                    "identity": "components.cdx.json",
                    "media_type": "application/vnd.cyclonedx+json",
                    "sha256": "a" * 64,
                }
            ],
        )
