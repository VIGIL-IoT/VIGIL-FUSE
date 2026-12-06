from __future__ import annotations

import json
from pathlib import Path

import pytest

from vigil_fuse.crypto_expansion import (
    _resolve_tls_addresses,
    classify_algorithm,
    normalize_oqs_report,
    scan_source_tree,
    to_cbom,
    to_sarif,
)


def test_classification_separates_standardized_pqc_from_classical_public_key() -> None:
    assert classify_algorithm("RSA-3072")["quantum_assessment"] == ("quantum_vulnerable_public_key")
    assert classify_algorithm("X25519")["quantum_assessment"] == ("quantum_vulnerable_public_key")
    hybrid = classify_algorithm("X25519MLKEM768")
    assert hybrid["algorithm_family"] == "hybrid-kem"
    assert hybrid["quantum_assessment"] == "hybrid_classical_and_post_quantum"
    assert classify_algorithm("ML-KEM-768")["quantum_assessment"] == ("post_quantum_standardized")
    assert classify_algorithm("ML-DSA-65")["algorithm_family"] == "ml-dsa"
    assert classify_algorithm("SLH-DSA-SHA2-128s")["canonical_name"] == "SLH-DSA-SHA2-128S"
    assert classify_algorithm("AES-128")["canonical_name"] == "AES-128"
    mlkem = classify_algorithm("ML-KEM-768")
    assert mlkem["parameter_set_status"] == "recognized"
    assert mlkem["nist_quantum_security_category"] == "3"
    assert classify_algorithm("ML-KEM-65")["parameter_set_status"] == "unrecognized"
    assert classify_algorithm("ML-KEM-777")["parameter_set_status"] == "unrecognized"
    assert classify_algorithm("Kyber-768")["quantum_assessment"] == ("pre_standard_pqc_variant")
    assert classify_algorithm("made-up-cipher")["quantum_assessment"] == "unknown"


def test_scan_reports_algorithm_presence_without_returning_source_text(tmp_path: Path) -> None:
    source = tmp_path / "src" / "keys.py"
    source.parent.mkdir()
    source.write_text(
        'SIGNING_KEY = "top-secret-value"\nALGORITHM = "RSA-3072"\n', encoding="utf-8"
    )
    report = scan_source_tree(tmp_path)

    assert report["scope"]["complete"] is True
    observations = report["observations"]
    rsa = next(item for item in observations if item["name"].startswith("RSA"))
    assert rsa["sources"][0]["path"] == "src/keys.py"
    assert rsa["sources"][0]["line"] == 2
    assert "top-secret-value" not in json.dumps(report)


def test_scan_skips_symlink_directories_and_marks_caps(tmp_path: Path) -> None:
    for index in range(2):
        (tmp_path / f"file-{index}.py").write_text(f"RSA_{index} = True\n", encoding="utf-8")

    report = scan_source_tree(tmp_path, max_files=1)

    assert report["scope"]["complete"] is False
    assert "max_files" in report["scope"]["limits_reached"]


def test_static_findings_keep_source_out_of_evidence_and_emit_sarif(tmp_path: Path) -> None:
    source = tmp_path / "tls.py"
    source.write_text(
        "-----BEGIN PRIVATE KEY-----\nprivate-key-body\n"
        "context = ssl.create_default_context()\n"
        "context.check_hostname = False\n"
        'cipher = "AES/ECB"\n',
        encoding="utf-8",
    )

    report = scan_source_tree(tmp_path)
    result_text = json.dumps(report)
    assert "private-key-body" not in result_text
    assert "FUSE-CRYPTO-PRIVATE-KEY-IN-SOURCE" in result_text
    assert "FUSE-CRYPTO-TLS-VERIFY-DISABLED" in result_text
    assert "FUSE-CRYPTO-ECB-MODE" in result_text
    assert all(item["validation_status"] == "not-validated" for item in report["findings"])

    sarif = to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert {item["ruleId"] for item in sarif["runs"][0]["results"]} == {
        "FUSE-CRYPTO-PRIVATE-KEY-IN-SOURCE",
        "FUSE-CRYPTO-TLS-VERIFY-DISABLED",
        "FUSE-CRYPTO-ECB-MODE",
    }

    scanner_source = (
        Path(__file__).resolve().parents[1] / "src" / "vigil_fuse" / "crypto_expansion.py"
    )
    self_report = scan_source_tree(scanner_source)
    assert not any(item["rule_id"] == "FUSE-CRYPTO-ECB-MODE" for item in self_report["findings"])


def test_cbom_uses_cyclonedx_17_cryptographic_assets() -> None:
    report = {
        "schema_version": "1.0",
        "policy_version": "test-policy",
        "observations": [
            {
                "id": "sha256:test",
                "asset_type": "algorithm",
                "name": "ML-KEM-768",
                "algorithm_family": "ml-kem",
                "primitive": "kem",
                "quantum_assessment": "post_quantum_standardized",
                "source": {"engine": "fixture", "path": "src/kem.c", "line": 7},
            }
        ],
    }

    bom = to_cbom(report)

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.7"
    component = bom["components"][0]
    assert component["type"] == "cryptographic-asset"
    assert component["cryptoProperties"]["assetType"] == "algorithm"
    assert component["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"


def test_oqs_normalization_validates_relative_locations_and_deduplicates(tmp_path: Path) -> None:
    upstream = {
        "target": str(tmp_path),
        "findings": [
            {
                "ruleId": "OQS-ALG-RSA",
                "fingerprint": "abc123",
                "file": "src/auth.py",
                "line": 12,
                "algorithm": "RSA-2048",
                "quantumRisk": "vulnerable",
                "severity": "high",
            },
            {
                "ruleId": "OQS-ALG-RSA",
                "fingerprint": "def456",
                "file": "src/auth.py",
                "line": 12,
                "algorithm": "RSA-2048",
                "quantumRisk": "vulnerable",
                "severity": "high",
            },
        ],
    }

    normalized = normalize_oqs_report(upstream, tmp_path)

    assert len(normalized) == 1
    assert normalized[0]["algorithm_family"] == "rsa"
    assert {source["engine"] for source in normalized[0]["sources"]} == {"oqs-scanner"}


def test_oqs_normalization_rejects_path_escape(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="outside the selected directory"):
        normalize_oqs_report(
            {"findings": [{"file": "../outside.py", "line": 1, "algorithm": "RSA"}]},
            tmp_path,
        )


def test_tls_probe_requires_opt_in_for_loopback_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "vigil_fuse.crypto_expansion.socket.getaddrinfo",
        lambda *args, **kwargs: [(2, 1, 6, "", ("127.0.0.1", 443))],
    )

    with pytest.raises(ValueError, match="--allow-private-network"):
        _resolve_tls_addresses("localhost", 443, allow_private_network=False)

    assert _resolve_tls_addresses("localhost", 443, allow_private_network=True) == [
        (2, "127.0.0.1")
    ]


def test_tls_probe_rejects_url_syntax_before_resolution() -> None:
    with pytest.raises(ValueError, match="without a URL"):
        _resolve_tls_addresses("https://example.com", 443, allow_private_network=False)
