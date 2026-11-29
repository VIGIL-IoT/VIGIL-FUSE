"""Explicitly freeze small upstream metadata; reuse the existing opt-in cohort downloader."""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
from urllib.request import urlopen
from urllib.error import HTTPError
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPOSITORIES = [
    ("pallets/flask", "Python", "web application framework"),
    ("psf/requests", "Python", "network library"),
    ("yaml/pyyaml", "Python,C", "parser and native extension"),
    ("DaveGamble/cJSON", "C", "small parser library"),
    ("littlefs-project/littlefs", "C", "embedded filesystem"),
    ("FreeRTOS/FreeRTOS-Kernel", "C", "RTOS kernel"),
    ("cesanta/mongoose", "C", "embedded network service"),
    ("libexpat/libexpat", "C", "security-sensitive XML parser"),
    ("curl/curl", "C", "dependency-rich networking application"),
    ("gorilla/mux", "Go", "service router with workflow and configuration evidence"),
    ("BurntSushi/ripgrep", "Rust", "native CLI with dependency and workflow evidence"),
    ("expressjs/express", "JavaScript", "web framework and workflows"),
    ("fastify/fastify", "JavaScript,TypeScript", "web framework with dependency evidence"),
    ("jenkinsci/docker-commons-plugin", "Java", "container integration with workflow evidence"),
    ("docker/awesome-compose", "Docker", "container-heavy multi-language configuration"),
]
SOURCES: list[dict[str, Any]] = [
    {
        "benchmark": "sard-juliet",
        "version": "Juliet 1.3 / SARD suite 116 C-C++ 1.3.1",
        "source": "https://samate.nist.gov/SARD/",
        "metadata_url": "https://samate.nist.gov/SARD/test-suites?category=SARD+Suites",
        "repository": None,
        "license": "Public domain per NIST Juliet guide; recheck archive terms",
        "evaluation_category": "CONTROLLED_SYNTHETIC",
        "languages": ["C", "C++", "Java"],
        "ground_truth_type": "NIST-designated good/bad synthetic tests",
        "ground_truth_source": "NIST SAMATE Juliet suite records",
        "ground_truth_confidence": "high for suite labels; synthetic semantics only",
        "case_ids": [],
        "limitations": [
            "Suite sizes differ by language and version; the NIST catalog shows 64,099 C/C++ and 28,881 Java cases.",
            "Synthetic control-flow variants do not estimate field prevalence.",
        ],
    },
    {
        "benchmark": "owasp-java",
        "version": "1.2",
        "source": "https://github.com/OWASP-Benchmark/BenchmarkJava",
        "metadata_url": None,
        "repository": "OWASP-Benchmark/BenchmarkJava",
        "license": "GPL-2.0; do not vendor corpus without review",
        "evaluation_category": "CONTROLLED_SYNTHETIC",
        "languages": ["Java"],
        "ground_truth_type": "Official expected-results CSV",
        "ground_truth_source": "OWASP Benchmark expectedresults-1.2.csv",
        "ground_truth_confidence": "high for benchmark's intended cases",
        "case_ids": [],
        "limitations": ["2,740 Java servlet cases; FUSE has no Java semantic taint analyzer."],
    },
    {
        "benchmark": "primevul",
        "version": "v0.1 / paper 2024",
        "source": "https://github.com/DLVulDet/PrimeVul",
        "metadata_url": None,
        "repository": "DLVulDet/PrimeVul",
        "license": "MIT repository; source-code licenses remain with origin projects",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["C", "C++"],
        "ground_truth_type": "Metadata-enhanced function labels and vulnerable/fixed pairs",
        "ground_truth_source": "PrimeVul release and 2024 paper",
        "ground_truth_confidence": "medium; preserve original labels and pair provenance",
        "case_ids": [],
        "limitations": [
            "The 2024 paper reports 235,768 functions; v0.1 has a distinct metadata-filtered population.",
            "Function-level labels do not constitute repository-level recall.",
        ],
    },
    {
        "benchmark": "diversevul",
        "version": "RAID 2023 release",
        "source": "https://github.com/wagner-group/diversevul",
        "metadata_url": None,
        "repository": "wagner-group/diversevul",
        "license": "NOASSERTION; verify before redistribution",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["C", "C++"],
        "ground_truth_type": "Commit-derived function labels",
        "ground_truth_source": "DiverseVul release and RAID 2023 paper",
        "ground_truth_confidence": "low to medium until case-level review",
        "case_ids": [],
        "limitations": [
            "About 330,492 function records in the paper version; fixing commits can change unrelated functions.",
            "The authors report label noise; no automatic ground-truth upgrade.",
        ],
    },
    {
        "benchmark": "big-vul",
        "version": "MSR 2020 release",
        "source": "https://github.com/ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset",
        "metadata_url": None,
        "repository": "ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset",
        "license": "NOASSERTION; do not redistribute data pending terms review",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["C", "C++"],
        "ground_truth_type": "CVE-linked patch-derived function labels",
        "ground_truth_source": "Big-Vul repository and MSR 2020 paper",
        "ground_truth_confidence": "low to medium until patch and function adjudication",
        "case_ids": [],
        "limitations": [
            "The paper reports 188,636 functions; versions and filters differ.",
            "Duplicates, class imbalance, and unrelated functions in fixes require control.",
            "The upstream CSV is very large; no automatic acquisition.",
        ],
    },
    {
        "benchmark": "cvefixes",
        "version": "v1.0.8, Zenodo record 13118970",
        "source": "https://zenodo.org/records/13118970",
        "metadata_url": "https://zenodo.org/records/13118970",
        "repository": "secureIT-project/CVEfixes",
        "license": "MIT collector; verify dataset-record and origin-project terms before acquisition",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["Multi-language"],
        "ground_truth_type": "CVE-to-fix commit/file/function metadata",
        "ground_truth_source": "CVEfixes project and Zenodo data release",
        "ground_truth_confidence": "medium at CVE/fix level; lower at changed-function level",
        "case_ids": [],
        "limitations": [
            "v1.0.8 reports 11,873 CVEs, 12,107 fixing commits and 138,974 functions; original paper release was smaller.",
            "Do not treat every method touched by a patch as vulnerable.",
        ],
    },
    {
        "benchmark": "jitvul",
        "version": "ACL 2025 paper",
        "source": "https://aclanthology.org/2025.acl-long.1490/",
        "metadata_url": "https://aclanthology.org/2025.acl-long.1490/",
        "repository": None,
        "license": "NOASSERTION; verify artifact and project terms before acquisition",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["C", "C++"],
        "ground_truth_type": "Vulnerability-introducing and fixing commit pairs",
        "ground_truth_source": "ACL 2025 JITVul paper and its artifact",
        "ground_truth_confidence": "medium; retain repository and commit context",
        "case_ids": [],
        "limitations": [
            "879 CVEs across 91 vulnerability types, represented by paired target functions.",
            "Function/JIT evaluation is not repository-level vulnerability recall.",
        ],
    },
    {
        "benchmark": "cwe-bench-java",
        "version": "IRIS dataset snapshot",
        "source": "https://github.com/iris-sast/cwe-bench-java",
        "metadata_url": None,
        "repository": "iris-sast/cwe-bench-java",
        "license": "MIT metadata repository; original project licenses remain applicable",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["Java"],
        "ground_truth_type": "Manually vetted CVEs with buggy/fixed commits and source locations",
        "ground_truth_source": "CWE-Bench-Java and Jenkins advisory for CVE-2022-20617",
        "ground_truth_confidence": "high for advisory and fix identity; FUSE coverage unsupported",
        "case_ids": ["jenkins-docker-commons-CVE-2022-20617"],
        "limitations": [
            "120 CVEs across 4 CWEs; benchmark releases/populations must not be mixed.",
            "JDK/build dependence; FUSE has no Java semantic command-injection analyzer.",
        ],
    },
    {
        "benchmark": "cwe-bench-java-extended",
        "version": "v1, 2026-02-19",
        "source": "https://zenodo.org/records/18691625",
        "metadata_url": "https://zenodo.org/records/18691625",
        "repository": None,
        "license": "NOASSERTION; verify dataset archive terms",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["Java"],
        "ground_truth_type": "Manually reviewed repository vulnerabilities",
        "ground_truth_source": "CWE-Bench-Java-Extended dataset record",
        "ground_truth_confidence": "medium; independent review still required",
        "case_ids": [],
        "limitations": [
            "130 vulnerabilities across 12 CWEs and 103 projects; archive is 1.1 GB.",
            "Manual, explicit, checksummed acquisition only; never normal CI.",
        ],
    },
    {
        "benchmark": "arvo",
        "version": "EuroS&P 2026 paper and pinned metadata snapshot required",
        "source": "https://github.com/n132/ARVO",
        "metadata_url": None,
        "repository": "n132/ARVO",
        "license": "NOASSERTION; check metadata, image, harness, and target licenses separately",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["C", "C++"],
        "ground_truth_type": "Historical fuzzing failures with vulnerable/fixed artifacts",
        "ground_truth_source": "ARVO project and separate ARVO-Meta repository",
        "ground_truth_confidence": "medium, subject to image digest and reproduction provenance",
        "case_ids": [],
        "related_sources": ["https://github.com/n132/ARVO-Meta"],
        "limitations": [
            "Image tags are mutable and artifacts can be large; no upstream target execution."
        ],
    },
    {
        "benchmark": "arvo-metadata",
        "version": "repository metadata snapshot",
        "source": "https://github.com/n132/ARVO-Meta",
        "metadata_url": None,
        "repository": "n132/ARVO-Meta",
        "license": "BSD-2-Clause metadata repository; artifact and target terms remain separate",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["C", "C++"],
        "ground_truth_type": "Historical fuzzing failure metadata",
        "ground_truth_source": "ARVO-Meta repository",
        "ground_truth_confidence": "medium, subject to image digest and reproduction provenance",
        "case_ids": [],
        "limitations": ["Metadata does not pin or license every image, harness, or target source."],
    },
    {
        "benchmark": "magma",
        "version": "PAMACS 2020 documented release",
        "source": "https://github.com/HexHive/magma",
        "metadata_url": None,
        "repository": "HexHive/magma",
        "license": "BSD-3-Clause framework; target components retain their own licenses",
        "evaluation_category": "HISTORICAL_REAL_WORLD",
        "languages": ["C", "C++"],
        "ground_truth_type": "Front-ported bugs with reach/trigger instrumentation",
        "ground_truth_source": "Magma project and PAMACS 2020 paper",
        "ground_truth_confidence": "medium; reached/triggered/detected/reproduced differ",
        "case_ids": [],
        "limitations": ["Instrumentation and porting affect behavior; manual target pilot only."],
    },
]


def api(path: str) -> dict:
    result = subprocess.run(["gh", "api", path], check=True, capture_output=True, timeout=30)
    return json.loads(result.stdout)


def freeze_repository(item: tuple[str, str, str]) -> dict:
    name, languages, reason = item
    metadata = api("repos/" + name)
    commit = api("repos/" + name + "/commits/" + metadata["default_branch"])["sha"]
    identifier = name.split("/")[1].lower().replace("_", "-")
    return {
        "id": identifier,
        "name": name,
        "url": "https://github.com/" + name,
        "commit": commit,
        "license": (metadata.get("license") or {}).get("spdx_id", "NOASSERTION"),
        "primary_languages": languages.split(","),
        "project_type": reason,
        "reason_selected": reason,
        "profile": "generic",
        "evaluation_tier": "cohort",
        "evaluation_category": "LIVE_PUBLIC_REPOSITORY",
        "enabled_analyzers": [
            "native bounded source and configuration rules",
            *(["native Python AST rules"] if "Python" in languages else []),
        ],
        "unavailable_analyzers": [
            "CodeQL",
            "Joern",
            "external dependency advisory databases",
            "binary and firmware analysis",
            "runtime and fuzz analyzers",
            *(["general Java semantic taint analysis"] if "Java" in languages else []),
        ],
        "limitations": [
            "Language syntax/configuration signals do not imply semantic vulnerability coverage."
        ],
        "scans": [
            {
                "id": identifier,
                "includes": ["**"],
                "scope": "bounded full checkout, native rules only",
                "target_label": name,
            }
        ],
    }


def freeze_source(item: dict[str, Any], source_date: str) -> dict[str, Any]:
    repo = item["repository"]
    commit = None
    checksums: dict[str, str] = {}
    checksum_unavailable: list[str] = []
    if repo:
        metadata = api("repos/" + repo)
        commit = api("repos/" + repo + "/commits/" + metadata["default_branch"])["sha"]
        contents = api("repos/" + repo + "/contents?ref=" + commit)
        readme = next(row["name"] for row in contents if row["name"].lower() == "readme.md")
        readme_data = api("repos/" + repo + "/contents/" + readme + "?ref=" + commit)
        if readme_data.get("encoding") != "base64" or not isinstance(
            readme_data.get("content"), str
        ):
            raise ValueError(f"Could not checksum the pinned README for {repo}")
        checksums[readme] = hashlib.sha256(base64.b64decode(readme_data["content"])).hexdigest()
        metadata_urls = []
    else:
        metadata_urls = []
    if item["metadata_url"]:
        metadata_urls.append(item["metadata_url"])
    for url in metadata_urls:
        try:
            with urlopen(url, timeout=30) as response:
                data = response.read(2 * 1024 * 1024 + 1)
        except HTTPError as error:
            if error.code not in {403, 429}:
                raise
            checksum_unavailable.append(f"{url}: HTTP {error.code}")
            continue
        if len(data) > 2 * 1024 * 1024:
            raise ValueError("Source metadata budget")
        checksums[url] = hashlib.sha256(data).hexdigest()
    return {
        "benchmark": item["benchmark"],
        "version": item["version"],
        "source": item["source"],
        "source_date": source_date,
        "license": item["license"],
        "evaluation_category": item["evaluation_category"],
        "languages": item["languages"],
        "repository": repo,
        "pinned_commit": commit,
        "case_ids": item["case_ids"],
        "ground_truth": {
            "type": item["ground_truth_type"],
            "source": item["ground_truth_source"],
            "confidence": item["ground_truth_confidence"],
        },
        "checksums": checksums,
        "metadata_checksum_state": "partial" if checksum_unavailable else "verified",
        "checksum_unavailable": checksum_unavailable,
        "related_sources": item.get("related_sources", []),
        "acquisition_state": "single_case_pilot_metadata" if item["case_ids"] else "metadata_only",
        "acquisition": "Explicit manual acquisition only; verify original target licenses and checksums before adapting cases.",
        "limitations": item["limitations"]
        + ["Metadata checksum does not cover an unacquired dataset or target source."]
        + (
            ["Some source pages blocked metadata hashing: " + "; ".join(checksum_unavailable)]
            if checksum_unavailable
            else []
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--freeze", action="store_true", required=True, help="authorize public metadata retrieval"
    )
    parser.add_argument("--sources-only", action="store_true")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "benchmarks/evaluation-program")
    args = parser.parse_args()
    date = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with ThreadPoolExecutor(max_workers=4) as pool:
        cohort = [] if args.sources_only else list(pool.map(freeze_repository, REPOSITORIES))
        sources = list(pool.map(lambda item: freeze_source(item, date), SOURCES))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    documents = []
    if not args.sources_only:
        documents.append(
            (
                "cohort-v1.json",
                {
                    "schema_version": "evaluation_cohort_v1",
                    "cohort": "real-world-v1",
                    "scan_date": date,
                    "evaluation_category": "LIVE_PUBLIC_REPOSITORY",
                    "selection_protocol": {
                        "pinned_before_scan": True,
                        "rule_tuning_during_holdout": False,
                        "interpretation": "Purposive signals cohort, no vulnerability accuracy labels",
                    },
                    "repositories": cohort,
                },
            )
        )
    documents.append(
        (
            "sources-v2.json",
            {"schema_version": "benchmark_sources_v2", "retrieved_at": date, "sources": sources},
        )
    )
    for filename, document in documents:
        target = args.output_dir / filename
        if target.exists():
            raise ValueError("Frozen manifest exists; use a new version/destination")
        target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(
        f"Frozen {len(cohort)} public repositories and {len(sources)} metadata sources; no target executed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
