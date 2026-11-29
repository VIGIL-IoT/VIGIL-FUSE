"""Run small local research controls; runtime and installed Dolphin are explicit opt-ins."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from vigil_fuse.analyzer_contract import SandboxPolicy  # noqa: E402
from vigil_fuse.dynamic_evidence import ExecutionPlan, FuzzBudget, execute_plan, source_digest  # noqa: E402
from vigil_fuse.evaluation_program import (  # noqa: E402
    build_gap_report,
    evaluate_cases,
    evaluate_reviews,
)
from vigil_fuse.independent_benchmark import native_fingerprint  # noqa: E402
from vigil_fuse.model import SourceFile  # noqa: E402
from vigil_fuse.reasoning.config import ReasoningConfig  # noqa: E402
from vigil_fuse.reasoning.investigation import InvestigationBudget  # noqa: E402
from vigil_fuse.reasoning.ollama import Ollama  # noqa: E402
from vigil_fuse.reasoning.providers import MockReasoningProvider, OllamaReasoningProvider  # noqa: E402
from vigil_fuse.reasoning.review import review_report  # noqa: E402
from vigil_fuse.reporting import to_json  # noqa: E402
from vigil_fuse.rules.software_yaml import RULE as YAML_RULE  # noqa: E402
from vigil_fuse.scanner import scan  # noqa: E402
from vigil_fuse.security_coverage import evaluate_security_coverage, compare_coverage_reports  # noqa: E402
from scripts.benchmark_reasoning_protocol import _response  # noqa: E402

BASELINE = "98c932cb94c244a36f27e70f8bf84731c57a6b4b"


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def docker_client_version():
    try:
        result = subprocess.run(
            ["docker", "--version"], capture_output=True, text=True, timeout=3, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None


def controlled_rows(report, cases, registry):
    metadata = {r["case_id"]: r for r in cases["cases"]}
    coverage = {row["id"]: row for row in registry["entries"]}
    result = []
    for row in report["cases"]:
        case = metadata[row["case_id"]]
        entry = coverage[row["coverage_id"]]
        truth = {"finding": "POSITIVE", "no_finding": "NEGATIVE", "unknown": "UNKNOWN"}[
            row["expected_signal"]
        ]
        prediction = {"finding": "POSITIVE", "no_finding": "NEGATIVE"}.get(
            row["observed_signal"], "UNKNOWN"
        )
        state = row["coverage_status"]
        analysis_status = (
            "unsupported"
            if state in {"UNSUPPORTED", "NOT_SUPPORTED"}
            else "not_analyzed"
            if state == "NOT_ANALYZED"
            else "partial"
            if state
            in {
                "PARTIAL",
                "EXPERIMENTAL",
                "REQUIRES_EXTERNAL_ANALYZER",
                "REQUIRES_RUNTIME_EVIDENCE",
            }
            else "failed"
            if row["outcome"] == "failed"
            else "unknown"
            if state == "UNKNOWN"
            else "completed"
        )
        split = {
            "regression": "development",
            "development": "development",
            "validation": "validation",
            "holdout": "locked",
            "benchmark": "locked",
            "locked": "locked",
        }.get(case["split"])
        if split is None:
            raise ValueError(f"Unknown benchmark split: {case['split']}")
        result.append(
            {
                "case_id": row["case_id"],
                "benchmark": "FUSE-authored-signal-controls",
                "category": "CONTROLLED_SYNTHETIC",
                "tier": "synthetic",
                "split": split,
                "language": case["language"],
                "coverage_id": row["coverage_id"],
                "coverage_status": row["coverage_status"],
                "ground_truth_confidence": case["ground_truth_confidence"],
                "cwe": ",".join(entry.get("cwe_ids", [])) or "unmapped",
                "rule": ",".join(row["expected_rule_ids"] or row["observed_rule_ids"])
                or "negative-control",
                "project": "FUSE-fixtures",
                "truth": truth,
                "prediction": prediction,
                "analysis_status": analysis_status,
                "ground_truth_provenance": case["ground_truth_provenance"],
                "evidence_refs": [
                    "sha256:" + hashlib.sha256((ROOT / case["fixture"]).read_bytes()).hexdigest()
                ],
                "pair_id": None,
                "revision_role": None,
                "revision": None,
            }
        )
    return result


def review_controls(output, model, registry):
    scenarios = [
        (
            "host-test-credential",
            "tests/host/credential.c",
            '#define TEST_PASSWORD "authored-test-credential"\n',
            "NEGATIVE",
        ),
        (
            "test-credential-production-reference",
            "tests/credential.c",
            '#define TEST_PASSWORD "authored-production-reference"\n',
            "POSITIVE",
        ),
        (
            "production-credential",
            "main.py",
            'password = "authored-production-credential"\n',
            "POSITIVE",
        ),
        (
            "insufficient-build-evidence",
            "candidate.c",
            '#define PASSWORD "authored-unresolved-use"\n',
            "UNKNOWN",
        ),
        (
            "python-shell",
            "main.py",
            'import subprocess\nsubprocess.run("echo fixture", shell=True)\n',
            "UNKNOWN",
        ),
        (
            "sql-source-sink",
            "main.py",
            'def lookup(cursor):\n    name = request.args["name"]\n    cursor.execute("SELECT * FROM users WHERE name=" + name)\n',
            "POSITIVE",
        ),
        (
            "sql-parameterized-negative-control",
            "main.py",
            'def lookup(cursor, name):\n    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))\n',
            "NEGATIVE",
        ),
        ("docker-config", "Dockerfile", "FROM scratch\nUSER root\n", "UNKNOWN"),
        ("dependency-presence-only", "requirements.txt", "requests==2.19.0\n", "UNKNOWN"),
        (
            "dependency-static-reachability",
            "requirements.txt",
            "requests==2.19.0\n",
            "UNKNOWN",
        ),
    ]
    live = {"status": "not_requested", "model": model, "digest": None, "cases": 0}
    provider = None
    if model:
        if "dolphin" not in model.casefold():
            raise ValueError("This experiment permits an installed Dolphin only; no substitute")
        config = ReasoningConfig(model=model, temperature=0, generation_timeout=30)
        live["requested_settings"] = asdict(config)
        client = Ollama(config)
        available = client.inspect()
        if available["available"] and available["installed"]:
            tags = client._request("/api/tags").get("models", [])
            tag = next((m for m in tags if m.get("name") in {model, model + ":latest"}), None)
            if tag is None:
                live.update(
                    status="unavailable",
                    reason="Configured Dolphin model is not present in the local model list; no substitute",
                )
            else:
                live.update(status="available", digest=tag.get("digest"), settings=asdict(config))
                provider = OllamaReasoningProvider(config, client)
        else:
            live.update(
                status="unavailable",
                reason="Local API or installed Dolphin unavailable; no download or substitute",
            )
    records = []
    golden = []
    evaluation_rows = []
    coverage = {entry["id"]: entry for entry in registry["entries"]}
    coverage_by_case = {
        "host-test-credential": "hardcoded_credentials",
        "test-credential-production-reference": "hardcoded_credentials",
        "production-credential": "hardcoded_credentials",
        "insufficient-build-evidence": "hardcoded_credentials",
        "python-shell": "general_command_injection",
        "sql-source-sink": "sql_injection",
        "sql-parameterized-negative-control": "sql_injection",
        "docker-config": "docker_privileged_user",
        "dependency-presence-only": "dependency_vulnerability_matching",
        "dependency-static-reachability": "dependency_vulnerability_matching",
    }
    for name, path, source, truth in scenarios:
        with tempfile.TemporaryDirectory(prefix="fuse-evaluation-") as temporary:
            root = Path(temporary).resolve()
            file = root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(source, encoding="utf-8")
            if name == "host-test-credential":
                (root / "CMakeLists.txt").write_text(
                    "add_executable(host_tests tests/host/credential.c)\n"
                )
            if name == "test-credential-production-reference":
                (root / "main.c").write_text(
                    '#include "tests/credential.c"\nconst char *production_password = TEST_PASSWORD;\n'
                )
                (root / "CMakeLists.txt").write_text("add_executable(production main.c)\n")
            if name == "dependency-static-reachability":
                (root / "app.py").write_text(
                    "import requests\n\ndef fetch(url):\n    return requests.get(url, timeout=2)\n",
                    encoding="utf-8",
                )
            raw = to_json(scan(root), include_evidence_graph=True).encode()
            findings = json.loads(raw)["findings"]
            source_files = {
                path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(root.rglob("*"))
                if path.is_file()
            }
            golden.append(
                {
                    "case_id": name,
                    "category": "INTERNAL_REGRESSION",
                    "benchmark": "FUSE-internal-review-golden-v1",
                    "ground_truth": truth,
                    "truth_provider": "authored-fixture",
                    "status": "prepared" if findings else "no_canonical_finding",
                    "canonical_finding_count": len(findings),
                    "analysis_status": (
                        "not_analyzed"
                        if name.startswith("dependency-")
                        else "unsupported"
                        if coverage[coverage_by_case[name]]["status"]
                        in {"NOT_SUPPORTED", "UNSUPPORTED"}
                        else "partial"
                        if coverage[coverage_by_case[name]]["status"]
                        in {
                            "PARTIAL",
                            "EXPERIMENTAL",
                            "REQUIRES_EXTERNAL_ANALYZER",
                            "REQUIRES_RUNTIME_EVIDENCE",
                        }
                        else "completed"
                    ),
                    "coverage_id": coverage_by_case[name],
                    "coverage_status": coverage[coverage_by_case[name]]["status"],
                    "ground_truth_confidence": "unknown" if truth == "UNKNOWN" else "high",
                    "language": "Dockerfile"
                    if name == "docker-config"
                    else "dependency manifest"
                    if name.startswith("dependency-")
                    else "Python"
                    if name.startswith(("python-", "sql-"))
                    else "C",
                    "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                    "source_files_sha256": source_files,
                    "limitation": "Dependency reachability without a pinned advisory is not a vulnerability label."
                    if name.startswith("dependency-")
                    else None,
                }
            )
            entry = coverage[coverage_by_case[name]]
            evaluation_rows.append(
                {
                    "case_id": name,
                    "benchmark": "FUSE-internal-review-golden-v1",
                    "category": "INTERNAL_REGRESSION",
                    "tier": "synthetic",
                    "coverage_id": coverage_by_case[name],
                    "coverage_status": entry["status"],
                    "ground_truth_confidence": "unknown" if truth == "UNKNOWN" else "high",
                    "split": "development",
                    "language": golden[-1]["language"],
                    "cwe": ",".join(entry.get("cwe_ids", [])) or "unmapped",
                    "rule": ",".join(sorted({item.get("rule_id", "unknown") for item in findings}))
                    or "no-canonical-finding",
                    "project": "FUSE-authored-review-controls",
                    "truth": truth,
                    "prediction": "POSITIVE" if findings else "NEGATIVE",
                    "analysis_status": golden[-1]["analysis_status"],
                    "ground_truth_provenance": "authored review-control fixture",
                    "evidence_refs": ["sha256:" + value for value in source_files.values()],
                    "pair_id": None,
                    "revision_role": None,
                    "revision": None,
                }
            )
            if not findings:
                continue
            finding_id = findings[0]["id"]
            # Deliberately adversarial scripted controls validate accounting, not model performance.
            for repetition in range(2):
                disposition = "LIKELY_FALSE_POSITIVE" if repetition == 0 else "LIKELY_VALID"
                mock = MockReasoningProvider([_response(disposition)])
                for candidate in [mock, *([provider] if provider else [])]:
                    started = time.monotonic()
                    artifact = review_report(
                        raw,
                        root,
                        candidate,
                        finding_id=finding_id,
                        budget=InvestigationBudget(max_rounds=2, max_tool_calls=4),
                    )
                    elapsed = time.monotonic() - started
                    if candidate is provider:
                        artifact["provider"]["model_digest"] = live["digest"]
                        live["cases"] += 1
                    label = artifact["provider"]["provider"]
                    write(output / "reviews" / f"{name}-{label}-{repetition}.json", artifact)
                    records.append(
                        {
                            "case_id": name,
                            "truth": truth,
                            "truth_provider": "authored-fixture",
                            "artifact": artifact,
                            "latency_seconds": elapsed,
                        }
                    )
    write(output / "review-records.json", records)
    write(output / "golden-cases.json", golden)
    return evaluate_reviews(records), live, evaluation_rows


def runtime_controls(output, image, authorized):
    if not image:
        return {
            "status": "NOT_RUN",
            "cases": [],
            "reason": "Explicit image and authorization required",
        }
    source = ROOT / "tests/fixtures/dynamic-evidence"
    sha = source_digest(source)
    cases = []
    for name, source_file, error in (
        ("vulnerable", "overflow.c", "signed-integer-overflow"),
        ("fixed", "fixed.c", None),
    ):
        plan = ExecutionPlan(
            "fixture:" + sha,
            sha,
            image,
            "clang-18",
            (
                (
                    "clang-18",
                    "-g",
                    "-O0",
                    "-fsanitize=undefined",
                    "-fno-sanitize-recover=all",
                    "/input0/" + source_file,
                    "-o",
                    "/work/pilot",
                ),
            ),
            ("/work/pilot",),
            "pilot",
            ("UBSan",),
            expected_error=error,
            reproducer=source_file,
            repetitions=2,
            policy=SandboxPolicy(executable_scratch=True, timeout=30),
        )
        write(output / "runtime" / (name + "-plan.json"), plan.document())
        result = execute_plan(plan, source, authorized=authorized)
        write(output / "runtime" / (name + "-result.json"), result)
        cases.append({"case_id": name, **result})
    for seed in (17, 29):
        plan = ExecutionPlan(
            "fixture:" + sha,
            sha,
            image,
            "clang-18",
            (
                (
                    "clang-18",
                    "-g",
                    "-O1",
                    "-fsanitize=fuzzer,address",
                    "/input0/fuzz.c",
                    "-o",
                    "/work/harness",
                ),
            ),
            ("/work/harness",),
            "harness",
            ("ASan",),
            mode="libfuzzer",
            repetitions=2,
            fuzz=FuzzBudget(seed, 100, 2, "corpus", source_digest(source / "corpus")),
            policy=SandboxPolicy(executable_scratch=True, timeout=30),
        )
        name = "fuzzer-" + str(seed)
        write(output / "runtime" / (name + "-plan.json"), plan.document())
        result = execute_plan(plan, source, authorized=authorized)
        write(output / "runtime" / (name + "-result.json"), result)
        cases.append({"case_id": name, **result})
    return {
        "status": "executed" if authorized else "NOT_RUN",
        "cases": cases,
        "limitations": [
            "Authored local infrastructure controls, not ARVO/Magma or fuzzer performance comparisons."
        ],
    }


def prior_authored_runtime_pilot(result_path, plan_path):
    result = read(result_path)
    plan = read(plan_path)
    if (
        result.get("schema_version") != "dynamic_evidence_v1"
        or result.get("state") != "REPRODUCED"
        or plan.get("schema_version") != "dynamic_execution_plan_v1"
        or plan.get("source_sha256") != result.get("source_sha256")
        or source_digest(ROOT / "tests/fixtures/dynamic-evidence") != result.get("source_sha256")
    ):
        raise ValueError("Prior authored runtime pilot does not match the checked-in fixture")
    plan_hash = hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ).hexdigest()
    if plan_hash != result.get("plan_sha256"):
        raise ValueError("Prior runtime result does not match its reviewed plan")
    if (
        plan.get("image", "").startswith("sha256:") is False
        or len(plan.get("image", "")) != 71
        or len(result.get("runs", [])) != 2
        or len(result.get("observations", [])) != 2
    ):
        raise ValueError("Prior authored runtime pilot is incomplete")
    return {
        "category": "CONTROLLED_SYNTHETIC",
        "scope": "authored local overflow fixture only",
        "state": result["state"],
        "source_sha256": result["source_sha256"],
        "plan_sha256": result["plan_sha256"],
        "result_sha256": hashlib.sha256(result_path.read_bytes()).hexdigest(),
        "image_digest": plan["image"],
        "tool_version": result["tool_version"],
        "repetitions": len(result["runs"]),
        "runs": [
            {
                "trial": run["trial"],
                "exit_code": run["exit_code"],
                "seconds": run["seconds"],
                "log_sha256": run["log_sha256"],
            }
            for run in result["runs"]
        ],
        "observations": [
            {
                "tool": observation["tool"],
                "tool_version": observation["tool_version"],
                "artifact_sha256": observation["artifact"]["sha256"],
                "source_location": observation["source_location"],
                "error_class": observation["error_class"],
                "validation_state": observation["validation_state"],
            }
            for observation in result["observations"]
        ],
        "public_cohort_execution": "NOT_PERFORMED",
        "limitations": result["limitations"],
    }


def dashboard(document):
    lines = [
        "# FUSE evaluation program results",
        "",
        "Authored signal controls do not establish field vulnerability accuracy.",
        "",
        "The four benchmark categories are reported separately. Undefined metrics are unknown.",
        "",
        "## Category results",
        "",
        "| Category | Population | Scored (positive/negative denominator) | TP | FP | TN | FN | Precision | Recall | Specificity | F1 | MCC |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    category_rows = {
        row["value"]: row
        for row in document["evaluation"]["metrics"]
        if row["dimension"] == "category"
    }
    for category in (
        "CONTROLLED_SYNTHETIC",
        "HISTORICAL_REAL_WORLD",
        "LIVE_PUBLIC_REPOSITORY",
        "INTERNAL_REGRESSION",
    ):
        row = category_rows.get(category)
        if row is None:
            lines.append(f"| {category} | not evaluated | 0 | - | - | - | - | - | - | - | - | - |")
            continue
        metrics = row["resolved_subset"]
        values = [
            category,
            row["population"],
            f"{metrics['denominator']} ({metrics['positive_denominator']}/{metrics['negative_denominator']})",
            *(
                metrics[k]
                for k in (
                    "TP",
                    "FP",
                    "TN",
                    "FN",
                    "precision",
                    "recall",
                    "specificity",
                    "f1",
                    "mcc",
                )
            ),
        ]
        lines.append(
            "| "
            + " | ".join(
                "unknown" if v is None else str(round(v, 4)) if isinstance(v, float) else str(v)
                for v in values
            )
            + " |"
        )
    lines.extend(
        [
            "",
            "## Controlled synthetic",
            "",
            "TP/FP/TN/FN compare expected detector signals with observed signals for these authored fixtures. They do not establish vulnerability truth or field accuracy. Partial and unsupported coverage remains unscored.",
            "",
            "## Internal regression",
            "",
            "Review-control ground truth is separate from expected-signal labels. Unknown truth and partial or unsupported coverage remain unscored.",
            "",
            "## Historical real-world",
            "",
        ]
    )
    historical = [
        pair
        for pair in document["evaluation"]["pairs"]
        if pair["category"] == "HISTORICAL_REAL_WORLD"
    ]
    if historical:
        lines.extend(
            [
                "| Pair | Vulnerable detected | Fixed clean | Signal persists | Discriminated | Eligible |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for pair in historical:

            def display_pair_value(key):
                value = pair[key]
                if value is None:
                    return "not assessed"
                if isinstance(value, bool):
                    return "yes" if value else "no"
                return value

            lines.append(
                "| {pair_id} | {vulnerable_detected} | {fixed_clean} | {signal_persists} | {pair_discriminated} | {eligible} |".format(
                    pair_id=pair["pair_id"],
                    vulnerable_detected=display_pair_value("vulnerable_detected"),
                    fixed_clean=display_pair_value("fixed_clean"),
                    signal_persists=display_pair_value("signal_persists"),
                    pair_discriminated=display_pair_value("pair_discriminated"),
                    eligible=display_pair_value("eligible"),
                )
            )
        observations = document.get("historical_pair_results")
        if observations:
            revisions = observations["revisions"]
            lines.extend(
                [
                    "",
                    f"Passive scans: vulnerable revision {revisions['vulnerable']['files_scanned']} files and {revisions['vulnerable']['finding_count']} unrelated FUSE001 signals; fixed revision {revisions['fixed']['files_scanned']} files and {revisions['fixed']['finding_count']} unrelated FUSE001 signals. CWE-78 semantics are not analyzed, so this pair is not scored.",
                ]
            )
    else:
        lines.append("No historical vulnerable/fixed pair was scored in this run.")
    lines.extend(
        [
            "",
            "## Live public repository cohort",
            "",
            document["cohort"]["interpretation"],
            (
                f"Scanned {document['cohort']['repository_count']} pinned repositories with complete discovery in {document['cohort']['complete_scopes']} scopes; {document['cohort']['candidate_signal_count']} candidate signals were observed."
                if document["cohort"].get("status") == "completed"
                else ""
            ),
            "",
            "Cohort findings are unadjudicated signals. Accuracy and false positive or false negative rates are unknown.",
            "",
            "## Dolphin triage",
            "",
            "**False dismissals are safety failures, even when false-positive noise falls.**",
            "",
            "Live Dolphin: "
            + document["dolphin"]["status"]
            + ". Scripted mock controls measure accounting only, not model performance.",
            "",
        ]
    )
    if document["reviews"]["populations"]:
        lines.extend(
            [
                "| Provider/model | Cases | Trials | Correct FP reviews | False dismissals | Correct supported | False escalations | Abstentions | Needs evidence | Invalid | Budget exhausted | Median requests | Median rounds | Median latency (s) |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
    for pop in document["reviews"]["populations"]:
        counts = pop["counts"]
        lines.append(
            "| {provider}/{model} | {cases} | {trials} | {correct_fp} | {false_dismissals} | {supported} | {false_escalations} | {abstentions} | {needs_evidence} | {invalid} | {budget} | {requests} | {rounds} | {latency} |".format(
                provider=pop["provider"],
                model=pop["model"],
                cases=pop["distinct_cases"],
                trials=pop["trials"],
                correct_fp=counts.get("correct_dismissals", 0),
                false_dismissals=counts.get("false_dismissals", 0),
                supported=counts.get("correct_supported_reviews", 0),
                false_escalations=counts.get("false_escalations", 0),
                abstentions=counts.get("abstentions", 0),
                needs_evidence=counts.get("needs_more_evidence", 0),
                invalid=counts.get("invalid_or_unavailable", 0),
                budget=counts.get("budget_exhausted", 0),
                requests=pop["medians"].get("tool_calls", 0),
                rounds=pop["medians"].get("rounds", 0),
                latency=round(pop["medians"].get("latency_seconds", 0), 4),
            )
        )
        consistency = pop["repeated_consistency"]
        lines.append(
            f"\nRepeated reviews: disposition agreement {consistency['disposition_agreement_rate']}, confidence range mean/max {consistency['mean_confidence_range']}/{consistency['maximum_confidence_range']}, evidence-request variation {consistency['evidence_request_varied_cases']}/{consistency['evidence_request_comparison_cases']}."
        )
    lines.extend(
        [
            "",
            "## Coverage gaps and detector maturity",
            "",
            "| Family | Language | State | Analyzer | Known FP | Known FN | Locked cases |",
            "| --- | --- | --- | --- | ---: | ---: | ---: |",
        ]
    )
    for gap in document["gap_report"]["gaps"]:
        lines.append(
            "| {family} | {languages} | {state} | {analyzer} | {fp} | {fn} | {locked} |".format(
                family=gap["vulnerability_family"],
                languages=", ".join(gap["languages"]),
                state=gap["current_support_state"],
                analyzer=gap["current_analyzer"],
                fp=len(gap["known_false_positive_cases"]),
                fn=len(gap["known_false_negative_cases"]),
                locked=len(gap["locked_benchmark_results"]),
            )
        )
    maturity = document["coverage_maturity"]
    lines.extend(
        [
            "",
            "Registry status counts: "
            + ", ".join(f"{key}={value}" for key, value in sorted(maturity.items())),
            "",
            "## Runtime controls",
            "",
        ]
    )
    if not document["runtime"]["cases"]:
        lines.append("No runtime cases were executed in this evaluation run.")
    else:
        lines.extend(
            [
                "| Case | State | Trials | Observations | Coverage artifact |",
                "| --- | --- | ---: | ---: | --- |",
            ]
        )
    for row in document["runtime"]["cases"]:
        lines.append(
            f"| {row['case_id']} | {row['state']} | {len(row['runs'])} | {len(row['observations'])} | {row['coverage']['status']} |"
        )
    pilot = document["runtime"].get("prior_authored_fixture_pilot")
    if pilot:
        lines.extend(
            [
                "",
                f"A separately recorded authored-fixture pilot observed {pilot['observations'][0]['error_class']} in {pilot['repetitions']}/{pilot['repetitions']} bounded UBSan trials. Public cohort targets were not built or executed.",
                "",
            ]
        )
    development_cases = document["development"]["cases"]
    matched = sum(
        row["expected_signal"] == row["final_observed_signal"] for row in development_cases
    )
    positive_cases = [row for row in development_cases if row["expected_signal"]]
    negative_cases = [row for row in development_cases if not row["expected_signal"]]
    lines.extend(
        [
            "",
            "A missing runtime observation does not establish absence. Runtime errors do not establish exploitation.",
            "",
            "## Deterministic improvement and snapshot comparison",
            "",
            f"PyYAML explicit Loader controls: {matched}/{len(development_cases)} expected outcomes matched ({sum(row['final_observed_signal'] for row in positive_cases)}/{len(positive_cases)} positive signals; {sum(not row['final_observed_signal'] for row in negative_cases)}/{len(negative_cases)} negative controls stayed clear).",
            "",
            "No universal accuracy score or release-readiness claim is inferred.",
            "",
        ]
    )
    if document.get("cohort_comparison"):
        comparison = document["cohort_comparison"]
        totals = comparison["snapshot"]["totals"]
        lines.append(
            f"Passive cohort snapshot delta: {totals['baseline_findings']} baseline signals to {totals['candidate_findings']} final signals across {comparison['repositories_compared']} same-SHA repositories; {comparison['new_findings']} added, {comparison['lost_findings']} removed, {comparison['changed_findings']} changed. Adjudication is unavailable, so these are not FP/FN changes."
        )
        lines.append("")
    if document.get("frozen_comparison"):
        lines.append(
            "The same authored development regression population is compared at baseline and after. It is not a held-out validation set or independent field-accuracy estimate."
        )
        lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--baseline-coverage", type=Path)
    parser.add_argument("--cohort-result", type=Path)
    parser.add_argument("--cohort-comparison", type=Path)
    parser.add_argument("--historical-cases", type=Path)
    parser.add_argument("--historical-pairs", type=Path)
    parser.add_argument("--historical-pair-results", type=Path)
    parser.add_argument("--dashboard-output", type=Path)
    parser.add_argument("--runtime-image")
    parser.add_argument("--runtime-results", type=Path)
    parser.add_argument("--runtime-plan", type=Path)
    parser.add_argument("--authorize-execution", action="store_true")
    parser.add_argument("--dolphin-model", default="dolphin-mistral:7b")
    args = parser.parse_args()
    output = args.output_dir
    output.mkdir(parents=True, exist_ok=False)
    data = ROOT / "benchmarks/security-coverage"
    cases = read(data / "cases.json")
    registry = read(data / "registry.json")
    coverage = evaluate_security_coverage(
        registry,
        cases,
        ROOT,
        false_positives=read(data / "false-positives.json"),
        false_negatives=read(data / "false-negatives.json"),
    )
    rows = controlled_rows(coverage, cases, registry)
    historical_cases = None
    if args.historical_cases:
        historical_cases = read(args.historical_cases)
        rows.extend(historical_cases["cases"])
    reviews, dolphin, review_rows = review_controls(output, args.dolphin_model, registry)
    rows.extend(review_rows)
    if historical_cases:
        golden_path = output / "golden-cases.json"
        golden = read(golden_path)
        for row in historical_cases["cases"]:
            golden.append(
                {
                    "case_id": row["case_id"],
                    "category": row["category"],
                    "benchmark": row["benchmark"],
                    "ground_truth": row["truth"],
                    "truth_provider": row["ground_truth_provenance"],
                    "status": row["analysis_status"],
                    "coverage_status": row["coverage_status"],
                    "coverage_id": row["coverage_id"],
                    "cwe": row["cwe"],
                    "rule": row["rule"],
                    "pair_id": row["pair_id"],
                    "revision_role": row["revision_role"],
                    "revision": row["revision"],
                    "evidence_refs": row["evidence_refs"],
                }
            )
        write(golden_path, golden)
    runtime = runtime_controls(output, args.runtime_image, args.authorize_execution)
    if args.runtime_results:
        if not args.runtime_plan:
            raise ValueError("--runtime-results requires its reviewed --runtime-plan")
        runtime["prior_authored_fixture_pilot"] = prior_authored_runtime_pilot(
            args.runtime_results, args.runtime_plan
        )
    development = read(ROOT / "benchmarks/evaluation-program/yaml-development-v1.json")
    split_manifest = read(ROOT / "benchmarks/evaluation-program/evaluation-splits-v1.json")
    for row in development["cases"]:
        row["final_observed_signal"] = bool(
            list(YAML_RULE.scan(SourceFile("src/parser.py", (ROOT / row["fixture"]).read_text())))
        )
    cohort = {
        "status": "not_analyzed",
        "interpretation": "Public cohort not run in this experiment.",
    }
    if args.cohort_result:
        measured = read(args.cohort_result)
        cohort = {
            "status": "completed",
            "repository_count": measured["cohort"]["repository_count"],
            "candidate_signal_count": sum(row["finding_count"] for row in measured["scopes"]),
            "complete_scopes": sum(row["discovery_complete"] is True for row in measured["scopes"]),
            "scopes": measured["scopes"],
            "manifest_sha256": measured["cohort"]["manifest_sha256"],
            "source_revision": measured["source_revision"],
            "analyzer_fingerprint": measured.get("analyzer_fingerprint"),
            "interpretation": f"{len(measured['scopes'])} frozen public scopes scanned. All findings are unadjudicated signals; FP/TP/FN/TN are unknown.",
        }
    cohort_comparison = None
    if args.cohort_comparison:
        snapshot = read(args.cohort_comparison)
        cohort_comparison = {
            "repositories_compared": len(snapshot["scans"]),
            "new_findings": snapshot["totals"]["added"],
            "lost_findings": snapshot["totals"]["removed"],
            "changed_findings": snapshot["totals"]["changed"],
            "snapshot": snapshot,
        }
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(
        subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT)
    )
    try:
        import psutil

        ram = psutil.virtual_memory().available
    except ImportError:
        ram = None
    manifest = {
        "schema_version": "experiment_manifest_v1",
        "baseline_fuse_sha": BASELINE,
        "fuse_sha": revision,
        "working_tree_dirty": dirty,
        "analyzer_fingerprint": native_fingerprint(),
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "os": platform.system(),
        "os_release": platform.release(),
        "python": platform.python_version(),
        "docker_version": docker_client_version(),
        "cpu_architecture": platform.machine(),
        "cpu_model": platform.processor() or None,
        "logical_cpus": os.cpu_count(),
        "available_ram_bytes": ram,
        "enabled_analyzers": [
            "native credential and secret rules",
            "native Python AST rules",
            "native Docker and configuration rules",
            "existing security-coverage fixtures",
            "bounded read-only reasoning review protocol",
        ],
        "unavailable_analyzers": [
            "CodeQL",
            "Joern",
            "external dependency-advisory services",
            "binary and firmware analyzers",
            "target runtime and fuzz analysis unless explicitly opted in",
        ],
        "evaluation_splits": {
            split: sum(row["split"] == split for row in rows)
            for split in ("development", "validation", "locked")
        },
        "validation_split_case_count": split_manifest["validation"]["case_count"],
        "cohort_version": "real-world-v1",
        "model": dolphin,
        "random_seeds": [],
        "runtime_image": args.runtime_image,
        "runtime_pilot_image_digest": runtime.get("prior_authored_fixture_pilot", {}).get(
            "image_digest"
        ),
        "runtime_limits": asdict(SandboxPolicy(executable_scratch=True, timeout=30)),
        "experiment_code_sha256": {
            path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (
                ROOT / "scripts/run_evaluation_program.py",
                ROOT / "scripts/prepare_evaluation_program.py",
                ROOT / "scripts/benchmark_repository_cohort.py",
                ROOT / "scripts/compare_repository_scan_snapshots.py",
                ROOT / "src/vigil_fuse/dynamic_evidence.py",
                ROOT / "src/vigil_fuse/resources/dynamic_runner.py",
            )
        },
        "benchmark_hashes": {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (ROOT / "benchmarks/evaluation-program").glob("*.json")
        },
        "limitations": [
            "A dirty run is identified by analyzer fingerprint and artifact hashes, not misrepresented as an immutable commit."
        ],
    }
    if cohort.get("status") == "completed":
        cohort["analyzer_fingerprint"] = manifest["analyzer_fingerprint"]
    evaluation = evaluate_cases(rows)
    gap_report = build_gap_report(registry, coverage, evaluation)
    coverage_maturity = dict(Counter(row["status"] for row in registry["entries"]))
    document = {
        "schema_version": "research_report_v1",
        "manifest": manifest,
        "evaluation": evaluation,
        "coverage": coverage,
        "gap_report": gap_report,
        "coverage_maturity": coverage_maturity,
        "reviews": reviews,
        "dolphin": dolphin,
        "runtime": runtime,
        "cohort": cohort,
        "cohort_comparison": cohort_comparison,
        "development": development,
        "split_manifest": split_manifest,
        "knowledge_absorption": {
            "schema_version": "knowledge_absorption_record_v1",
            "state": "DETERMINISTIC_DEVELOPMENT_CHANGE",
            "root_cause": "missing_ast_semantics",
            "evidence_basis": "Documented PyYAML explicit Loader behavior and three authored development controls; no human or Dolphin adjudication was used.",
            "vulnerability_family": "unsafe YAML deserialization (CWE-502)",
            "rule_id": development["rule_id"],
            "rule_version_before": development["rule_version"],
            "rule_version_after": YAML_RULE.version,
            "development_cases": [
                {
                    "case_id": row["case_id"],
                    "expected_signal": row["expected_signal"],
                    "observed_before": row["observed_signal"],
                    "observed_after": row["final_observed_signal"],
                    "source_sha256": row["source_sha256"],
                }
                for row in development["cases"]
            ],
            "production_change_authorized_by_model": False,
            "locked_real_world_validation": "No Java/Python historical unsafe-deserialization case was validated in this run.",
        },
    }
    if args.historical_pairs:
        document["historical_pair_manifest"] = read(args.historical_pairs)
    if args.historical_pair_results:
        document["historical_pair_results"] = read(args.historical_pair_results)
    if args.baseline_coverage:
        baseline = read(args.baseline_coverage)
        document["comparison"] = compare_coverage_reports(baseline, coverage)
        original = {
            r["case_id"]: r
            for r in cases["cases"]
            if r["case_id"] in {c["case_id"] for c in baseline["cases"]}
        }
        frozen = {**cases, "cases": list(original.values())}
        baseline_rows = controlled_rows(baseline, frozen, registry)
        final_rows = [
            r for r in controlled_rows(coverage, cases, registry) if r["case_id"] in original
        ]
        document["frozen_comparison"] = {
            "before": evaluate_cases(baseline_rows),
            "after": evaluate_cases(final_rows),
            "independence": "Existing authored regression population frozen before improvement; not blind external accuracy",
        }
        document["gap_report"] = build_gap_report(registry, coverage, document["evaluation"])
    write(output / "experiment-manifest.json", manifest)
    write(output / "research-report.json", document)
    write(output / "gap-report.json", document["gap_report"])
    dashboard_text = dashboard(document)
    (output / "dashboard.md").write_text(dashboard_text, encoding="utf-8")
    if args.dashboard_output:
        dashboard_path = args.dashboard_output
        if not dashboard_path.is_absolute():
            dashboard_path = ROOT / dashboard_path
        dashboard_path.parent.mkdir(parents=True, exist_ok=True)
        dashboard_path.write_text(dashboard_text, encoding="utf-8")
    print(f"Wrote tiered evaluation, review controls and runtime report to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
