import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  loadProjectBenchmark,
  projectBenchmarkMetrics,
  validateProjectBenchmarkIndex,
  validateProjectAnalysis,
  validateProjectBenchmark
} from "../../site/benchmarks/fuse/data.js";

const digest = "a".repeat(64);
const revision = "b".repeat(40);
const analysis = {
  schema_version: "fuse_project_benchmark_analysis_v2",
  benchmark_sha256: digest,
  engine: {
    repository_count: 1,
    scope_count: 1,
    total_files: 20,
    total_bytes: 2097152,
    median_scope_files_per_second: 10,
    median_scope_mebibytes_per_second: 1
  },
  controlled_coverage: {
    case_count: 3,
    outcome_counts: [
      { outcome: "abstained", case_count: 1 },
      { outcome: "pass", case_count: 2 }
    ]
  },
  rtl: { selected_files: 2 },
  formal_status: "NOT_MEASURED",
  cross_platform: {
    windows: { tests: "NOT_RUN", wheel_install: "PASS", core_scan: "PASS", doctor: "PASS" },
    linux: { tests: "NOT_TESTED", wheel_install: "NOT_TESTED", core_scan: "NOT_TESTED", doctor: "NOT_TESTED" },
    macos: { tests: "NOT_TESTED", wheel_install: "NOT_TESTED", core_scan: "NOT_TESTED", doctor: "NOT_TESTED" }
  },
  platform_evidence_count: 0,
  release_comparison_status: "NOT_MEASURED"
};

function fixture() {
  return {
    schema_version: "fuse_project_benchmark_v2",
    benchmark: {
      fuse_version: "0.7.0rc1",
      method_version: "1.2.0",
      fuse_sha: revision,
      fuse_source_tree_oid: revision,
      fuse_source_working_tree_dirty: false,
      harness_sha: revision,
      harness_working_tree_dirty: false,
      machine: { operating_system: "Windows", os_release: "test", architecture: "x64", processor: "test", python_version: "3.14" },
      method: { warmups: 1, measured_repetitions: 3 },
      corpus: {
        sha256: digest,
        version: `corpus.json@${digest}`,
        repository_count: 1,
        repositories: [{
          id: "fixture",
          name: "fixture/repo",
          commit: revision,
          purpose: "Loader fixture",
          license_spdx: "MIT",
          license_path: "LICENSE"
        }]
      }
    },
    engine: {
      repository_count: 1,
      files_scanned: 20,
      source_bytes_read: 2097152,
      total_mebibytes: 2,
      aggregate_files_per_second_at_median: 10,
      scopes: [{
        repository_id: "fixture",
        repository_commit: revision,
        files_scanned: 20,
        source_bytes_read: 2097152,
        files_per_second_at_median: 10,
        wall_time_seconds: { median: 2 },
        process_tree_rss_bytes: { status: "MEASURED", maximum: 1048576 }
      }],
      limitations: ["controlled loader fixture"]
    },
    controlled_coverage: {
      case_count: 3,
      supported_cases: 2,
      partial_cases: 1,
      expected_abstentions: 1,
      unsupported_cases: 0,
      expected_signal_matches: 2,
      expected_signal_match_eligible: 2,
      outcome_counts: [
        { outcome: "abstained", case_count: 1 },
        { outcome: "pass", case_count: 2 }
      ],
      source_sha256: digest,
      dataset_sha256: digest,
      cases: [
        { case_id: "signal-a", coverage_status: "SUPPORTED", expected_signal: "finding", observed_signal: "finding", outcome: "pass" },
        { case_id: "signal-b", coverage_status: "SUPPORTED", expected_signal: "no_finding", observed_signal: "no_finding", outcome: "pass" },
        { case_id: "abstain", coverage_status: "PARTIAL", expected_signal: "unknown", observed_signal: "no_finding", outcome: "abstained" }
      ]
    },
    rtl: {
      corpus_sha256: digest,
      selected_files: 2,
      corpora: [{ id: "fixtures" }, { id: "real" }, { id: "bounded" }],
      summary: {
        native: { elapsed_ms: 1, coverage: { full: 2 } },
        antlr: { elapsed_ms: 2, coverage: { full: 1, partial: 1 } }
      }
    },
    capability_coverage: {
      source_artifact: "fixture-support-matrix.json",
      source_sha256: digest,
      schema_version: "fixture-v1",
      capability_count: 1,
      label_counts: [{ label: "basic", capability_count: 1 }],
      capabilities: [{ id: "source.generic", label: "basic", execution_classes: ["NATIVE"] }],
      interpretation: "Declared support matrix labels, not a score."
    },
    formal: { status: "NOT_MEASURED", reason: "No formal tool evidence." },
    startup_overhead: {
      status: "PASS",
      commands: [
        { command: "vigil-fuse --version", status: "PASS", median_seconds: 0.2 },
        { command: "vigil-fuse --help", status: "PASS", median_seconds: 0.3 }
      ]
    },
    active_validation: { status: "NOT_RUN", network_enabled: false, optional_validators_invoked: [], policy_note: "Not exercised." },
    determinism: { status: "PASS", scope_count: 1 },
    report_generation: {
      json: { status: "PASS" }, txt: { status: "PASS" }, sarif: { status: "PASS" }, pdf: { status: "NOT_AVAILABLE" }
    },
    packaging: { status: "PASS", install_matrix: { windows: { wheel_install: "PASS" } } },
    cross_platform: {
      windows: { tests: "NOT_RUN", wheel_install: "PASS", core_scan: "PASS", doctor: "PASS" },
      linux: { tests: "NOT_TESTED", wheel_install: "NOT_TESTED", core_scan: "NOT_TESTED", doctor: "NOT_TESTED" },
      macos: { tests: "NOT_TESTED", wheel_install: "NOT_TESTED", core_scan: "NOT_TESTED", doctor: "NOT_TESTED" }
    },
    platform_evidence: {
      schema_version: "fuse_project_benchmark_platform_evidence_v1",
      source_commit: null,
      source_tree_oid: null,
      workflow_run_url: null,
      checked_at_utc: null,
      checks: []
    },
    release_comparison: { status: "NOT_MEASURED", comparable_scope_count: 0, scopes: [], reason: "No comparable run." },
    analysis_summary: analysis
  };
}

function analysisArtifact() {
  return {
    analysis,
    r: { version: "R 4.6.1", packages: { jsonlite: "2.0.0", ggplot2: "4.0.3", svglite: "2.3.0" } }
  };
}

function indexFixture() {
  return {
    schema_version: "fuse_project_benchmark_index_v1",
    current_snapshot_id: "current-run",
    compatibility_basis: {
      schema_version: "fuse_project_benchmark_v2",
      method_version: "1.2.0",
      corpus_sha256: digest
    },
    snapshots: [
      {
        id: "current-run",
        current: true,
        compatible: true,
        schema_version: "fuse_project_benchmark_v2",
        method_version: "1.2.0",
        corpus_sha256: digest,
        benchmark_path: "current.json",
        analysis_path: "analysis-summary.json",
        markdown_path: "current.md"
      },
      {
        id: "legacy-v1",
        current: false,
        compatible: false,
        compatibility_reason: "Incompatible schema; direct comparison is disabled.",
        schema_version: "fuse_project_benchmark_v1",
        method_version: "1.0.0",
        corpus_sha256: "c".repeat(64),
        benchmark_path: "snapshots/legacy-v1/current.json",
        analysis_path: "snapshots/legacy-v1/analysis-summary.json",
        markdown_path: "snapshots/legacy-v1/current.md"
      },
      {
        id: "prior-compatible",
        current: false,
        compatible: true,
        schema_version: "fuse_project_benchmark_v2",
        method_version: "1.2.0",
        corpus_sha256: digest,
        benchmark_path: "snapshots/prior-compatible/current.json",
        analysis_path: "snapshots/prior-compatible/analysis-summary.json",
        markdown_path: "snapshots/prior-compatible/current.md"
      }
    ]
  };
}

test("validates the canonical artifact and rejects a composite score", () => {
  const report = fixture();
  assert.equal(validateProjectBenchmark(report), report);
  assert.throws(() => validateProjectBenchmark({ ...report, score: 99 }), /composite/);
  assert.throws(() => validateProjectBenchmark({ ...report, schema_version: "unknown" }), /Unsupported/);
  assert.throws(() => validateProjectBenchmark({
    ...report,
    controlled_coverage: { ...report.controlled_coverage, outcome_counts: [{ outcome: "pass", case_count: 1 }] }
  }), /outcome counts/);
});

test("requires the R analysis summary to match canonical Python metrics", () => {
  const report = fixture();
  assert.equal(validateProjectAnalysis(report, analysisArtifact()).analysis, analysis);
  assert.throws(() => validateProjectAnalysis(report, { ...analysisArtifact(), analysis: { ...analysis, formal_status: "MEASURED" } }), /do not match/);
});

test("history index keeps incompatible snapshots visible but non-selectable", () => {
  const index = indexFixture();
  assert.equal(validateProjectBenchmarkIndex(index), index);
  assert.throws(() => validateProjectBenchmarkIndex({
    ...index,
    snapshots: [{ ...index.snapshots[0], benchmark_path: "../outside.json" }, index.snapshots[1]]
  }), /artifact path/);
  assert.throws(() => validateProjectBenchmarkIndex({
    ...index,
    snapshots: [index.snapshots[0], {
      ...index.snapshots[1],
      id: "..",
      benchmark_path: "snapshots/../current.json",
      analysis_path: "snapshots/../analysis-summary.json",
      markdown_path: "snapshots/../current.md"
    }]
  }), /unsafe or duplicated/);
  assert.throws(() => validateProjectBenchmarkIndex({
    ...index,
    snapshots: [{ ...index.snapshots[0], corpus_sha256: "d".repeat(64) }, ...index.snapshots.slice(1)]
  }), /compatibility/);
});

test("hero metrics are computed from recorded scan, corpus, and platform values", () => {
  assert.deepEqual(projectBenchmarkMetrics(fixture()), {
    fuse_version: "0.7.0rc1",
    fuse_sha: revision,
    harness_sha: revision,
    fuse_source_working_tree_dirty: false,
    harness_working_tree_dirty: false,
    repositories: 1,
    files_scanned: 20,
    source_bytes_read: 2097152,
    source_mebibytes: 2,
    median_scope_files_per_second: 10,
    peak_rss_mib: 1,
    startup_version_seconds: 0.2,
    controlled_cases: 3,
    platforms_checked: 1
  });
});

test("fetches and cross-checks a compatible canonical snapshot and rejects incompatible history", async () => {
  const report = fixture();
  const values = new Map([
    ["/data/project-benchmark/index.json", indexFixture()],
    ["/data/project-benchmark/current.json", report],
    ["/data/project-benchmark/analysis-summary.json", analysisArtifact()],
    ["/data/project-benchmark/snapshots/prior-compatible/current.json", report],
    ["/data/project-benchmark/snapshots/prior-compatible/analysis-summary.json", analysisArtifact()]
  ]);
  const fetcher = async (path) => ({ ok: true, json: async () => values.get(path) });
  const result = await loadProjectBenchmark(fetcher);
  assert.equal(result.benchmark, report);
  assert.deepEqual(result.analysis, analysisArtifact());
  assert.equal(result.snapshot.id, "current-run");
  const historical = await loadProjectBenchmark(fetcher, "/data/project-benchmark", "prior-compatible");
  assert.equal(historical.snapshot.id, "prior-compatible");
  await assert.rejects(
    loadProjectBenchmark(fetcher, "/data/project-benchmark", "legacy-v1"),
    /not comparable/
  );
});

test("null RSS values remain not measured and are omitted from numeric chart bars", async () => {
  const dashboard = await readFile(new URL("../../site/benchmarks/fuse/dashboard.js", import.meta.url), "utf8");
  assert.match(dashboard, /value == null \|\| !Number\.isFinite\(Number\(value\)\)[\s\S]{0,80}\? "not measured"/);
  assert.match(dashboard, /maximum == null \? null : scope\.process_tree_rss_bytes\.maximum \/ 1048576/);
  assert.match(dashboard, /item\.raw == null \? "RSS not measured"/);
});

test("benchmark landing page keeps the model review route separate", async () => {
  const landing = await readFile(new URL("../../site/benchmarks/index.html", import.meta.url), "utf8");
  const modelPage = await readFile(new URL("../../site/benchmarks/model/index.html", import.meta.url), "utf8");

  assert.match(landing, /href="\/benchmarks\/fuse\/"/);
  assert.match(landing, /href="\/benchmarks\/model\/"/);
  assert.match(modelPage, /Model Review Benchmark/);
});

test("FUSE dashboard exposes capability coverage, active policy cases, and Python matrix rows", async () => {
  const page = await readFile(new URL("../../site/benchmarks/fuse/index.html", import.meta.url), "utf8");

  assert.match(page, /id="capability-chart"/);
  assert.match(page, /id="capability-table"/);
  assert.match(page, /id="active-validation-policy-table"/);
  assert.match(page, /id="python-platform-table"/);
  assert.match(page, /id="snapshot-select"/);
  assert.match(page, /id="rtl-structure-chart"/);
  assert.match(page, /id="formal-table"/);
  assert.match(page, /id="release-comparison-table"/);
});
