import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  loadProjectBenchmark,
  projectBenchmarkMetrics,
  validateProjectAnalysis,
  validateProjectBenchmark
} from "../../site/benchmarks/fuse/data.js";

const digest = "a".repeat(64);
const revision = "b".repeat(40);
const analysis = {
  schema_version: "fuse_project_benchmark_analysis_v1",
  benchmark_sha256: digest,
  engine: { repository_count: 1, scope_count: 1, total_files: 20, total_bytes: 2097152 },
  controlled_coverage: { case_count: 3 },
  rtl: { selected_files: 2 },
  formal_status: "NOT_MEASURED",
  release_comparison_status: "NOT_MEASURED"
};

function fixture() {
  return {
    schema_version: "fuse_project_benchmark_v1",
    benchmark: {
      fuse_version: "0.7.0rc1",
      fuse_sha: revision,
      fuse_source_tree_oid: revision,
      fuse_source_working_tree_dirty: false,
      harness_sha: revision,
      harness_working_tree_dirty: false,
      machine: { operating_system: "Windows", os_release: "test", architecture: "x64", processor: "test", python_version: "3.14" },
      method: { warmups: 1, measured_repetitions: 3 },
      corpus: { sha256: digest, repositories: [{ id: "fixture", name: "fixture/repo", commit: revision }] }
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
        process_tree_rss_bytes: { maximum: 1048576 }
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
      summary: {
        native: { elapsed_ms: 1, coverage: { full: 2 } },
        antlr: { elapsed_ms: 2, coverage: { full: 1, partial: 1 } }
      }
    },
    formal: { status: "NOT_MEASURED", reason: "No formal tool evidence." },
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
    release_comparison: { status: "NOT_MEASURED", reason: "No comparable run." },
    analysis_summary: analysis
  };
}

function analysisArtifact() {
  return {
    analysis,
    r: { version: "R 4.6.1", packages: { jsonlite: "2.0.0", ggplot2: "4.0.3", svglite: "2.3.0" } }
  };
}

test("validates the canonical artifact and rejects a composite score", () => {
  const report = fixture();
  assert.equal(validateProjectBenchmark(report), report);
  assert.throws(() => validateProjectBenchmark({ ...report, score: 99 }), /composite/);
  assert.throws(() => validateProjectBenchmark({ ...report, schema_version: "unknown" }), /Unsupported/);
});

test("requires the R analysis summary to match canonical Python metrics", () => {
  const report = fixture();
  assert.equal(validateProjectAnalysis(report, analysisArtifact()).analysis, analysis);
  assert.throws(() => validateProjectAnalysis(report, { ...analysisArtifact(), analysis: { ...analysis, formal_status: "MEASURED" } }), /do not match/);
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
    aggregate_files_per_second: 10,
    controlled_cases: 3,
    platforms_checked: 1
  });
});

test("fetches and cross-checks canonical JSON and R summary together", async () => {
  const report = fixture();
  const values = new Map([
    ["/data/project-benchmark/current.json", report],
    ["/data/project-benchmark/analysis-summary.json", analysisArtifact()]
  ]);
  const result = await loadProjectBenchmark(async (path) => ({ ok: true, json: async () => values.get(path) }));
  assert.equal(result.benchmark, report);
  assert.deepEqual(result.analysis, analysisArtifact());
});

test("benchmark landing page keeps the model review route separate", async () => {
  const landing = await readFile(new URL("../../site/benchmarks/index.html", import.meta.url), "utf8");
  const modelPage = await readFile(new URL("../../site/benchmarks/model/index.html", import.meta.url), "utf8");

  assert.match(landing, /href="\/benchmarks\/fuse\/"/);
  assert.match(landing, /href="\/benchmarks\/model\/"/);
  assert.match(modelPage, /Model Review Benchmark/);
});
