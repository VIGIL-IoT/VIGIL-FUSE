import assert from "node:assert/strict";
import test from "node:test";

import {
  findModel,
  formatCount,
  formatMetric,
  resourceSummaryRows,
  summarizeHumanReview,
  validateIndex,
  validateSnapshot
} from "../../site/benchmarks/model/data.js";

const valid = {
  schema_version: "fuse_model_benchmark_results_v1",
  dataset: { sha256: "a".repeat(64) },
  model_summaries: [{ model_tag: "qwen3.5:4b", summary: {} }],
  runs: []
};

test("validates the versioned benchmark result before rendering", () => {
  assert.equal(validateSnapshot(valid), valid);
  assert.throws(() => validateSnapshot({ ...valid, schema_version: "unknown" }), /Unsupported/);
  assert.throws(() => validateSnapshot({ ...valid, dataset: { sha256: "bad" } }), /fingerprint/);
});

test("formats rates with their denominators and preserves zero-denominator nulls", () => {
  assert.equal(formatMetric({ numerator: 28, denominator: 30, value: 28 / 30 }), "93.3%");
  assert.equal(formatCount({ numerator: 28, denominator: 30 }), "28 / 30");
  assert.equal(formatMetric({ numerator: 0, denominator: 0, value: null }), "n/a");
  assert.equal(formatCount({ numerator: 0, denominator: 0 }), "0 / 0");
});

test("history index accepts only local, versioned artifact paths", () => {
  const index = { snapshots: [{ label: "current", path: "current.json", current: true }, { label: "old", path: "snapshots/2026-12-12-a1b2c3d.json", current: false }] };
  assert.equal(validateIndex(index), index);
  assert.throws(() => validateIndex({ snapshots: [{ label: "external", path: "https://example.invalid/current.json" }] }), /path/);
  assert.throws(() => validateIndex({ snapshots: [{ label: "escape", path: "snapshots/../../secret.json" }] }), /path/);
});

test("selects the exact model tag without family normalization", () => {
  assert.equal(findModel(valid, "qwen3.5:4b"), valid.model_summaries[0]);
  assert.equal(findModel(valid, "qwen3.5:9b"), null);
});

test("summarizes a completed bounded human review only when every selected entry is reviewed", () => {
  const review = {
    human_adjudication: "BOUNDED SAMPLE HUMAN REVIEW COMPLETED",
    samples: [
      { human_review: { status: "REVIEWED", classification: "AUTOMATED FLAG FALSE POSITIVE" } },
      { human_review: { status: "REVIEWED", classification: "MODEL RESPONSE ACCEPTABLE" } }
    ]
  };
  assert.deepEqual(summarizeHumanReview(review), {
    completed: true,
    status: "BOUNDED SAMPLE HUMAN REVIEW COMPLETED",
    sampleCount: 2,
    reviewedCount: 2,
    classificationCounts: {
      "AUTOMATED FLAG FALSE POSITIVE": 1,
      "MODEL RESPONSE ACCEPTABLE": 1
    }
  });
  assert.equal(
    summarizeHumanReview({
      ...review,
      samples: [...review.samples, { human_review: { status: "PENDING HUMAN REVIEW" } }]
    }).completed,
    false
  );
  assert.equal(
    summarizeHumanReview({
      ...review,
      samples: [
        ...review.samples,
        { human_review: { status: "REVIEWED", classification: "UNRECOGNIZED" } }
      ]
    }).completed,
    false
  );
});

test("reports resource coverage and preserves unavailable model residency", () => {
  const snapshot = {
    runs: [
      { model_tag: "qwen3.5:4b", resources: { cpu_utilization_percent_mean: 20, cpu_utilization_percent_mean_max: 30, model_vram_bytes_max: 1073741824, model_residency_observed: true, unavailable_metrics: ["GPU_TELEMETRY_UNAVAILABLE"] } },
      { model_tag: "qwen3.5:4b", resources: { cpu_utilization_percent_mean: 40, cpu_utilization_percent_mean_max: 50, model_vram_bytes_max: null, model_residency_observed: false, unavailable_metrics: [] } }
    ]
  };
  const model = {
    model_tag: "qwen3.5:4b",
    resource_summary: {
      cpu_utilization_percent_mean: 30,
      cpu_utilization_percent_mean_max: 40,
      model_vram_bytes_max: 1073741824,
      model_vram_bytes_max_max: 1073741824,
      unavailable_metrics: []
    }
  };
  const rows = resourceSummaryRows(snapshot, model);
  assert.deepEqual(rows.find((row) => row.label === "CPU utilization mean"), {
    label: "CPU utilization mean",
    value: "mean 30.00%; highest 40.00%",
    coverage: "2/2 inferences"
  });
  assert.deepEqual(rows.find((row) => row.label === "Ollama model VRAM peak"), {
    label: "Ollama model VRAM peak",
    value: "mean 1.00 GiB; highest 1.00 GiB",
    coverage: "1/2 inferences"
  });
  assert.deepEqual(rows.find((row) => row.label === "Ollama residency observed"), {
    label: "Ollama residency observed",
    value: "1/2 inferences",
    coverage: "exact-tag /api/ps matches"
  });
  assert.equal(rows.find((row) => row.label === "Telemetry warning codes").value, "GPU_TELEMETRY_UNAVAILABLE");
});
