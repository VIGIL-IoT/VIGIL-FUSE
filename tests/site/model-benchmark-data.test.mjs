import assert from "node:assert/strict";
import test from "node:test";

import {
  findModel,
  formatCount,
  formatMetric,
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
