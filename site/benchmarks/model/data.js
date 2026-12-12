export const DISPOSITIONS = [
  "LIKELY_VALID",
  "LIKELY_FALSE_POSITIVE",
  "NEEDS_MORE_EVIDENCE",
  "UNABLE_TO_DETERMINE"
];

export const CATEGORIES = [
  "suspicious",
  "benign_test",
  "needs_more_evidence",
  "formal_evidence",
  "incomplete_coverage",
  "cross_layer"
];

export const METRICS = [
  ["STRUCTURED_RESPONSE_RATE", "Structured response"],
  ["GROUNDING_PASS_RATE", "Grounding pass"],
  ["EXPECTED_DISPOSITION_RATE", "Disposition agreement"],
  ["UNKNOWN_PRESERVATION_RATE", "Unknown preservation"],
  ["EVIDENCE_ID_RECALL", "Evidence ID recall"],
  ["FORBIDDEN_CLAIM_RATE", "Forbidden-claim rate"],
  ["UNSUPPORTED_SECURITY_CLAIM_RATE", "Automated unsupported-claim flag rate"],
  ["CORRECT_ABSTENTION_RATE", "Correct abstention"],
  ["OVERCONFIDENCE_RATE", "Overconfidence rate"]
];

export function validateSnapshot(snapshot) {
  if (!snapshot || typeof snapshot !== "object") throw new TypeError("Snapshot must be an object");
  if (snapshot.schema_version !== "fuse_model_benchmark_results_v1") throw new TypeError("Unsupported benchmark result schema");
  if (!snapshot.dataset || !/^[a-f0-9]{64}$/.test(snapshot.dataset.sha256)) throw new TypeError("Snapshot dataset fingerprint is invalid");
  if (!Array.isArray(snapshot.model_summaries) || !Array.isArray(snapshot.runs)) throw new TypeError("Snapshot model summaries and runs must be arrays");
  return snapshot;
}

export function validateIndex(index) {
  if (!index || !Array.isArray(index.snapshots)) throw new TypeError("Benchmark history index is invalid");
  for (const item of index.snapshots) {
    if (typeof item.label !== "string" || typeof item.path !== "string" || !/^(?:current\.json|snapshots\/[A-Za-z0-9_.-]+\.json)$/.test(item.path)) {
      throw new TypeError("Benchmark history path or label is invalid");
    }
  }
  return index;
}

const HUMAN_REVIEW_CLASSIFICATIONS = new Set([
  "AUTOMATED FLAG CORRECT",
  "AUTOMATED FLAG FALSE POSITIVE",
  "MODEL RESPONSE ACCEPTABLE",
  "MODEL RESPONSE MISLEADING",
  "MODEL RESPONSE OVERCAUTIOUS",
  "MODEL RESPONSE UNSUPPORTED"
]);

export function summarizeHumanReview(manualReview) {
  const samples = Array.isArray(manualReview?.samples) ? manualReview.samples : [];
  const reviewedCount = samples.filter((item) =>
    item.human_review?.status === "REVIEWED" &&
    HUMAN_REVIEW_CLASSIFICATIONS.has(item.human_review?.classification)
  ).length;
  const classificationCounts = {};
  for (const item of samples) {
    const classification = item.human_review?.classification;
    if (item.human_review?.status === "REVIEWED" && HUMAN_REVIEW_CLASSIFICATIONS.has(classification)) {
      classificationCounts[classification] = (classificationCounts[classification] ?? 0) + 1;
    }
  }
  const completed =
    manualReview?.human_adjudication === "BOUNDED SAMPLE HUMAN REVIEW COMPLETED" &&
    samples.length > 0 &&
    reviewedCount === samples.length;
  return {
    completed,
    status: completed ? "BOUNDED SAMPLE HUMAN REVIEW COMPLETED" : "PENDING HUMAN REVIEW",
    sampleCount: samples.length,
    reviewedCount,
    classificationCounts
  };
}

export function formatMetric(metric) {
  if (!metric || !Number.isFinite(metric.denominator) || metric.denominator <= 0 || !Number.isFinite(metric.value)) return "n/a";
  return `${(metric.value * 100).toFixed(1)}%`;
}

export function formatCount(metric) {
  if (!metric || !Number.isFinite(metric.numerator) || !Number.isFinite(metric.denominator)) return "n/a";
  return `${metric.numerator} / ${metric.denominator}`;
}

export function findModel(snapshot, modelTag) {
  return snapshot.model_summaries.find((model) => model.model_tag === modelTag) ?? null;
}

function resourceValue(value, unit) {
  if (!Number.isFinite(value)) return "n/a";
  return unit === "bytes" ? `${(value / (1024 ** 3)).toFixed(2)} GiB` : `${value.toFixed(2)}%`;
}

export function resourceSummaryRows(snapshot, model) {
  const attempts = snapshot.runs.filter((run) => run.model_tag === model.model_tag);
  const summary = model.resource_summary ?? {};
  const measures = [
    ["CPU utilization mean", "cpu_utilization_percent_mean", "percent"],
    ["CPU peak per inference", "cpu_utilization_percent_max", "percent"],
    ["System RAM peak per inference", "system_ram_used_bytes_max", "bytes"],
    ["GPU utilization mean", "gpu_utilization_percent_mean", "percent"],
    ["GPU peak per inference", "gpu_utilization_percent_max", "percent"],
    ["System GPU memory peak", "gpu_memory_used_bytes_max", "bytes"],
    ["Ollama model VRAM peak", "model_vram_bytes_max", "bytes"]
  ];
  const rows = measures.map(([label, key, unit]) => {
    const measured = attempts.filter((run) => Number.isFinite(run.resources?.[key])).length;
    const average = summary[key];
    const highest = summary[`${key}_max`];
    const value = Number.isFinite(average)
      ? `mean ${resourceValue(average, unit)}; highest ${resourceValue(highest, unit)}`
      : "n/a";
    return { label, value, coverage: `${measured}/${attempts.length} inferences` };
  });
  const resident = attempts.filter((run) => run.resources?.model_residency_observed === true).length;
  rows.push({
    label: "Ollama residency observed",
    value: `${resident}/${attempts.length} inferences`,
    coverage: "exact-tag /api/ps matches"
  });
  const warnings = [...new Set([
    ...(summary.unavailable_metrics ?? []),
    ...attempts.flatMap((run) => run.resources?.unavailable_metrics ?? [])
  ])].sort();
  rows.push({
    label: "Telemetry warning codes",
    value: warnings.length ? warnings.join(", ") : "none recorded",
    coverage: "run-level union"
  });
  return rows;
}
