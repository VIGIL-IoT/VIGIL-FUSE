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
  ["UNSUPPORTED_SECURITY_CLAIM_RATE", "Unsupported-claim rate"],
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
