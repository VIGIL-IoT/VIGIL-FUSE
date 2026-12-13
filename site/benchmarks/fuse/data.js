const SHA256 = /^[0-9a-f]{64}$/;
const REVISION = /^[0-9a-f]{40}$/;
const STATUSES = new Set(["PASS", "FAIL", "NOT_TESTED", "NOT_APPLICABLE", "NOT_RUN"]);

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requireRecord(value, label) {
  if (!isRecord(value)) throw new Error(`${label} must be an object`);
  return value;
}

function requireCount(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`${label} must be a nonnegative integer`);
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function validatePlatformRow(row, label) {
  requireRecord(row, label);
  for (const field of ["tests", "wheel_install", "core_scan", "doctor"]) {
    if (!STATUSES.has(row[field])) throw new Error(`${label}.${field} has an unsupported status`);
  }
  return row;
}

export function validateProjectBenchmark(report) {
  requireRecord(report, "Project benchmark");
  if (report.schema_version !== "fuse_project_benchmark_v1") throw new Error("Unsupported project benchmark schema");
  if ("score" in report || "overall_score" in report) throw new Error("A composite FUSE score is not valid");
  const benchmark = requireRecord(report.benchmark, "Benchmark metadata");
  if (typeof benchmark.fuse_version !== "string" || !benchmark.fuse_version) throw new Error("FUSE version is missing");
  if (benchmark.fuse_sha !== null && !REVISION.test(benchmark.fuse_sha)) throw new Error("FUSE revision must be a full commit ID or null");
  if (benchmark.fuse_source_tree_oid !== null && !REVISION.test(benchmark.fuse_source_tree_oid)) throw new Error("FUSE source tree ID is invalid");
  if (benchmark.harness_sha !== null && !REVISION.test(benchmark.harness_sha)) throw new Error("Harness revision must be a full commit ID or null");
  for (const field of ["fuse_source_working_tree_dirty", "harness_working_tree_dirty"]) {
    if (benchmark[field] !== null && typeof benchmark[field] !== "boolean") throw new Error(`${field} must be boolean or null`);
  }
  requireRecord(benchmark.machine, "Benchmark machine");
  requireRecord(benchmark.method, "Benchmark method");
  const corpus = requireRecord(benchmark.corpus, "Benchmark corpus");
  if (!SHA256.test(corpus.sha256) || !Array.isArray(corpus.repositories) || corpus.repositories.length === 0) {
    throw new Error("Pinned repository corpus is invalid");
  }
  const engine = requireRecord(report.engine, "Engine measurements");
  if (!Array.isArray(engine.scopes) || engine.scopes.length === 0) throw new Error("Engine scope measurements are missing");
  for (const scope of engine.scopes) {
    requireRecord(scope, "Engine scope");
    requireCount(scope.files_scanned, "Scanned file count");
    requireCount(scope.source_bytes_read, "Scanned source bytes");
    if (!REVISION.test(scope.repository_commit)) throw new Error("Repository commit must be a full commit ID");
    if (!Number.isFinite(scope.wall_time_seconds?.median) || scope.wall_time_seconds.median <= 0) {
      throw new Error("Scope median runtime is invalid");
    }
    if (!Number.isFinite(scope.process_tree_rss_bytes?.maximum) || scope.process_tree_rss_bytes.maximum < 0) {
      throw new Error("Scope RSS observation is invalid");
    }
  }
  const coverage = requireRecord(report.controlled_coverage, "Controlled coverage");
  requireCount(coverage.case_count, "Controlled case count");
  if (!Array.isArray(coverage.cases) || coverage.cases.length !== coverage.case_count) {
    throw new Error("Controlled case list does not match its count");
  }
  if (!SHA256.test(coverage.source_sha256) || !SHA256.test(coverage.dataset_sha256)) {
    throw new Error("Controlled coverage source fingerprint is invalid");
  }
  const rtl = requireRecord(report.rtl, "RTL parser results");
  if (!SHA256.test(rtl.corpus_sha256)) throw new Error("RTL corpus fingerprint is invalid");
  for (const parser of ["native", "antlr"]) {
    requireRecord(rtl.summary?.[parser], `${parser} RTL summary`);
  }
  const formal = requireRecord(report.formal, "Formal results");
  if (!["MEASURED", "NOT_MEASURED"].includes(formal.status)) throw new Error("Formal status is invalid");
  const determinism = requireRecord(report.determinism, "Determinism results");
  if (!["PASS", "FAIL"].includes(determinism.status)) throw new Error("Determinism status is invalid");
  const formats = requireRecord(report.report_generation, "Report generation results");
  for (const format of ["json", "txt", "sarif", "pdf"]) requireRecord(formats[format], `${format} report result`);
  const packaging = requireRecord(report.packaging, "Packaging results");
  requireRecord(packaging.install_matrix, "Install matrix");
  for (const [name, row] of Object.entries(report.cross_platform ?? {})) validatePlatformRow(row, name);
  const comparison = requireRecord(report.release_comparison, "Release comparison");
  if (!["MEASURED", "NOT_MEASURED"].includes(comparison.status)) throw new Error("Release comparison status is invalid");
  const summary = requireRecord(report.analysis_summary, "Python analysis summary");
  if (!SHA256.test(summary.benchmark_sha256)) throw new Error("Analysis benchmark fingerprint is invalid");
  return report;
}

export function validateProjectAnalysis(report, analysisArtifact) {
  requireRecord(analysisArtifact, "R analysis artifact");
  const analysis = requireRecord(analysisArtifact.analysis, "R analysis metrics");
  const r = requireRecord(analysisArtifact.r, "R environment metadata");
  requireRecord(r.packages, "R package versions");
  if (canonical(analysis) !== canonical(report.analysis_summary)) {
    throw new Error("R analysis metrics do not match the canonical Python summary");
  }
  if (analysis.benchmark_sha256 !== report.analysis_summary.benchmark_sha256) {
    throw new Error("R analysis references a different benchmark artifact");
  }
  return analysisArtifact;
}

export function projectBenchmarkMetrics(report) {
  validateProjectBenchmark(report);
  const checked = Object.values(report.cross_platform).filter((row) =>
    [row.tests, row.wheel_install, row.core_scan, row.doctor].some((status) => status === "PASS" || status === "FAIL")
  ).length;
  return {
    fuse_version: report.benchmark.fuse_version,
    fuse_sha: report.benchmark.fuse_sha,
    harness_sha: report.benchmark.harness_sha,
    fuse_source_working_tree_dirty: report.benchmark.fuse_source_working_tree_dirty,
    harness_working_tree_dirty: report.benchmark.harness_working_tree_dirty,
    repositories: report.engine.repository_count,
    files_scanned: report.engine.files_scanned,
    source_bytes_read: report.engine.source_bytes_read,
    source_mebibytes: report.engine.total_mebibytes,
    aggregate_files_per_second: report.engine.aggregate_files_per_second_at_median,
    controlled_cases: report.controlled_coverage.case_count,
    platforms_checked: checked
  };
}

export async function loadProjectBenchmark(
  fetcher = fetch,
  basePath = "/data/project-benchmark"
) {
  const [benchmarkResponse, analysisResponse] = await Promise.all([
    fetcher(`${basePath}/current.json`),
    fetcher(`${basePath}/analysis-summary.json`)
  ]);
  if (!benchmarkResponse.ok || !analysisResponse.ok) throw new Error("Canonical benchmark artifacts could not be loaded");
  const [benchmark, analysis] = await Promise.all([
    benchmarkResponse.json(),
    analysisResponse.json()
  ]);
  validateProjectBenchmark(benchmark);
  validateProjectAnalysis(benchmark, analysis);
  return { benchmark, analysis };
}
