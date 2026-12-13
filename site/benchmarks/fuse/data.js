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

function requireText(value, label) {
  if (typeof value !== "string" || value.trim() === "") throw new Error(`${label} must be a nonempty string`);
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
  for (const field of ["tests", "wheel_install", "core_scan", "doctor", "pip_check"]) {
    if (!(field in row)) continue;
    if (!STATUSES.has(row[field])) throw new Error(`${label}.${field} has an unsupported status`);
  }
  return row;
}

function validatePlatformEvidence(value) {
  const evidence = requireRecord(value, "Platform evidence");
  if (evidence.schema_version !== "fuse_project_benchmark_platform_evidence_v1") throw new Error("Platform evidence version is invalid");
  if (!Array.isArray(evidence.checks)) throw new Error("Platform evidence checks must be an array");
  if (evidence.checks.length > 0) {
    if (!REVISION.test(evidence.source_commit) || !REVISION.test(evidence.source_tree_oid)) throw new Error("Platform evidence source identity is invalid");
    if (!/^https:\/\/github\.com\/VIGIL-IoT\/VIGIL-FUSE\/actions\/runs\/\d+$/.test(evidence.workflow_run_url)) throw new Error("Platform evidence run URL is invalid");
    if (typeof evidence.checked_at_utc !== "string") throw new Error("Platform evidence timestamp is missing");
  }
  const seen = new Set();
  for (const check of evidence.checks) {
    requireRecord(check, "Platform evidence check");
    if (!["windows", "linux", "macos"].includes(check.platform)) throw new Error("Platform evidence OS is invalid");
    if (!["3.11", "3.12", "3.13", "3.14"].includes(check.python_version)) throw new Error("Platform evidence Python version is invalid");
    if (!["tests", "wheel_smoke"].includes(check.kind) || !["PASS", "FAIL"].includes(check.status)) throw new Error("Platform evidence job result is invalid");
    if (typeof check.job_name !== "string" || typeof check.url !== "string" || !check.url.startsWith(`${evidence.workflow_run_url}/job/`)) throw new Error("Platform evidence job reference is invalid");
    const key = `${check.platform}/${check.python_version}/${check.kind}`;
    if (seen.has(key)) throw new Error("Platform evidence has a duplicate matrix check");
    seen.add(key);
  }
  return evidence;
}

export function validateProjectBenchmark(report) {
  requireRecord(report, "Project benchmark");
  if (report.schema_version !== "fuse_project_benchmark_v2") throw new Error("Unsupported project benchmark schema");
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
  if (!SHA256.test(corpus.sha256) || !Array.isArray(corpus.repositories) || corpus.repositories.length === 0 || corpus.repositories.length !== corpus.repository_count) {
    throw new Error("Pinned repository corpus is invalid");
  }
  for (const repository of corpus.repositories) {
    requireRecord(repository, "Pinned repository");
    requireText(repository.id, "Repository ID");
    requireText(repository.name, "Repository name");
    requireText(repository.purpose, "Repository purpose");
    requireText(repository.license_spdx, "Repository license identifier");
    requireText(repository.license_path, "Repository license path");
    if (!REVISION.test(repository.commit)) throw new Error("Repository commit must be a full commit ID");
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
    const rss = requireRecord(scope.process_tree_rss_bytes, "Process-tree RSS observation");
    if (!["MEASURED", "PARTIAL", "NOT_MEASURED"].includes(rss.status)) throw new Error("Scope RSS status is invalid");
    if (rss.maximum === null) {
      if (rss.status !== "NOT_MEASURED") throw new Error("Missing RSS cannot be reported as a measured value");
    } else if (!Number.isFinite(rss.maximum) || rss.maximum < 0) {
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
  if (!Array.isArray(coverage.outcome_counts)) throw new Error("Controlled outcome counts are missing");
  const outcomeCount = coverage.outcome_counts.reduce((sum, item) => {
    requireRecord(item, "Controlled outcome count");
    requireCount(item.case_count, "Controlled outcome case count");
    return sum + item.case_count;
  }, 0);
  if (outcomeCount !== coverage.case_count) throw new Error("Controlled outcome counts do not match the case total");
  const capabilities = requireRecord(report.capability_coverage, "Capability coverage");
  requireCount(capabilities.capability_count, "Capability count");
  if (!Array.isArray(capabilities.capabilities) || capabilities.capabilities.length !== capabilities.capability_count) {
    throw new Error("Capability list does not match its count");
  }
  for (const capability of capabilities.capabilities) {
    requireRecord(capability, "Capability row");
    if (typeof capability.id !== "string" || typeof capability.label !== "string" || !Array.isArray(capability.execution_classes)) {
      throw new Error("Capability row is invalid");
    }
  }
  const rtl = requireRecord(report.rtl, "RTL parser results");
  if (!SHA256.test(rtl.corpus_sha256)) throw new Error("RTL corpus fingerprint is invalid");
  if (!Array.isArray(rtl.corpora) || rtl.corpora.length < 3) throw new Error("RTL corpus cohorts are missing");
  for (const parser of ["native", "antlr"]) {
    requireRecord(rtl.summary?.[parser], `${parser} RTL summary`);
  }
  const startup = requireRecord(report.startup_overhead, "CLI startup measurements");
  if (!["PASS", "FAIL", "NOT_TESTED"].includes(startup.status) || !Array.isArray(startup.commands)) {
    throw new Error("CLI startup measurements are invalid");
  }
  for (const item of startup.commands) {
    requireRecord(item, "CLI startup command");
    if (!["PASS", "FAIL", "NOT_TESTED"].includes(item.status)) throw new Error("CLI startup command status is invalid");
    requireText(item.command, "CLI startup command name");
  }
  const formal = requireRecord(report.formal, "Formal results");
  if (!["MEASURED", "NOT_MEASURED"].includes(formal.status)) throw new Error("Formal status is invalid");
  const active = requireRecord(report.active_validation, "Active validation");
  if (!["PASS", "FAIL", "NOT_RUN"].includes(active.status)) throw new Error("Active validation status is invalid");
  if (typeof active.network_enabled !== "boolean" || !Array.isArray(active.optional_validators_invoked)) throw new Error("Active validation scope is invalid");
  if (Array.isArray(active.policy_cases)) {
    requireCount(active.policy_case_count, "Policy case count");
    requireCount(active.policy_cases_passed, "Passed policy case count");
    requireCount(active.policy_cases_failed, "Failed policy case count");
    if (active.policy_cases.length !== active.policy_case_count || active.policy_cases_passed + active.policy_cases_failed !== active.policy_case_count) {
      throw new Error("Active policy case totals are inconsistent");
    }
  }
  const determinism = requireRecord(report.determinism, "Determinism results");
  if (!["PASS", "FAIL"].includes(determinism.status)) throw new Error("Determinism status is invalid");
  const formats = requireRecord(report.report_generation, "Report generation results");
  for (const format of ["json", "txt", "sarif", "pdf"]) requireRecord(formats[format], `${format} report result`);
  const packaging = requireRecord(report.packaging, "Packaging results");
  requireRecord(packaging.install_matrix, "Install matrix");
  for (const [name, row] of Object.entries(report.cross_platform ?? {})) validatePlatformRow(row, name);
  validatePlatformEvidence(report.platform_evidence);
  const comparison = requireRecord(report.release_comparison, "Release comparison");
  if (!["MEASURED", "NOT_MEASURED"].includes(comparison.status)) throw new Error("Release comparison status is invalid");
  requireCount(comparison.comparable_scope_count, "Comparable release scope count");
  if (!Array.isArray(comparison.scopes)) throw new Error("Release comparison scopes are missing");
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

export function validateProjectBenchmarkIndex(index) {
  requireRecord(index, "Project benchmark index");
  if (index.schema_version !== "fuse_project_benchmark_index_v1") {
    throw new Error("Unsupported project benchmark history index");
  }
  const basis = requireRecord(index.compatibility_basis, "Snapshot compatibility basis");
  requireText(basis.schema_version, "Compatibility schema version");
  requireText(basis.method_version, "Compatibility method version");
  if (!SHA256.test(basis.corpus_sha256)) throw new Error("Compatibility corpus fingerprint is invalid");
  if (!Array.isArray(index.snapshots) || index.snapshots.length === 0) {
    throw new Error("Project benchmark history is empty");
  }
  const ids = new Set();
  let currentCount = 0;
  for (const snapshot of index.snapshots) {
    requireRecord(snapshot, "Project benchmark snapshot");
    requireText(snapshot.id, "Snapshot ID");
    if (!/^[A-Za-z0-9._-]+$/.test(snapshot.id) || snapshot.id === "." || snapshot.id === ".." || ids.has(snapshot.id)) {
      throw new Error("Snapshot ID is unsafe or duplicated");
    }
    ids.add(snapshot.id);
    if (typeof snapshot.current !== "boolean" || typeof snapshot.compatible !== "boolean") {
      throw new Error("Snapshot selection metadata is invalid");
    }
    if (snapshot.current) {
      currentCount += 1;
      if (snapshot.id !== index.current_snapshot_id) throw new Error("Current snapshot ID is inconsistent");
    }
    if (snapshot.compatible && (
      snapshot.schema_version !== basis.schema_version
      || snapshot.method_version !== basis.method_version
      || snapshot.corpus_sha256 !== basis.corpus_sha256
    )) {
      throw new Error("Snapshot compatibility does not match the recorded basis");
    }
    const prefix = snapshot.current ? "" : `snapshots/${snapshot.id}/`;
    if (
      snapshot.benchmark_path !== `${prefix}current.json`
      || snapshot.analysis_path !== `${prefix}analysis-summary.json`
      || snapshot.markdown_path !== `${prefix}current.md`
    ) {
      throw new Error("Snapshot artifact path is invalid");
    }
    if (!snapshot.compatible) requireText(snapshot.compatibility_reason, "Snapshot incompatibility reason");
  }
  if (currentCount !== 1 || !ids.has(index.current_snapshot_id)) {
    throw new Error("Project benchmark history must identify exactly one current snapshot");
  }
  return index;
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
    median_scope_files_per_second: report.analysis_summary.engine.median_scope_files_per_second,
    peak_rss_mib: (() => {
      const values = report.engine.scopes
        .map((scope) => scope.process_tree_rss_bytes.maximum)
        .filter((value) => Number.isFinite(value));
      return values.length ? Math.max(...values) / 1048576 : null;
    })(),
    startup_version_seconds: report.startup_overhead.commands
      .find((item) => item.command === "vigil-fuse --version")?.median_seconds ?? null,
    controlled_cases: report.controlled_coverage.case_count,
    platforms_checked: checked
  };
}

export async function loadProjectBenchmark(
  fetcher = fetch,
  basePath = "/data/project-benchmark",
  selectedSnapshotId = null
) {
  const indexResponse = await fetcher(`${basePath}/index.json`);
  if (!indexResponse.ok) throw new Error("Project benchmark history index could not be loaded");
  const index = validateProjectBenchmarkIndex(await indexResponse.json());
  const snapshot = index.snapshots.find((item) => item.id === (selectedSnapshotId ?? index.current_snapshot_id));
  if (!snapshot) throw new Error("Selected benchmark snapshot is unavailable");
  if (!snapshot.compatible) throw new Error(`Snapshot is not comparable: ${snapshot.compatibility_reason}`);
  const [benchmarkResponse, analysisResponse] = await Promise.all([
    fetcher(`${basePath}/${snapshot.benchmark_path}`),
    fetcher(`${basePath}/${snapshot.analysis_path}`)
  ]);
  if (!benchmarkResponse.ok || !analysisResponse.ok) throw new Error("Canonical benchmark artifacts could not be loaded");
  const [benchmark, analysis] = await Promise.all([
    benchmarkResponse.json(),
    analysisResponse.json()
  ]);
  validateProjectBenchmark(benchmark);
  validateProjectAnalysis(benchmark, analysis);
  if (
    benchmark.schema_version !== snapshot.schema_version
    || benchmark.benchmark.method_version !== snapshot.method_version
    || benchmark.benchmark.corpus.sha256 !== snapshot.corpus_sha256
  ) {
    throw new Error("Selected snapshot metadata does not match its benchmark report");
  }
  return { benchmark, analysis, index, snapshot };
}
