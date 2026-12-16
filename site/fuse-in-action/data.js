export const FUSE_IN_ACTION_SCHEMA = "fuse_in_action_case_v1";

const FUSE_REPOSITORY = "https://github.com/VIGIL-IoT/VIGIL-FUSE";
const COMMIT = /^[a-f0-9]{40}$/;

function isPinnedCorpusUrl(value, corpusSha) {
  if (typeof value !== "string" || !COMMIT.test(corpusSha ?? "")) return false;
  try {
    const url = new URL(value);
    return url.origin === "https://github.com"
      && url.pathname.startsWith(`/VIGIL-IoT/VIGIL-FUSE/blob/${corpusSha}/`)
      && !url.username
      && !url.password;
  } catch {
    return false;
  }
}

function countRules(findings) {
  const counts = new Map();
  for (const finding of findings ?? []) {
    if (finding?.rule_id) counts.set(finding.rule_id, (counts.get(finding.rule_id) ?? 0) + 1);
  }
  return Object.fromEntries([...counts].sort(([left], [right]) => left.localeCompare(right)));
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

const DISALLOWED_CLAIMS = [
  /\b100%\s+accuracy\b/i,
  /\bfully\s+secure\b/i,
  /\ball\s+vulnerabilities\b/i,
  /\bproves?\s+exploitability\b/i,
  /\bconfirmed\s+vulnerability\b/i
];

const LOCAL_PATHS = [
  /\b[A-Z]:\\(?:Users|Documents and Settings)\\[^\\\s]+/i,
  /\\\\\?\\[A-Z]:\\/i,
  /(?:^|[\s"'])\/home\/[^/\s]+/i,
  /(?:^|[\s"'])\/Users\/[^/\s]+/i,
  /(?:^|[\s"'])\/tmp\//i,
  /\.codex(?:[\\/]|\b)/i,
  /\bShantanu\b/i
];

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
  /\bAKIA[0-9A-Z]{16}\b/i,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/i,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/i,
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/i
];

export function inspectPublicStrings(value, path = "$", failures = []) {
  if (typeof value === "string") {
    for (const pattern of LOCAL_PATHS) {
      if (pattern.test(value)) failures.push({ path, reason: "local path or username" });
    }
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.test(value)) failures.push({ path, reason: "secret-like value" });
    }
    for (const pattern of DISALLOWED_CLAIMS) {
      const match = pattern.exec(value);
      if (!match) continue;
      const prefix = value.slice(Math.max(0, match.index - 30), match.index);
      const explicitlyNegated = /(?:(?:not|no|rather than)|(?:do|does|did) not claim)\s+(?:(?:a|an)\s+)?$/i.test(prefix);
      if (!explicitlyNegated) failures.push({ path, reason: "unsupported claim" });
    }
  } else if (Array.isArray(value)) {
    value.forEach((item, index) => inspectPublicStrings(item, `${path}[${index}]`, failures));
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      inspectPublicStrings(item, `${path}.${key}`, failures);
    }
  }
  return failures;
}

export function validateCase(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new TypeError("Case must be an object.");
  if (value.schema_version !== FUSE_IN_ACTION_SCHEMA) throw new TypeError("Unsupported FUSE in Action case schema.");
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,100}$/.test(value.case_id || "")) throw new TypeError("Invalid case ID.");
  if (typeof value.title !== "string" || typeof value.category !== "string") throw new TypeError("Case title and category are required.");
  if (!Array.isArray(value.findings) || !Array.isArray(value.source_files) || !Array.isArray(value.rule_ids)) {
    throw new TypeError("Case findings, rule IDs, and source files must be arrays.");
  }
  if (!value.provenance || !COMMIT.test(value.provenance.corpus_sha || "")) throw new TypeError("Case corpus provenance is missing.");
  if (!value.provenance || !COMMIT.test(value.provenance.fuse_sha || "")) throw new TypeError("Case FUSE provenance is missing.");
  if (value.provenance.case_id !== value.case_id) throw new TypeError("Case provenance ID does not match the case.");
  if (!isPinnedCorpusUrl(value.provenance.source_url, value.provenance.corpus_sha)
      || !isPinnedCorpusUrl(value.source_url, value.provenance.corpus_sha)
      || !value.source_files.every((source) => isPinnedCorpusUrl(source.source_url, value.provenance.corpus_sha))
      || !value.repository_view?.tree?.every((entry) => isPinnedCorpusUrl(entry.source_url, value.provenance.corpus_sha))) {
    throw new TypeError("Case source URLs must point to the pinned corpus commit.");
  }
  if (value.provenance.fuse_source_url !== `${FUSE_REPOSITORY}/tree/${value.provenance.fuse_sha}`) {
    throw new TypeError("FUSE source URL must point to the pinned scanner commit.");
  }
  const downloads = value.report_preview?.downloads;
  const downloadRoot = `/data/fuse-in-action/reports/${value.case_id}/`;
  if (!downloads || downloads.json !== `${downloadRoot}findings.json`
      || downloads.sarif !== `${downloadRoot}findings.sarif`
      || downloads.text !== `${downloadRoot}findings.txt`) {
    throw new TypeError("Report downloads must use the case's static evidence paths.");
  }
  if (!value.report_preview || typeof value.report_preview.canonical_json !== "object"
      || typeof value.report_preview.sarif !== "object" || typeof value.report_preview.text !== "string") {
    throw new TypeError("Actual JSON and SARIF report previews are required.");
  }
  const canonical = value.report_preview.canonical_json;
  const sarifResults = value.report_preview.sarif.runs?.[0]?.results ?? [];
  if (!Array.isArray(canonical.findings) || !Array.isArray(sarifResults)) throw new TypeError("Canonical findings and SARIF results must be arrays.");
  if (value.finding_count !== value.findings.length || !sameJson(value.findings, canonical.findings)) {
    throw new TypeError("Displayed findings must match the canonical JSON report.");
  }
  const counts = countRules(value.findings);
  if (!sameJson(counts, value.fuse_scan?.findings_by_rule ?? {})) throw new TypeError("Finding counts must match the recorded scan.");
  if (!sameJson(counts, countRules(sarifResults.map((result) => ({ rule_id: result.ruleId }))))) {
    throw new TypeError("SARIF results must match canonical finding rule counts.");
  }
  if (value.fuse_scan?.coverage_status !== (canonical.coverage?.support?.status ?? "unknown")) {
    throw new TypeError("Displayed coverage must match the canonical report.");
  }
  if (value.expected_rule_id && !value.rule_ids.includes(value.expected_rule_id)) {
    throw new TypeError("The expected rule must be represented in the case rule list.");
  }
  const findings = inspectPublicStrings(value);
  if (findings.length) throw new TypeError(`Unsafe public case data: ${findings[0].reason} at ${findings[0].path}.`);
  return value;
}

export function validateIndex(value) {
  if (!value || value.schema_version !== "fuse_in_action_index_v1") throw new TypeError("Unsupported FUSE in Action index schema.");
  if (!Array.isArray(value.cases) || !value.provenance) throw new TypeError("Index cases and provenance are required.");
  if (!COMMIT.test(value.provenance.corpus_sha || "") || !COMMIT.test(value.provenance.fuse_sha || "")) {
    throw new TypeError("Index scanner and corpus provenance must be commit hashes.");
  }
  if (!isPinnedCorpusUrl(value.provenance.corpus_source_url, value.provenance.corpus_sha)) {
    throw new TypeError("Index source URL must point to the pinned corpus commit.");
  }
  if (value.summary?.recorded_scenario_count !== value.cases.length
      || value.summary?.corpus_case_count !== value.corpus_case_count
      || value.provenance.recorded_case_ids?.length !== value.cases.length) {
    throw new TypeError("Index counts and recorded provenance IDs must match the case list.");
  }
  const ids = new Set();
  for (const item of value.cases) {
    if (!item || !/^[A-Za-z0-9][A-Za-z0-9-]{0,100}$/.test(item.case_id || "")) throw new TypeError("Invalid case ID in index.");
    if (ids.has(item.case_id)) throw new TypeError(`Duplicate case ID: ${item.case_id}.`);
    ids.add(item.case_id);
    if (!isPinnedCorpusUrl(item.source_url, value.provenance.corpus_sha)) {
      throw new TypeError(`Source URL is not pinned for ${item.case_id}.`);
    }
  }
  if (value.featured_case_ids?.some((id) => !ids.has(id))) throw new TypeError("Featured case is missing from the index.");
  if ((value.featured_case_ids?.length ?? 0) > 7) throw new TypeError("At most seven cases may be featured.");
  const findings = inspectPublicStrings(value);
  if (findings.length) throw new TypeError(`Unsafe public index data: ${findings[0].reason} at ${findings[0].path}.`);
  return value;
}

export function filterCases(cases, filters = {}) {
  const query = String(filters.query ?? "").trim().toLocaleLowerCase();
  return cases.filter((item) => {
    const values = [
      item.case_id,
      item.title,
      item.category,
      item.language,
      ...(item.rule_ids ?? []),
      ...(item.analyzers ?? []),
      item.outcome,
      item.validation_state,
      item.artifact_type
    ].filter(Boolean).join(" ").toLocaleLowerCase();
    if (query && !values.includes(query)) return false;
    if (filters.language && item.language !== filters.language) return false;
    if (filters.category && item.category !== filters.category) return false;
    if (filters.analyzer && !(item.analyzers ?? []).includes(filters.analyzer)) return false;
    if (filters.rule && !(item.rule_ids ?? []).includes(filters.rule)) return false;
    if (filters.artifact_type && item.artifact_type !== filters.artifact_type) return false;
    if (filters.outcome && item.outcome !== filters.outcome) return false;
    if (filters.validation && item.validation_state !== filters.validation) return false;
    return true;
  });
}

export function filterOptions(cases, field) {
  const values = new Set();
  for (const item of cases) {
    const value = item[field];
    if (Array.isArray(value)) value.forEach((entry) => values.add(entry));
    else if (typeof value === "string" && value) values.add(value);
  }
  return [...values].sort((left, right) => left.localeCompare(right));
}

export function compareRuleCounts(primary, control) {
  const primaryCounts = primary?.fuse_scan?.findings_by_rule ?? {};
  const controlCounts = control?.fuse_scan?.findings_by_rule ?? {};
  const ruleIds = [...new Set([...Object.keys(primaryCounts), ...Object.keys(controlCounts)])].sort();
  return ruleIds.map((rule_id) => ({
    rule_id,
    primary_count: primaryCounts[rule_id] ?? 0,
    control_count: controlCounts[rule_id] ?? 0,
    changed: (primaryCounts[rule_id] ?? 0) !== (controlCounts[rule_id] ?? 0)
  }));
}
