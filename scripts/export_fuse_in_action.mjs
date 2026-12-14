import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { join, resolve } from "node:path";

import { validateCase } from "../site/fuse-in-action/data.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SNAPSHOT_ROOT = resolve(ROOT, "reports/fuse-in-action");
const RECORDED_ROOT = resolve(SNAPSHOT_ROOT, "recorded");
const DATA_ROOT = resolve(ROOT, "site/data/fuse-in-action");
const CASE_DATA_ROOT = resolve(DATA_ROOT, "cases");
const PUBLIC_REPORTS_ROOT = resolve(DATA_ROOT, "reports");
const EXPECTED_REPORTS = ["findings.json", "findings.sarif", "findings.txt", "FUSE_SCAN_PROVENANCE.json"];
const TOUR_IDS = ["FUSE001-positive", "github-actions-positive", "rtl-native-positive", "product-vex-import"];

const readJson = async (path) => JSON.parse(await readFile(path, "utf8"));
const sha256 = (value) => createHash("sha256").update(value).digest("hex");
export function corpusManifestSha256(bytes) {
  const canonicalBytes = Buffer.from(bytes.toString("utf8").replace(/\r\n?/g, "\n"), "utf8");
  return sha256(canonicalBytes);
}
const canonicalJson = (value) => `${JSON.stringify(value, null, 2)}\n`;
const unique = (values) => [...new Set(values.filter((value) => typeof value === "string" && value))];

function sortCounts(value) {
  return Object.fromEntries(Object.entries(value ?? {}).sort(([left], [right]) => left.localeCompare(right)));
}

function countFindings(findings) {
  return sortCounts((findings ?? []).reduce((counts, finding) => {
    if (finding.rule_id) counts[finding.rule_id] = (counts[finding.rule_id] ?? 0) + 1;
    return counts;
  }, {}));
}

function publicFixtureUrl(corpusSha, fixturePath, filePath = "") {
  const path = [fixturePath, filePath].filter(Boolean).join("/").replaceAll("\\", "/");
  return `https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/${corpusSha}/${path}`;
}

function getSourceLanguage(sourceFiles) {
  const languages = unique(sourceFiles.map((item) => item.language));
  return languages.length ? languages.join(" / ") : "Artifact metadata";
}

function outcomeFor(manifestCase, report, record) {
  const findings = report.findings ?? [];
  const analyzers = report.coverage?.analyzers ?? [];
  const supportStatus = report.coverage?.support?.status ?? "unknown";
  const incomplete = supportStatus === "partial"
    || supportStatus === "unavailable"
    || record.exit_code !== 0
    || analyzers.some((item) => ["partial", "unavailable", "timed_out", "failed"].includes(item.status));
  if (manifestCase.case_type === "partial") return "PARTIAL_ANALYSIS";
  if (findings.length) return "CANDIDATE_FOUND";
  return incomplete ? "PARTIAL_ANALYSIS" : "NO_CORRESPONDING_CANDIDATE";
}

function outcomeLabel(outcome) {
  return {
    CANDIDATE_FOUND: "Candidate found",
    NO_CORRESPONDING_CANDIDATE: "No corresponding candidate",
    PARTIAL_ANALYSIS: "Partial analysis",
    ABSTAINED: "Unable to determine",
    UNSUPPORTED: "Unsupported"
  }[outcome] ?? "Recorded result";
}

function validationState(findings, supportStatus, exitCode) {
  if (findings.length) {
    const states = unique(findings.map((finding) => finding.validation_status));
    if (states.includes("not-validated")) return "NOT VALIDATED";
    return states.join(" / ").toUpperCase() || "NOT RECORDED";
  }
  if (supportStatus === "partial" || supportStatus === "unavailable" || exitCode !== 0) return "INCOMPLETE";
  return "NO CANDIDATE";
}

function categoryArtifactType(category) {
  if (category === "GitHub Actions") return "Workflow";
  if (category === "Hardware & KiCad") return "Hardware design";
  if (category === "Build configuration") return "Build metadata";
  if (category === "RTL & SystemVerilog") return "RTL";
  if (category === "Dependencies & product context") return "Dependency context";
  return "Source";
}

function relevantReportContext(report) {
  const fields = [
    "project_identity",
    "project_inventory",
    "software_security",
    "github_actions",
    "build_context",
    "hardware_inventory",
    "hardware_netlist",
    "hardware_bom",
    "product_context",
    "provenance",
    "project_context"
  ];
  return Object.fromEntries(fields.filter((field) => report[field] && Object.keys(report[field]).length).map((field) => [field, report[field]]));
}

function limitationsFor(manifestCase, report, findings) {
  const values = [manifestCase.notes, ...(report.coverage?.support?.limitations ?? [])];
  for (const finding of findings) {
    if (finding.applicability === "unknown") values.push("Finding applicability is unknown in the recorded report.");
    if (finding.validation_status === "not-validated") values.push("This finding has no stronger validation result in the recorded run.");
  }
  if (!findings.length && report.coverage?.support?.status === "partial") {
    values.push("No finding does not resolve the analyzer coverage gap.");
  }
  return unique(values);
}

function sourceUrlFor(source, fixture, corpusSha) {
  const line = source.highlighted_lines?.[0];
  return `${publicFixtureUrl(corpusSha, fixture, source.path)}${line ? `#L${line}` : ""}`;
}

async function readSnapshot() {
  const [manifestBytes, manifest, provenance, curation] = await Promise.all([
    readFile(join(SNAPSHOT_ROOT, "corpus-manifest.json")),
    readJson(join(SNAPSHOT_ROOT, "corpus-manifest.json")),
    readJson(join(SNAPSHOT_ROOT, "provenance.json")),
    readJson(join(SNAPSHOT_ROOT, "curation.json"))
  ]);
  if (provenance.schema_version !== "fuse_in_action_snapshot_v1") throw new Error("Unsupported recorded snapshot schema.");
  if (provenance.corpus_manifest_sha256 !== corpusManifestSha256(manifestBytes)) {
    throw new Error("FUSE IN ACTION DATA REFRESH REQUIRED: pinned manifest digest differs from the recorded provenance.");
  }
  if (provenance.corpus_sha !== manifest.origin?.corpus_sha && manifest.origin?.corpus_sha) {
    throw new Error("FUSE IN ACTION DATA REFRESH REQUIRED: corpus commit disagrees with manifest provenance.");
  }
  if (curation.schema_version !== "fuse_in_action_curation_v1") throw new Error("Unsupported scenario curation schema.");
  const manifestCases = new Map(manifest.cases.map((item) => [item.case_id, item]));
  const curationIds = curation.cases.map((item) => item.case_id);
  if (new Set(curationIds).size !== curationIds.length) throw new Error("Duplicate case ID in curated scenario set.");
  if (provenance.recorded_case_ids.length !== curationIds.length || curationIds.some((id) => !provenance.recorded_case_ids.includes(id))) {
    throw new Error("Recorded case IDs do not match the curated scenario set.");
  }
  return { manifest, manifestBytes, manifestCases, provenance, curation };
}

async function buildCase(snapshot, curated) {
  const { manifestCases, provenance } = snapshot;
  const manifestCase = manifestCases.get(curated.case_id);
  if (!manifestCase) throw new Error(`Curated case ${curated.case_id} is missing from the pinned corpus manifest.`);
  const recordDirectory = join(RECORDED_ROOT, curated.case_id);
  const [record, report, sarif, textReport, sourceFiles] = await Promise.all([
    readJson(join(recordDirectory, "record.json")),
    readJson(join(recordDirectory, "findings.json")),
    readJson(join(recordDirectory, "findings.sarif")),
    readFile(join(recordDirectory, "findings.txt"), "utf8"),
    readJson(join(recordDirectory, "source.json"))
  ]);
  if (record.case_id !== curated.case_id) throw new Error(`Recorded result ID mismatch for ${curated.case_id}.`);
  if (record.corpus_sha !== provenance.corpus_sha || record.fuse_sha !== provenance.fuse_sha || record.fuse_version !== provenance.fuse_version) {
    throw new Error(`Recorded provenance mismatch for ${curated.case_id}.`);
  }
  const expectedArtifactHashes = record.artifacts ?? {};
  for (const filename of EXPECTED_REPORTS) {
    const bytes = await readFile(join(recordDirectory, filename));
    if (expectedArtifactHashes[filename] !== sha256(bytes)) throw new Error(`Recorded artifact digest mismatch for ${curated.case_id}/${filename}.`);
  }

  const findings = report.findings ?? [];
  const observedCounts = countFindings(findings);
  if (JSON.stringify(observedCounts) !== JSON.stringify(sortCounts(manifestCase.expected?.findings_by_rule ?? {}))) {
    throw new Error(`FUSE IN ACTION DATA REFRESH REQUIRED: ${curated.case_id} report findings differ from the protected expected manifest.`);
  }
  if (JSON.stringify(observedCounts) !== JSON.stringify(sortCounts(record.findings_by_rule ?? {}))) {
    throw new Error(`Recorded finding counts disagree for ${curated.case_id}.`);
  }
  const sarifResults = sarif.runs?.[0]?.results ?? [];
  const sarifCounts = countFindings(sarifResults.map((item) => ({ rule_id: item.ruleId })));
  if (JSON.stringify(sarifCounts) !== JSON.stringify(observedCounts)) throw new Error(`SARIF and canonical JSON findings differ for ${curated.case_id}.`);

  const source = sourceFiles.map((item) => ({
    ...item,
    source_url: sourceUrlFor(item, manifestCase.fixture, provenance.corpus_sha)
  }));
  const ruleIds = unique([
    ...findings.map((item) => item.rule_id),
    manifestCase.rule_id,
    ...(curated.related_case_id ? manifestCases.get(curated.related_case_id)?.expected?.findings?.map((item) => item.rule_id) ?? [] : [])
  ]).sort();
  const ruleVersions = unique([
    ...findings.map((item) => item.rule_version),
    manifestCase.rule_version
  ]).sort();
  const analyzers = unique((report.coverage?.analyzers ?? [])
    .filter((item) => item.status !== "skipped")
    .map((item) => item.name)).sort();
  const support = report.coverage?.support ?? {};
  const coverageState = support.status ?? "unknown";
  const outcome = outcomeFor(manifestCase, report, record);
  const artifactType = categoryArtifactType(curated.category);
  const caseData = {
    schema_version: "fuse_in_action_case_v1",
    case_id: curated.case_id,
    title: curated.title,
    category: curated.category,
    language: getSourceLanguage(source),
    artifact_type: artifactType,
    featured: snapshot.curation.featured_case_ids.includes(curated.case_id),
    case_type: manifestCase.case_type,
    expected_rule_id: manifestCase.rule_id ?? null,
    expected_signal: manifestCase.expected_signal,
    outcome,
    outcome_label: outcomeLabel(outcome),
    related_case_id: curated.related_case_id ?? null,
    condition: manifestCase.notes,
    rule_ids: ruleIds,
    rule_versions: ruleVersions,
    analyzers,
    finding_count: findings.length,
    finding_summary: findings.length ? unique(findings.map((item) => item.title)).join("; ") : "No finding was emitted for the selected rule evaluation.",
    source_url: source[0]?.source_url ?? publicFixtureUrl(provenance.corpus_sha, manifestCase.fixture),
    repository_view: {
      fixture_path: manifestCase.fixture,
      tree: (manifestCase.fixture_files ?? []).map((file) => {
        const relativePath = typeof file === "string" ? file : file.path;
        const fullPath = `${manifestCase.fixture}/${relativePath}`.replaceAll("\\", "/");
        return {
          path: relativePath,
          sha256: typeof file === "object" ? file.sha256 ?? null : null,
          highlighted: source.some((entry) => entry.path === relativePath),
          source_url: publicFixtureUrl(provenance.corpus_sha, manifestCase.fixture, relativePath)
        };
      })
    },
    source_files: source,
    fuse_scan: {
      target_label: report.target,
      profile: report.scan?.profile ?? report.scan?.configuration?.profile ?? null,
      summary: report.summary,
      coverage_status: coverageState,
      support,
      analyzer_statuses: report.coverage?.analyzers ?? [],
      findings_by_rule: observedCounts,
      exit_code: record.exit_code
    },
    findings,
    evidence: {
      observed: findings.map((item) => ({
        finding_id: item.id,
        rule_id: item.rule_id,
        file: item.location?.file ?? null,
        start_line: item.location?.start_line ?? null,
        text: item.evidence ?? ""
      })),
      interpretation: findings.map((item) => ({
        finding_id: item.id,
        explanation: item.explanation ?? "",
        potential_impact: item.potential_impact ?? "",
        remediation: item.remediation ?? ""
      }))
    },
    context: {
      applicability: findings.map((item) => ({
        finding_id: item.id,
        applicability: item.applicability ?? "not-recorded",
        validation_method: item.validation_method ?? "not-recorded",
        validation_status: item.validation_status ?? "not-recorded"
      })),
      report_context: relevantReportContext(report)
    },
    validation: {
      state: validationState(findings, coverageState, record.exit_code),
      findings: findings.map((item) => ({
        finding_id: item.id,
        method: item.validation_method ?? "not-recorded",
        status: item.validation_status ?? "not-recorded"
      })),
      analyzer_coverage: coverageState
    },
    limitations: limitationsFor(manifestCase, report, findings),
    report_preview: {
      canonical_json: report,
      sarif,
      text: textReport,
      sha256: record.artifacts["findings.json"],
      sarif_sha256: record.artifacts["findings.sarif"],
      downloads: {
        json: `/data/fuse-in-action/reports/${curated.case_id}/findings.json`,
        sarif: `/data/fuse-in-action/reports/${curated.case_id}/findings.sarif`,
        text: `/data/fuse-in-action/reports/${curated.case_id}/findings.txt`
      }
    },
    provenance: {
      fuse_version: provenance.fuse_version,
      fuse_sha: provenance.fuse_sha,
      fuse_source_url: `https://github.com/VIGIL-IoT/VIGIL-FUSE/tree/${provenance.fuse_sha}`,
      corpus_branch: provenance.corpus_branch,
      corpus_version: provenance.corpus_version,
      corpus_sha: provenance.corpus_sha,
      corpus_manifest_sha256: provenance.corpus_manifest_sha256,
      case_id: curated.case_id,
      rule_version: ruleVersions.join(", ") || null,
      result_sha256: record.artifacts["findings.json"],
      sarif_sha256: record.artifacts["findings.sarif"],
      source_url: publicFixtureUrl(provenance.corpus_sha, manifestCase.fixture)
    }
  };
  validateCase(caseData);
  return caseData;
}

function makeIndex(snapshot, cases) {
  const allRuleIds = unique(cases.flatMap((item) => item.rule_ids));
  const allAnalyzers = unique(cases.flatMap((item) => item.analyzers));
  const categories = unique(cases.map((item) => item.category)).sort();
  const languages = unique(cases.map((item) => item.language)).sort();
  const outcomes = unique(cases.map((item) => item.outcome)).sort();
  const validationStates = unique(cases.map((item) => item.validation.state)).sort();
  const artifactTypes = unique(cases.map((item) => item.artifact_type)).sort();
  return {
    schema_version: "fuse_in_action_index_v1",
    provenance: {
      fuse_version: snapshot.provenance.fuse_version,
      fuse_sha: snapshot.provenance.fuse_sha,
      corpus_branch: snapshot.provenance.corpus_branch,
      corpus_version: snapshot.provenance.corpus_version,
      corpus_sha: snapshot.provenance.corpus_sha,
      corpus_manifest_sha256: snapshot.provenance.corpus_manifest_sha256,
      recorded_case_ids: snapshot.provenance.recorded_case_ids,
      corpus_source_url: `https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/${snapshot.provenance.corpus_sha}/CORPUS_MANIFEST.json`
    },
    corpus_case_count: snapshot.manifest.cases.length,
    featured_case_ids: snapshot.curation.featured_case_ids,
    guided_tour_case_ids: TOUR_IDS,
    summary: {
      recorded_scenario_count: cases.length,
      corpus_case_count: snapshot.manifest.cases.length,
      rule_count: allRuleIds.length,
      analyzer_count: allAnalyzers.length,
      positive_control_count: cases.filter((item) => item.case_type === "positive").length,
      negative_control_count: cases.filter((item) => item.case_type === "negative").length,
      abstention_count: cases.filter((item) => item.outcome === "ABSTAINED" || item.outcome === "UNSUPPORTED").length,
      partial_case_count: cases.filter((item) => item.outcome === "PARTIAL_ANALYSIS" || item.fuse_scan.coverage_status === "partial").length,
      partial_or_incomplete_count: cases.filter((item) => item.outcome === "PARTIAL_ANALYSIS" || item.fuse_scan.coverage_status !== "completed").length,
      formal_case_count: snapshot.manifest.capabilities.filter((item) => item.classification === "FORMAL_VALIDATOR" && item.case_ids?.length).reduce((count, item) => count + item.case_ids.length, 0)
    },
    filters: { categories, languages, analyzers: allAnalyzers.sort(), rule_ids: allRuleIds.sort(), outcomes, validation_states: validationStates, artifact_types: artifactTypes },
    cases: cases.map((item) => ({
      case_id: item.case_id,
      title: item.title,
      category: item.category,
      language: item.language,
      artifact_type: item.artifact_type,
      rule_ids: item.rule_ids,
      analyzers: item.analyzers,
      outcome: item.outcome,
      outcome_label: item.outcome_label,
      coverage_status: item.fuse_scan.coverage_status,
      validation_state: item.validation.state,
      finding_count: item.finding_count,
      featured: item.featured,
      case_type: item.case_type,
      related_case_id: item.related_case_id,
      source_url: item.source_url
    }))
  };
}

export async function buildDataset() {
  const snapshot = await readSnapshot();
  const cases = [];
  for (const curated of snapshot.curation.cases) cases.push(await buildCase(snapshot, curated));
  const caseIds = new Set(cases.map((item) => item.case_id));
  for (const item of cases) {
    if (item.related_case_id && !caseIds.has(item.related_case_id)) throw new Error(`Missing paired control for ${item.case_id}.`);
  }
  for (const item of snapshot.curation.featured_case_ids) {
    if (!caseIds.has(item)) throw new Error(`Featured case ${item} is missing from recorded data.`);
  }
  for (const item of TOUR_IDS) {
    if (!caseIds.has(item)) throw new Error(`Guided tour case ${item} is missing from recorded data.`);
  }
  const index = makeIndex(snapshot, cases);
  return { index, cases };
}

function assertPairedControls(cases) {
  const byId = new Map(cases.map((item) => [item.case_id, item]));
  for (const item of cases) {
    if (!item.related_case_id) continue;
    const paired = byId.get(item.related_case_id);
    if (!paired || paired.related_case_id !== item.case_id) throw new Error(`Unpaired comparison metadata for ${item.case_id}.`);
    const expected = snapshotCaseExpectation(item.case_id, item);
    const control = snapshotCaseExpectation(paired.case_id, paired);
    const changedRuleIds = Object.keys(expected).filter((rule) => (expected[rule] ?? 0) !== (control[rule] ?? 0));
    if (item.case_type === "positive" && changedRuleIds.length === 0) {
      throw new Error(`Paired positive case ${item.case_id} has no measured rule-count difference.`);
    }
    if (item.case_type === "negative") {
      const signal = item.case_type === "negative" ? paired : item;
      const signalRules = Object.entries(signal.fuse_scan.findings_by_rule)
        .filter(([, count]) => count > 0)
        .map(([rule]) => rule);
      if (signalRules.some((rule) => (item.fuse_scan.findings_by_rule[rule] ?? 0) > 0)) {
        throw new Error(`Negative control ${item.case_id} still emits a rule observed in its paired signal case.`);
      }
    }
  }
}

function snapshotCaseExpectation(_caseId, item) {
  return item.fuse_scan.findings_by_rule ?? {};
}

function assertFreshCorpusCommit(provenance, corpusRoot) {
  if (!corpusRoot) return;
  const resolved = resolve(corpusRoot);
  const commit = execFileSync("git", ["-C", resolved, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  if (commit !== provenance.corpus_sha) {
    throw new Error(`FUSE IN ACTION DATA REFRESH REQUIRED: pinned corpus ${provenance.corpus_sha} differs from checked out corpus ${commit}.`);
  }
}

export async function validateGeneratedData(options = {}) {
  const { index, cases } = await buildDataset();
  assertPairedControls(cases);
  assertFreshCorpusCommit(index.provenance, options.corpusRoot);
  const expectedIndex = canonicalJson(index);
  const storedIndex = await readFile(join(DATA_ROOT, "index.json"), "utf8");
  if (storedIndex !== expectedIndex) throw new Error("FUSE IN ACTION DATA REFRESH REQUIRED: site case index is stale.");
  const expectedIds = new Set(cases.map((item) => item.case_id));
  for (const item of cases) {
    const expected = canonicalJson(item);
    const path = join(CASE_DATA_ROOT, `${item.case_id}.json`);
    const actual = await readFile(path, "utf8");
    if (actual !== expected) throw new Error(`FUSE IN ACTION DATA REFRESH REQUIRED: ${item.case_id} site data is stale.`);
  }
  const files = await readdir(CASE_DATA_ROOT);
  const unexpected = files.filter((name) => name.endsWith(".json") && !expectedIds.has(name.slice(0, -5)));
  if (unexpected.length) throw new Error(`Unexpected generated case files: ${unexpected.join(", ")}.`);
  for (const item of cases) {
    const sourceDir = join(RECORDED_ROOT, item.case_id);
    const destinationDir = join(PUBLIC_REPORTS_ROOT, item.case_id);
    for (const name of ["findings.json", "findings.sarif", "findings.txt"]) {
      const [source, destination] = await Promise.all([
        readFile(join(sourceDir, name)),
        readFile(join(destinationDir, name))
      ]);
      if (!source.equals(destination)) throw new Error(`FUSE IN ACTION DATA REFRESH REQUIRED: public ${item.case_id}/${name} differs from the recorded artifact.`);
    }
  }
  return { index, cases };
}

export async function writeGeneratedData() {
  const { index, cases } = await buildDataset();
  assertPairedControls(cases);
  await mkdir(CASE_DATA_ROOT, { recursive: true });
  await mkdir(PUBLIC_REPORTS_ROOT, { recursive: true });
  await writeFile(join(DATA_ROOT, "index.json"), canonicalJson(index), "utf8");
  for (const item of cases) {
    await writeFile(join(CASE_DATA_ROOT, `${item.case_id}.json`), canonicalJson(item), "utf8");
    const sourceDir = join(RECORDED_ROOT, item.case_id);
    const destinationDir = join(PUBLIC_REPORTS_ROOT, item.case_id);
    await mkdir(destinationDir, { recursive: true });
    for (const name of ["findings.json", "findings.sarif", "findings.txt"]) {
      await writeFile(join(destinationDir, name), await readFile(join(sourceDir, name)));
    }
  }
  console.log(`Exported ${cases.length} FUSE in Action cases from ${index.provenance.corpus_sha}.`);
}

export function escapeHtml(value) {
  return String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

export async function writeStaticCasePages(distRoot) {
  const { cases } = await validateGeneratedData();
  const templatePath = resolve(ROOT, "scripts/templates/fuse-in-action-case.html");
  const template = await readFile(templatePath, "utf8");
  const pagesRoot = resolve(distRoot, "fuse-in-action/cases");
  await mkdir(pagesRoot, { recursive: true });
  for (const item of cases) {
    const source = item.source_files[0];
    const staticValues = {
      "{{CASE_ID}}": item.case_id,
      "{{CASE_TITLE}}": item.title,
      "{{CASE_CATEGORY}}": item.category,
      "{{CASE_DESCRIPTION}}": item.finding_summary,
      "{{CASE_RULE}}": item.rule_ids.join(", ") || "No rule finding",
      "{{CASE_OUTCOME}}": item.outcome_label,
      "{{CASE_NOTE}}": item.condition,
      "{{CASE_EVIDENCE}}": item.evidence.observed.length
        ? item.evidence.observed.map((entry) => `${entry.file ?? "location not recorded"}${entry.start_line ? `:${entry.start_line}` : ""}: ${entry.text}`).join(" · ")
        : `No candidate evidence was emitted. Coverage: ${item.fuse_scan.coverage_status}; scan exit code: ${item.fuse_scan.exit_code}.`,
      "{{CASE_LIMITATIONS}}": item.limitations.join(" · "),
      "{{CASE_SOURCE_PATH}}": source?.path ?? item.repository_view.fixture_path,
      "{{CASE_SOURCE_URL}}": source?.source_url ?? item.provenance.source_url
    };
    let html = template;
    for (const [placeholder, value] of Object.entries(staticValues)) html = html.replaceAll(placeholder, escapeHtml(value));
    const destination = join(pagesRoot, `${item.case_id}.html`);
    await writeFile(destination, html, "utf8");
  }
  for (const page of [
    join(distRoot, "fuse-in-action/index.html"),
    join(distRoot, "fuse-in-action/all/index.html"),
    join(distRoot, "fuse-in-action/methodology/index.html")
  ]) {
    let html = await readFile(page, "utf8");
    if (!html.includes("/fuse-in-action/action.css")) html = html.replace("</head>", '    <link rel="stylesheet" href="/fuse-in-action/action.css">\n  </head>');
    if (!html.includes("/fuse-in-action/action.js")) html = html.replace("</body>", '    <script type="module" src="/fuse-in-action/action.js"></script>\n  </body>');
    await writeFile(page, html, "utf8");
  }
  const assetRoot = resolve(distRoot, "fuse-in-action");
  await mkdir(assetRoot, { recursive: true });
  for (const name of ["action.js", "action.css", "data.js"]) {
    await writeFile(join(assetRoot, name), await readFile(resolve(ROOT, `site/fuse-in-action/${name}`)));
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === "--write") {
    await writeGeneratedData();
  } else if (args[0] === "--check") {
    const corpusIndex = args.indexOf("--corpus-root");
    const corpusRoot = corpusIndex >= 0 ? args[corpusIndex + 1] : undefined;
    const { index, cases } = await validateGeneratedData({ corpusRoot });
    console.log(`Validated ${cases.length} FUSE in Action cases; corpus has ${index.corpus_case_count} cases.`);
  } else {
    throw new Error("Usage: node scripts/export_fuse_in_action.mjs --write | --check [--corpus-root PATH]");
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
