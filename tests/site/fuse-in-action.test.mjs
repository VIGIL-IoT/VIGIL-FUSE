import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import {
  compareRuleCounts,
  filterCases,
  filterOptions,
  inspectPublicStrings,
  validateCase,
  validateIndex
} from "../../site/fuse-in-action/data.js";
import { corpusManifestSha256, escapeHtml, writeStaticCasePages } from "../../scripts/export_fuse_in_action.mjs";

const root = resolve(import.meta.dirname, "../..");
const dataRoot = join(root, "site/data/fuse-in-action");
const index = JSON.parse(await readFile(join(dataRoot, "index.json"), "utf8"));
const cases = await Promise.all(index.cases.map(async (entry) =>
  JSON.parse(await readFile(join(dataRoot, "cases", `${entry.case_id}.json`), "utf8"))
));
const byId = new Map(cases.map((item) => [item.case_id, item]));

test("every displayed report field is backed by canonical JSON, SARIF, and pinned provenance", () => {
  assert.equal(validateIndex(index), index);
  assert.deepEqual(index.provenance.recorded_case_ids, index.cases.map((item) => item.case_id));
  for (const item of cases) {
    assert.equal(validateCase(item), item, item.case_id);
    const canonical = item.report_preview.canonical_json;
    assert.equal(item.finding_count, canonical.findings.length, item.case_id);
    assert.deepEqual(item.findings, canonical.findings, item.case_id);
    assert.deepEqual(item.fuse_scan.summary, canonical.summary, item.case_id);
    assert.equal(item.fuse_scan.coverage_status, canonical.coverage.support.status, item.case_id);
    assert.equal(item.report_preview.sha256.length, 64, item.case_id);
    assert.equal(item.report_preview.sarif_sha256.length, 64, item.case_id);
    for (const finding of item.findings) {
      const reportFinding = canonical.findings.find((entry) => entry.id === finding.id);
      assert.ok(reportFinding, `${item.case_id} retains finding ID ${finding.id}`);
      assert.equal(finding.rule_id, reportFinding.rule_id);
      assert.equal(finding.severity, reportFinding.severity);
      assert.equal(finding.confidence, reportFinding.confidence);
    }
  }
});

test("case search and filters compose across corpus-derived fields", () => {
  const matching = filterCases(index.cases, {
    query: "TLS",
    language: "Python",
    category: "TLS & certificates",
    rule: "FUSE003",
    artifact_type: "Source",
    outcome: "CANDIDATE_FOUND",
    validation: "NOT VALIDATED"
  });
  assert.deepEqual(matching.map((item) => item.case_id), ["FUSE003-positive"]);
  assert.deepEqual(filterOptions(index.cases, "category"), index.filters.categories);
  assert.ok(filterOptions(index.cases, "analyzers").includes("github-actions-static"));
});

test("paired negative controls remove their positive signal rules without hiding partial candidates", () => {
  for (const item of cases.filter((entry) => entry.case_type === "negative")) {
    const signal = byId.get(item.related_case_id);
    assert.ok(signal, `${item.case_id} has its paired signal case`);
    const signalRules = Object.keys(signal.fuse_scan.findings_by_rule);
    assert.ok(signalRules.length > 0, `${signal.case_id} emitted the paired signal`);
    for (const rule of signalRules) assert.equal(item.fuse_scan.findings_by_rule[rule] ?? 0, 0, `${item.case_id} omits ${rule}`);
    if (item.expected_rule_id) assert.equal(item.fuse_scan.findings_by_rule[item.expected_rule_id] ?? 0, 0);
  }

  const hardwareSignal = byId.get("hardware-exposure");
  const hardwareControl = byId.get("hardware-safe-control");
  const differences = compareRuleCounts(hardwareSignal, hardwareControl);
  assert.ok(differences.some((entry) => entry.rule_id === "FUSE-HW-MEM-001" && entry.primary_count === 1 && entry.control_count === 1));
  assert.ok(differences.some((entry) => entry.changed));
  assert.equal(hardwareControl.outcome, "PARTIAL_ANALYSIS");
});

test("partial and absent formal evidence remain explicit", () => {
  const vex = byId.get("product-vex-import");
  assert.equal(vex.outcome, "PARTIAL_ANALYSIS");
  assert.equal(vex.finding_count, 0);
  assert.notEqual(vex.fuse_scan.exit_code, 0);
  assert.ok(vex.limitations.length > 0);
  assert.equal(index.summary.formal_case_count, 0);
  assert.equal(cases.some((item) => /formal/i.test(item.category)), false);
});

test("optional case fields may be absent without weakening required report data", () => {
  const copy = structuredClone(byId.get("FUSE003-positive"));
  delete copy.related_case_id;
  delete copy.expected_rule_id;
  delete copy.provenance.rule_version;
  assert.equal(validateCase(copy), copy);
});

test("pinned corpus manifest provenance is stable across checkout line endings", async () => {
  const manifest = await readFile(join(root, "reports/fuse-in-action/corpus-manifest.json"));
  const lf = Buffer.from(manifest.toString("utf8").replace(/\r\n?/g, "\n"), "utf8");
  const crlf = Buffer.from(lf.toString("utf8").replace(/\n/g, "\r\n"), "utf8");
  const digest = corpusManifestSha256(lf);
  assert.equal(corpusManifestSha256(crlf), digest);
  assert.equal(index.provenance.corpus_manifest_sha256, digest);
});

test("long source paths and evidence remain valid text", () => {
  const copy = structuredClone(byId.get("FUSE003-positive"));
  copy.source_files[0].path = `src/${"nested-".repeat(80)}client.py`;
  const longEvidence = "controlled evidence ".repeat(500);
  copy.findings[0].evidence = longEvidence;
  copy.report_preview.canonical_json.findings[0].evidence = longEvidence;
  assert.equal(validateCase(copy), copy);
  assert.equal(copy.findings[0].evidence.length, longEvidence.length);
});

test("public data rejects local paths, credential-shaped strings, unsupported claims, and unpinned links", () => {
  assert.ok(inspectPublicStrings({ note: "The model does not claim a confirmed vulnerability." }).length === 0);
  const localPath = structuredClone(byId.get("FUSE003-positive"));
  const userPath = ["C:", "Users", "operator", "private", "fixture.py"].join("\\");
  localPath.condition = `Source: ${userPath}`;
  assert.throws(() => validateCase(localPath), /local path or username/);

  const secret = structuredClone(byId.get("FUSE001-positive"));
  const token = "ghp_" + "A".repeat(32);
  secret.findings[0].evidence = token;
  secret.report_preview.canonical_json.findings[0].evidence = token;
  assert.throws(() => validateCase(secret), /secret-like value/);

  const claim = structuredClone(byId.get("FUSE003-positive"));
  claim.condition = "FUSE proves exploitability from this static signal.";
  assert.throws(() => validateCase(claim), /unsupported claim/);

  const unpinned = structuredClone(byId.get("FUSE003-positive"));
  unpinned.source_url = "https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/main/fixtures/example.py";
  assert.throws(() => validateCase(unpinned), /pinned corpus commit/);
});

test("hosted data verification checks out the exact pinned scanner and corpus revisions", async () => {
  const workflow = await readFile(new URL("../../.github/workflows/fuse-in-action-data.yml", import.meta.url), "utf8");
  assert.match(workflow, /fuse_sha=.*provenance\.json/);
  assert.match(workflow, /corpus_sha=.*provenance\.json/);
  assert.match(workflow, /ref: \$\{\{ steps\.provenance\.outputs\.fuse_sha \}\}/);
  assert.match(workflow, /ref: \$\{\{ steps\.provenance\.outputs\.corpus_sha \}\}/);
  assert.doesNotMatch(workflow, /ref: validation\/vulnerable-corpus/);
});

test("control counts, finding identity, and coverage mismatches fail closed", () => {
  const wrongCounts = structuredClone(byId.get("FUSE003-positive"));
  wrongCounts.fuse_scan.findings_by_rule.FUSE003 = 0;
  assert.throws(() => validateCase(wrongCounts), /Finding counts/);

  const wrongId = structuredClone(byId.get("FUSE003-positive"));
  wrongId.findings[0].id = "substituted";
  assert.throws(() => validateCase(wrongId), /match the canonical JSON/);

  const wrongCoverage = structuredClone(byId.get("FUSE003-positive"));
  wrongCoverage.fuse_scan.coverage_status = "partial";
  assert.throws(() => validateCase(wrongCoverage), /coverage must match/);
});

test("static case pages include fallback evidence, and all Vercel routes resolve to built pages", async () => {
  const output = await mkdtemp(join(tmpdir(), "fuse-in-action-site-"));
  try {
    for (const route of ["fuse-in-action", "fuse-in-action/all", "fuse-in-action/methodology"]) {
      const page = join(output, route, "index.html");
      await mkdir(join(output, route), { recursive: true });
      await writeFile(page, "<!doctype html><html><head></head><body></body></html>");
    }
    await writeStaticCasePages(output);
    assert.equal(index.cases.length, 15);
    for (const item of cases) {
      const page = await readFile(join(output, "fuse-in-action/cases", `${item.case_id}.html`), "utf8");
      assert.ok(page.includes(`<title>${escapeHtml(item.title)} | FUSE in Action</title>`));
      assert.ok(page.includes("<dt>Rule context</dt>"));
      assert.ok(page.includes("This list can include a case's expected rule and rules from its paired signal. The canonical report below lists findings emitted by this run."));
      assert.ok(page.includes(escapeHtml(item.outcome_label)));
      assert.ok(page.includes(escapeHtml(item.finding_summary)));
      assert.ok(page.includes(escapeHtml(item.condition)));
      assert.ok(page.includes(escapeHtml(item.evidence.observed.length
        ? item.evidence.observed.map((entry) => `${entry.file ?? "location not recorded"}${entry.start_line ? `:${entry.start_line}` : ""}: ${entry.text}`).join(" · ")
        : `No candidate evidence was emitted. Coverage: ${item.fuse_scan.coverage_status}; scan exit code: ${item.fuse_scan.exit_code}.`)));
      assert.ok(page.includes(escapeHtml(item.limitations.join(" · "))));
      assert.ok(page.includes("/fuse-in-action/action.js"));
    }
    const generatedAll = await readFile(join(output, "fuse-in-action/all/index.html"), "utf8");
    const all = await readFile(join(root, "site/fuse-in-action/all/index.html"), "utf8");
    const methodology = await readFile(join(output, "fuse-in-action/methodology/index.html"), "utf8");
    assert.ok(all.includes("<label>Rule context<select id=\"filter-rule\"><option value=\"\">All rules</option></select></label>"));
    assert.ok(all.includes("Rule context can include a case's expected rule and rules from its paired signal; the finding count and report show what this run emitted."));
    assert.ok(all.includes("<th scope=\"col\">Rule context</th>"));
    assert.ok(generatedAll.includes("/fuse-in-action/action.css"));
    assert.ok(methodology.includes("/fuse-in-action/action.js"));
    const vercel = JSON.parse(await readFile(join(root, "vercel.json"), "utf8"));
    assert.ok(vercel.rewrites.some((entry) => entry.source === "/fuse-in-action/all"));
    assert.ok(vercel.rewrites.some((entry) => entry.source === "/fuse-in-action/methodology"));
    assert.ok(vercel.rewrites.some((entry) => entry.source === "/fuse-in-action/:caseId"));
  } finally {
    await rm(output, { recursive: true, force: true });
  }
});

test("static interpolation and interactive rendering do not parse scenario data as HTML", async () => {
  assert.equal(escapeHtml(`<script>alert("x")</script>`), "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
  const action = await readFile(join(root, "site/fuse-in-action/action.js"), "utf8");
  assert.match(action, /lineText\.matchAll\(pattern\)/);
  assert.match(action, /renderTokenizedLine\(row, lineData\.text, source\.language\)/);
  assert.match(action, /\.textContent\s*=\s*String\(text\)/);
  assert.doesNotMatch(action, /\.innerHTML\s*=/);
  assert.match(action, /aria-expanded/);
  assert.match(action, /renderControlComparison/);
  assert.match(action, /The paired case still emits candidates\. Its analysis is partial, so compare only the recorded rule counts shown\./);
  assert.doesNotMatch(action, /candidate under a different rule/);
  assert.match(action, /SECURITY-RELEVANT CANDIDATE/);
  assert.match(action, /NOT A CONFIRMED VULNERABILITY/);
  assert.match(action, /item\.fuse_scan\.exit_code !== 0/);
});
