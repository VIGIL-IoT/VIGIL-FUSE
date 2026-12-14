import { compareRuleCounts, filterCases, filterOptions, validateCase, validateIndex } from "./data.js";

const DATA_ROOT = "/data/fuse-in-action";
const GUIDE_STEPS = [
  { id: "FUSE001-positive", stage: "Source signal", note: "A native rule records bounded source evidence." },
  { id: "github-actions-positive", stage: "Workflow context", note: "The workflow analyzer keeps trigger and checkout context with its candidates." },
  { id: "rtl-native-positive", stage: "Partial RTL analysis", note: "A structural candidate remains partial because the parser path is a fallback." },
  { id: "product-vex-import", stage: "Incomplete advisory coverage", note: "Unavailable optional analysis stays visible in the report." }
];

function element(tag, className, text) {
  const result = document.createElement(tag);
  if (className) result.className = className;
  if (text !== undefined && text !== null) result.textContent = String(text);
  return result;
}

function link(href, text, className = "") {
  const result = element("a", className, text);
  result.href = href;
  return result;
}

function reportUrl(id) {
  return `${DATA_ROOT}/cases/${encodeURIComponent(id)}.json`;
}

async function loadJson(url) {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`Could not load recorded data (${response.status}).`);
  return response.json();
}

async function loadIndex() {
  return validateIndex(await loadJson(`${DATA_ROOT}/index.json`));
}

function resultClass(outcome) {
  if (outcome === "CANDIDATE_FOUND") return "state-candidate";
  if (outcome === "NO_CORRESPONDING_CANDIDATE") return "state-no-candidate";
  if (outcome === "UNSUPPORTED") return "state-unavailable";
  return "state-partial";
}

function stateTag(outcome, label) {
  return element("span", `state-tag ${resultClass(outcome)}`, label);
}

function cardFor(item) {
  const card = link(`/fuse-in-action/${encodeURIComponent(item.case_id)}`, "", "action-card action-card-link");
  const top = element("div", "action-card-top");
  top.append(element("span", "", item.category), stateTag(item.outcome, item.outcome_label));
  card.append(top, element("h3", "", item.title));
  card.append(element("p", "", `${item.language} · Rule context: ${item.rule_ids.join(", ") || "none recorded"}`));
  card.append(element("p", "", item.finding_count ? `${item.finding_count} recorded finding${item.finding_count === 1 ? "" : "s"}.` : "No finding was emitted for the selected evaluation."));
  const meta = element("div", "action-card-meta");
  meta.append(element("span", "", item.analyzers[0] ?? "Analyzer not recorded"));
  meta.append(element("span", "", `Coverage ${item.coverage_status}`));
  meta.append(element("span", "", item.validation_state));
  card.append(meta);
  return card;
}

function showLoadError(container, error) {
  container.replaceChildren(element("p", "action-loading", `Recorded data could not be displayed. ${error.message}`));
}

function setStat(name, value) {
  const target = document.querySelector(`[data-stat="${name}"]`);
  if (target) target.textContent = String(value);
}

function renderStats(index) {
  setStat("scenario-count", index.summary.recorded_scenario_count);
  setStat("rule-count", index.summary.rule_count);
  setStat("analyzer-count", index.summary.analyzer_count);
  setStat("control-count", index.summary.negative_control_count);
  setStat("partial-count", index.summary.partial_or_incomplete_count);
  setStat("abstention-count", index.summary.abstention_count);
  setStat("fuse-version", `FUSE ${index.provenance.fuse_version}`);
  setStat("candidate-count", `${index.cases.filter((item) => item.outcome === "CANDIDATE_FOUND").length} candidate cases`);
}

function renderGallery(index) {
  renderStats(index);
  const featureRoot = document.querySelector("#featured-cases");
  const featured = index.featured_case_ids.map((id) => index.cases.find((item) => item.case_id === id)).filter(Boolean);
  featureRoot.replaceChildren(...featured.map(cardFor));
  const tourRoot = document.querySelector("#guided-tour");
  const tourItems = GUIDE_STEPS.map((step, indexInTour) => {
    const item = index.cases.find((scenario) => scenario.case_id === step.id);
    if (!item) return null;
    const row = element("li");
    const anchor = link(`/fuse-in-action/${encodeURIComponent(item.case_id)}`, "", "");
    anchor.append(element("span", "", `STEP 0${indexInTour + 1} · ${step.stage.toUpperCase()}`));
    anchor.append(element("b", "", item.title));
    anchor.append(element("small", "", step.note));
    row.append(anchor);
    return row;
  }).filter(Boolean);
  tourRoot.replaceChildren(...tourItems);
}

function appendOptions(select, values) {
  for (const value of values) {
    const option = element("option", "", value);
    option.value = value;
    select.append(option);
  }
}

function renderAllCases(index) {
  const selectors = [
    ["filter-language", "language"],
    ["filter-category", "category"],
    ["filter-analyzer", "analyzers"],
    ["filter-rule", "rule_ids"],
    ["filter-artifact", "artifact_type"],
    ["filter-outcome", "outcome"],
    ["filter-validation", "validation_state"]
  ];
  for (const [id, field] of selectors) {
    const select = document.getElementById(id);
    appendOptions(select, filterOptions(index.cases, field));
  }
  const search = document.getElementById("case-search");
  const count = document.getElementById("case-result-count");
  const body = document.getElementById("case-table-body");
  const update = () => {
    const matches = filterCases(index.cases, {
      query: search.value,
      language: document.getElementById("filter-language").value,
      category: document.getElementById("filter-category").value,
      analyzer: document.getElementById("filter-analyzer").value,
      rule: document.getElementById("filter-rule").value,
      artifact_type: document.getElementById("filter-artifact").value,
      outcome: document.getElementById("filter-outcome").value,
      validation: document.getElementById("filter-validation").value
    });
    count.textContent = `${matches.length} of ${index.cases.length} recorded cases`;
    if (!matches.length) {
      const row = element("tr");
      const cell = element("td", "", "No recorded cases match these filters.");
      cell.colSpan = 8;
      row.append(cell);
      body.replaceChildren(row);
      return;
    }
    body.replaceChildren(...matches.map((item) => {
      const row = element("tr");
      const caseCell = element("td");
      caseCell.append(link(`/fuse-in-action/${encodeURIComponent(item.case_id)}`, item.title));
      caseCell.append(element("div", "table-case-id", item.case_id));
      row.append(caseCell);
      row.append(element("td", "", item.rule_ids.join(", ") || "None recorded"));
      row.append(element("td", "", item.category));
      row.append(element("td", "", item.analyzers.join(", ") || "Not recorded"));
      const outcomeCell = element("td");
      outcomeCell.append(stateTag(item.outcome, item.outcome_label));
      row.append(outcomeCell);
      row.append(element("td", "", item.coverage_status));
      row.append(element("td", "", item.validation_state));
      row.append(element("td", "", index.provenance.fuse_version));
      return row;
    }));
  };
  search.addEventListener("input", update);
  for (const [id] of selectors) document.getElementById(id).addEventListener("change", update);
  update();
}

function renderMethodology(index) {
  const linkElement = document.getElementById("corpus-source-link");
  linkElement.href = index.provenance.corpus_source_url;
  const provenance = document.getElementById("fuse-provenance");
  provenance.textContent = `FUSE ${index.provenance.fuse_version} · ${index.provenance.fuse_sha} · corpus ${index.provenance.corpus_version} · ${index.provenance.corpus_sha}`;
  const scope = document.getElementById("method-scope-list");
  scope.replaceChildren(...[
    ["Recorded scenarios", index.summary.recorded_scenario_count],
    ["Corpus cases", index.corpus_case_count],
    ["Corpus version", index.provenance.corpus_version],
    ["FUSE version", index.provenance.fuse_version]
  ].map(([label, value]) => {
    const row = element("div");
    row.append(element("dt", "", label), element("dd", "", value));
    return row;
  }));
}

function renderTokenizedLine(line, lineText, language) {
  const pattern = /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*|#.*|\b(?:const|let|var|if|else|return|def|class|true|false|null|always|assign|module|endmodule|input|output|on|uses|run|with|jobs|steps)\b|\b\d+\b)/gi;
  let cursor = 0;
  for (const match of lineText.matchAll(pattern)) {
    const text = match[0];
    const start = match.index ?? cursor;
    if (start > cursor) lineNode(line, lineText, cursor, start);
    const token = element("span", tokenClass(text, language), text);
    line._target.append(token);
    cursor = start + text.length;
  }
  if (cursor < lineText.length) lineNode(line, lineText, cursor, lineText.length);
}

function lineNode(line, lineText, start, end) {
  line._target.append(document.createTextNode(lineText.slice(start, end)));
}

function tokenClass(token, language) {
  if (/^(?:"|'|`)/.test(token)) return "token-string";
  if (/^(?:#|\/\/)/.test(token)) return "token-comment";
  if (/^\d+$/.test(token)) return "token-number";
  return "token-keyword";
}

function renderSource(sourceFiles) {
  const root = element("div", "source-files");
  if (!sourceFiles.length) {
    root.append(element("p", "", "No source excerpt was recorded for this artifact."));
    return root;
  }
  for (const source of sourceFiles) {
    const file = element("article", "source-file");
    const head = element("div", "source-file-head");
    head.append(element("span", "", `${source.path} · ${source.language}`));
    head.append(link(source.source_url, "View pinned source", ""));
    const list = element("ol", "source-code");
    const highlighted = new Set(source.highlighted_lines ?? []);
    for (const lineData of source.lines ?? []) {
      const row = element("li", highlighted.has(lineData.line) ? "is-evidence" : "");
      row._target = element("code");
      row.append(row._target);
      renderTokenizedLine(row, lineData.text, source.language);
      list.append(row);
    }
    file.append(head, list);
    root.append(file);
  }
  return root;
}

function uniqueStrings(values) {
  return [...new Set(values.filter((value) => typeof value === "string" && value))];
}

function renderPipeline(item) {
  const support = item.fuse_scan.support;
  const summary = item.fuse_scan.summary;
  const analyzers = item.fuse_scan.analyzer_statuses.filter((entry) => entry.status !== "skipped");
  const hardware = item.context.report_context.hardware_netlist ?? item.context.report_context.hardware_bom;
  const incompleteStatuses = new Set(["partial", "unavailable", "timed_out", "failed", "unsupported"]);
  const unavailableAnalyzer = analyzers.some((entry) => ["unavailable", "unsupported"].includes(entry.status));
  const analysisIncomplete = support.status !== "completed"
    || analyzers.some((entry) => incompleteStatuses.has(entry.status))
    || item.fuse_scan.exit_code !== 0;
  const discoveryText = summary.files_scanned > 0
    ? `${summary.files_scanned} of ${summary.files_discovered} discovered files scanned`
    : hardware ? "Explicit hardware inputs recorded" : `${summary.files_discovered} files discovered`;
  const discoveryStatus = item.report_preview.canonical_json.coverage?.discovery_complete;
  const analyzerText = analyzers.length
    ? analyzers.map((entry) => `${entry.name}: ${entry.status}`).join(" · ")
    : "No applicable analyzer status recorded";
  const stages = [
    { label: "Repository", detail: item.repository_view.fixture_path, state: "complete" },
    { label: "Discovery", detail: discoveryText, state: discoveryStatus === true ? "complete" : discoveryStatus === false ? "partial" : "unknown" },
    { label: "Analyzer", detail: analyzerText, state: unavailableAnalyzer ? "unavailable" : analysisIncomplete ? "partial" : "complete" },
    { label: "Evidence", detail: `${item.finding_count} candidate finding${item.finding_count === 1 ? "" : "s"} in canonical JSON`, state: item.finding_count ? "complete" : "partial" },
    { label: "Context", detail: `Applicability and coverage: ${support.status ?? "not recorded"}`, state: analysisIncomplete ? "partial" : "complete" },
    { label: "Validation", detail: item.validation.state, state: item.validation.findings.some((entry) => !["not-validated", "static", "not-recorded"].includes(entry.status)) ? "complete" : "partial" },
    { label: "Report", detail: `JSON · SARIF · text · schema ${item.report_preview.canonical_json.schema_version}`, state: "complete" }
  ];
  const list = element("ol", "case-pipeline");
  list.setAttribute("aria-label", "Recorded FUSE analysis pipeline");
  for (const stage of stages) {
    const row = element("li");
    row.dataset.state = stage.state;
    row.append(element("span", "pipeline-mark", stage.state === "complete" ? "✓" : stage.state === "unavailable" ? "×" : "?"));
    row.append(element("span", "pipeline-title", stage.label));
    row.append(element("span", "pipeline-detail", stage.detail));
    list.append(row);
  }
  return { list, stages };
}

function renderFinding(item) {
  const root = element("div", "finding-list");
  if (!item.findings.length) {
    const empty = element("div", "evidence-block");
    empty.append(element("span", "evidence-label", "Recorded finding state"));
    empty.append(element("p", "", item.outcome === "PARTIAL_ANALYSIS"
      ? "No candidate was emitted, and the recorded analysis is incomplete. This result does not establish a clean repository."
      : "No corresponding candidate was emitted for this evaluated rule. This result does not cover every possible security condition."));
    root.append(empty);
    return root;
  }
  for (const finding of item.findings) {
    const card = element("article", "finding-card");
    card.append(element("span", "finding-id", finding.id));
    card.append(element("h3", "", finding.title));
    const fields = element("div", "finding-fields");
    for (const [label, value, className] of [
      ["Rule", `${finding.rule_id} · ${finding.rule_version}`, ""],
      ["Severity", finding.severity, "severity"],
      ["Confidence", finding.confidence, "confidence"],
      ["Category", finding.category, ""],
      ["Analyzer", finding.analyzer, ""]
    ]) {
      const field = element("div", `finding-field ${className}`);
      field.append(element("span", "", label), element("b", "", value ?? "not recorded"));
      fields.append(field);
    }
    card.append(fields);
    const observed = element("div", "evidence-block");
    observed.append(element("span", "evidence-label", `Observed evidence · ${finding.location?.file ?? "location not recorded"}${finding.location?.start_line ? `:${finding.location.start_line}` : ""}`));
    observed.append(element("code", "", finding.evidence ?? "No bounded evidence text recorded."));
    card.append(observed);
    const context = element("dl", "finding-context");
    for (const [label, value] of [
      ["Interpretation", finding.explanation],
      ["Potential impact", finding.potential_impact],
      ["Remediation", finding.remediation],
      ["Applicability", finding.applicability],
      ["Validation", `${finding.validation_method ?? "not recorded"} · ${finding.validation_status ?? "not recorded"}`]
    ]) {
      if (value == null || value === "") continue;
      const row = element("div");
      row.append(element("dt", "", label), element("dd", "", value));
      context.append(row);
    }
    card.append(context);
    root.append(card);
  }
  return root;
}

function renderContext(item) {
  const root = element("div", "case-context-grid");
  const summary = item.fuse_scan.summary;
  const values = [
    ["Source profile", item.fuse_scan.profile ?? "not recorded"],
    ["Coverage status", item.fuse_scan.coverage_status],
    ["Files discovered", summary.files_discovered],
    ["Files scanned", summary.files_scanned],
    ["Applicability", uniqueStrings(item.context.applicability.map((entry) => entry.applicability)).join(", ") || "No finding applicability field"],
    ["Validation", item.validation.state]
  ];
  for (const [label, value] of values) {
    const cell = element("div", "context-item");
    cell.append(element("span", "", label), element("b", "", value));
    root.append(cell);
  }
  return root;
}

function renderReportTabs(item) {
  const wrapper = element("section", "action-panel");
  wrapper.setAttribute("aria-labelledby", "report-title");
  wrapper.append(element("p", "panel-index", "07 / Report preview"), element("h2", "", "Canonical output"));
  const tabs = element("div", "report-tabs");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Recorded report formats");
  const panels = element("div", "report-panels");
  const entries = [
    ["json", "JSON", JSON.stringify(item.report_preview.canonical_json, null, 2)],
    ["sarif", "SARIF", JSON.stringify(item.report_preview.sarif, null, 2)],
    ["text", "Text", item.report_preview.text],
    ["pdf", "PDF", null]
  ];
  for (const [index, [id, label, text]] of entries.entries()) {
    const button = element("button", "report-tab", label);
    button.type = "button";
    button.id = `report-tab-${id}`;
    button.setAttribute("role", "tab");
    button.setAttribute("aria-controls", `report-panel-${id}`);
    button.setAttribute("aria-selected", index === 0 ? "true" : "false");
    const panel = element("div", "report-view");
    panel.id = `report-panel-${id}`;
    panel.setAttribute("role", "tabpanel");
    panel.setAttribute("aria-labelledby", button.id);
    panel.hidden = index !== 0;
    if (id === "pdf") {
      panel.append(element("p", "pdf-unavailable", "No pre-generated PDF is included in this corpus snapshot."));
    } else {
      panel.append(element("pre", "", text));
    }
    button.addEventListener("click", () => {
      for (const tab of tabs.querySelectorAll("[role=tab]")) tab.setAttribute("aria-selected", String(tab === button));
      for (const view of panels.querySelectorAll("[role=tabpanel]")) view.hidden = view !== panel;
    });
    tabs.append(button);
    panels.append(panel);
  }
  wrapper.append(tabs, panels);
  const downloads = element("div", "case-toolbar");
  downloads.append(link(item.report_preview.downloads.json, "Download canonical JSON"));
  downloads.append(link(item.report_preview.downloads.sarif, "Download SARIF"));
  downloads.append(link(item.report_preview.downloads.text, "Download text report"));
  downloads.append(link(`${DATA_ROOT}/cases/${encodeURIComponent(item.case_id)}.json`, "Download sanitized case data"));
  wrapper.append(downloads);
  return wrapper;
}

function appendProvenance(parent, item) {
  const details = element("details", "provenance-details");
  details.append(element("summary", "", "Reproduce this case · pinned provenance"));
  const list = element("dl");
  const entries = [
    ["FUSE version", item.provenance.fuse_version],
    ["FUSE commit", item.provenance.fuse_sha],
    ["Corpus version", item.provenance.corpus_version],
    ["Corpus commit", item.provenance.corpus_sha],
    ["Case ID", item.provenance.case_id],
    ["Rule version", item.provenance.rule_version ?? "not recorded"],
    ["Manifest SHA-256", item.provenance.corpus_manifest_sha256],
    ["JSON result SHA-256", item.provenance.result_sha256],
    ["SARIF SHA-256", item.provenance.sarif_sha256]
  ];
  for (const [label, value] of entries) {
    const row = element("div");
    row.append(element("dt", "", label), element("dd", "", value));
    list.append(row);
  }
  details.append(list);
  const actions = element("div", "case-toolbar");
  actions.append(link(item.provenance.source_url, "Open pinned fixture", ""));
  actions.append(link(item.provenance.fuse_source_url, "Open pinned FUSE source", ""));
  actions.append(link(indexCorpusUrl(item), "Open pinned manifest", ""));
  details.append(actions);
  parent.append(details);
}

function indexCorpusUrl(item) {
  return `https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/${item.provenance.corpus_sha}/CORPUS_MANIFEST.json`;
}

async function renderControlComparison(root, item, button) {
  if (!item.related_case_id) return;
  let control;
  try {
    control = validateCase(await loadJson(reportUrl(item.related_case_id)));
  } catch (error) {
    root.replaceChildren(element("p", "", error.message));
    return;
  }
  const first = item.case_type === "positive" ? item : control;
  const second = item.case_type === "positive" ? control : item;
  const pairedPanel = element("div", "control-comparison");
  const title = element("h3", "", "Measured signal and paired case");
  const grid = element("div", "comparison-grid");
  for (const [label, entry] of [["Signal case", first], ["Paired case", second]]) {
    const side = element("article", "comparison-side");
    side.append(element("h4", "", label), element("b", "", entry.title));
    side.append(element("p", "", `${entry.outcome_label} · ${entry.finding_count} finding${entry.finding_count === 1 ? "" : "s"}`));
    for (const [rule, count] of Object.entries(entry.fuse_scan.findings_by_rule)) {
      side.append(element("div", "comparison-rule", `${rule} · ${count}`));
    }
    if (!Object.keys(entry.fuse_scan.findings_by_rule).length) side.append(element("div", "comparison-rule", "No rule finding emitted"));
    side.append(link(`/fuse-in-action/${encodeURIComponent(entry.case_id)}`, "Open case"));
    grid.append(side);
  }
  pairedPanel.append(title, grid);
  const differences = compareRuleCounts(first, second);
  const changed = differences.filter((entry) => entry.changed);
  pairedPanel.append(element("p", "", changed.length
    ? `Measured rule-count differences: ${changed.map((entry) => `${entry.rule_id} ${entry.primary_count} → ${entry.control_count}`).join(" · ")}.`
    : "The paired runs have the same recorded rule counts."));
  if (second.case_type === "partial" && second.finding_count) {
    pairedPanel.append(element("p", "", "The paired case still emits candidates. Its analysis is partial, so compare only the recorded rule counts shown."));
  }
  root.replaceChildren(pairedPanel);
  button.setAttribute("aria-expanded", "true");
}

function renderCase(item, root) {
  root.replaceChildren();
  const strip = element("div", "case-hero-strip");
  strip.append(stateTag(item.outcome, item.outcome_label));
  strip.append(element("span", "case-chip", `${item.finding_count} findings`));
  strip.append(element("span", "case-chip", `Coverage ${item.fuse_scan.coverage_status}`));
  strip.append(element("span", "case-chip", item.validation.state));
  root.append(strip);

  const toolbar = element("div", "case-toolbar");
  const replay = element("button", "pipeline-replay", "Replay recorded analysis");
  replay.type = "button";
  const replayStatus = element("span", "case-chip", "Static replay · no scan is running");
  toolbar.append(replay, replayStatus);
  if (item.related_case_id) {
    const compare = element("button", "", item.case_type === "positive" ? "Compare with paired control" : "Compare with paired signal");
    compare.type = "button";
    compare.setAttribute("aria-expanded", "false");
    toolbar.append(compare);
    const comparisonRoot = element("div");
    comparisonRoot.hidden = true;
    compare.addEventListener("click", async () => {
      const open = comparisonRoot.hidden;
      comparisonRoot.hidden = !open;
      compare.setAttribute("aria-expanded", String(open));
      if (open && !comparisonRoot.hasChildNodes()) await renderControlComparison(comparisonRoot, item, compare);
      else if (!open) comparisonRoot.replaceChildren();
    });
    root.append(toolbar, comparisonRoot);
  } else {
    root.append(toolbar);
  }

  const columns = element("div", "case-two-column");
  const sourcePanel = element("section", "action-panel");
  sourcePanel.append(element("p", "panel-index", "01 / Repository and source"), element("h2", "", "What the case contains"));
  sourcePanel.append(element("p", "", item.condition));
  const tree = element("ul", "repo-tree");
  tree.append(element("li", "", `${item.repository_view.fixture_path}/`));
  for (const entry of item.repository_view.tree) {
    const row = element("li", entry.highlighted ? "is-highlighted" : "");
    row.append(element("span", "", entry.highlighted ? "◆" : "└"), link(entry.source_url, entry.path));
    tree.append(row);
  }
  sourcePanel.append(tree, element("h3", "", "Recorded source excerpt"), renderSource(item.source_files));
  columns.append(sourcePanel);

  const pipelinePanel = element("section", "action-panel");
  pipelinePanel.append(element("p", "panel-index", "02 / FUSE pipeline"), element("h2", "", "From discovery to report"));
  const { list: pipeline, stages } = renderPipeline(item);
  pipelinePanel.append(pipeline);
  replay.addEventListener("click", () => {
    for (const node of pipeline.querySelectorAll("li")) node.classList.remove("is-active");
    replayStatus.textContent = "Replaying saved stages";
    let index = 0;
    const advance = () => {
      for (const node of pipeline.querySelectorAll("li")) node.classList.remove("is-active");
      const current = pipeline.children[index];
      if (current) current.classList.add("is-active");
      replayStatus.textContent = current ? `Recorded step ${index + 1} of ${stages.length}: ${stages[index].label}` : "Replay complete · this was saved output";
      index += 1;
      if (index <= stages.length) window.setTimeout(advance, window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 380);
    };
    advance();
  });
  columns.append(pipelinePanel);
  root.append(columns);

  const findingPanel = element("section", "action-panel");
  findingPanel.append(element("p", "panel-index", "03 / Candidate finding"), element("h2", "", "Observed result"));
  if (item.findings.length) {
    findingPanel.append(element("p", "candidate-boundary", "SECURITY-RELEVANT CANDIDATE · NOT A CONFIRMED VULNERABILITY. This recorded static result does not establish exploitability, deployment, or reachability."));
  }
  findingPanel.append(renderFinding(item));
  root.append(findingPanel);

  const evidenceLayout = element("div", "case-two-column");
  const contextPanel = element("section", "action-panel");
  contextPanel.append(element("p", "panel-index", "04 / Context"), element("h2", "", "What the report records"));
  contextPanel.append(renderContext(item));
  const contextDetails = element("details", "provenance-details");
  contextDetails.append(element("summary", "", "Open structured report context"));
  contextDetails.append(element("pre", "", JSON.stringify(item.context.report_context, null, 2)));
  contextPanel.append(contextDetails);
  evidenceLayout.append(contextPanel);

  const limitsPanel = element("section", "action-panel");
  limitsPanel.append(element("p", "panel-index", "05 / Evidence boundary"), element("h2", "", "What FUSE does not establish"));
  const limitations = element("ul", "limitations-list");
  for (const limitation of item.limitations) limitations.append(element("li", "", limitation));
  limitsPanel.append(limitations);
  evidenceLayout.append(limitsPanel);
  root.append(evidenceLayout);

  const validationPanel = element("section", "action-panel");
  validationPanel.append(element("p", "panel-index", "06 / Validation"), element("h2", "", item.validation.state));
  validationPanel.append(element("p", "", item.validation.findings.length
    ? item.validation.findings.map((entry) => `${entry.finding_id}: ${entry.method} · ${entry.status}`).join("\n")
    : "No stronger validation result is recorded for this case."));
  root.append(validationPanel);
  root.append(renderReportTabs(item));
  appendProvenance(root, item);
}

async function renderCasePage() {
  const id = document.body.dataset.caseId || decodeURIComponent(location.pathname.split("/").filter(Boolean).at(-1) ?? "");
  const root = document.getElementById("case-app");
  try {
    const item = validateCase(await loadJson(reportUrl(id)));
    renderCase(item, root);
  } catch (error) {
    root.replaceChildren(element("section", "action-panel", `Recorded case could not be loaded. ${error.message}`));
  }
}

async function main() {
  const page = document.body.dataset.page;
  try {
    if (page === "case") {
      await renderCasePage();
      return;
    }
    const index = await loadIndex();
    if (page === "gallery") renderGallery(index);
    if (page === "all") renderAllCases(index);
    if (page === "methodology") renderMethodology(index);
  } catch (error) {
    const container = document.querySelector("main");
    showLoadError(container, error);
  }
}

main();
