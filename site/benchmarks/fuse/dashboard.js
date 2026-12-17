import {
  Chart,
  BarController,
  BarElement,
  CategoryScale,
  LinearScale,
  Legend,
  PointElement,
  ScatterController,
  Tooltip
} from "chart.js";
import { loadProjectBenchmark, projectBenchmarkMetrics } from "./data.js";

Chart.register(BarController, BarElement, CategoryScale, LinearScale, Legend, PointElement, ScatterController, Tooltip);

const chartTheme = getComputedStyle(document.querySelector(".fuse-benchmark-page") ?? document.documentElement);
const chartToken = (name, fallback) => chartTheme.getPropertyValue(name).trim() || fallback;
const colors = {
  teal: chartToken("--chart-1", "#78c9bc"),
  blue: chartToken("--chart-2", "#93b7e0"),
  plum: chartToken("--chart-3", "#baaadf"),
  rust: chartToken("--chart-4", "#e4ad80"),
  green: chartToken("--chart-5", "#8fc7a4"),
  red: chartToken("--chart-6", "#e0756d")
};
Chart.defaults.color = chartToken("--chart-label", "#aeb5b0");
Chart.defaults.borderColor = chartToken("--chart-grid", "rgba(174, 181, 176, 0.14)");
Chart.defaults.font.family = chartToken("--mono", "ui-monospace, monospace");
Chart.defaults.font.size = 11;
Chart.defaults.elements.bar.borderRadius = 4;
Chart.defaults.elements.bar.borderSkipped = false;
Chart.defaults.scale.grid.color = chartToken("--chart-grid", "rgba(174, 181, 176, 0.14)");
Chart.defaults.scale.border.display = false;
Chart.defaults.scale.ticks.color = chartToken("--chart-label", "#aeb5b0");
Chart.defaults.plugins.legend.labels.usePointStyle = true;
Chart.defaults.plugins.legend.labels.boxWidth = 8;
Chart.defaults.plugins.tooltip.backgroundColor = chartToken("--ink-raised", "#191e1c");
Chart.defaults.plugins.tooltip.titleColor = chartToken("--text", "#f0f2ed");
Chart.defaults.plugins.tooltip.bodyColor = chartToken("--text", "#f0f2ed");
Chart.defaults.plugins.tooltip.borderColor = chartToken("--line", "#343a36");
Chart.defaults.plugins.tooltip.borderWidth = 1;
Chart.defaults.plugins.tooltip.padding = 11;
const charts = new Map();
const text = (id, value) => {
  const element = document.getElementById(id);
  if (element) element.textContent = value == null || value === "" ? "n/a" : String(value);
};
const formatCount = (value) => Number(value).toLocaleString("en-US");
const formatBytes = (value) => `${formatCount(value)} bytes`;
const formatMiB = (value) => value == null || !Number.isFinite(Number(value))
  ? "not measured"
  : `${Number(value).toLocaleString("en-US", { maximumFractionDigits: 3 })} MiB`;
const formatSeconds = (value) => value == null || !Number.isFinite(Number(value))
  ? "n/a"
  : `${Number(value).toFixed(3)} s`;
const formatRate = (value) => value == null ? "n/a" : `${Number(value).toLocaleString("en-US", { maximumFractionDigits: 3 })} files/s`;

function appendCell(row, tag, value) {
  const cell = document.createElement(tag);
  cell.textContent = value == null ? "n/a" : String(value);
  row.append(cell);
  return cell;
}

function appendMetric(grid, label, value, detail = "") {
  const card = document.createElement("div");
  card.className = "metric-card";
  const title = document.createElement("dt");
  title.textContent = label;
  const number = document.createElement("dd");
  number.className = "metric-number";
  number.textContent = value == null ? "n/a" : String(value);
  card.append(title, number);
  if (detail) {
    const note = document.createElement("p");
    note.className = "metric-count";
    note.textContent = detail;
    card.append(note);
  }
  grid.append(card);
}

function appendDefinition(grid, label, value) {
  const item = document.createElement("div");
  const term = document.createElement("dt");
  term.textContent = label;
  const definition = document.createElement("dd");
  definition.textContent = value == null ? "n/a" : String(value);
  item.append(term, definition);
  grid.append(item);
}

function fillTable(id, rows, fields) {
  const body = document.querySelector(`#${id} tbody`);
  body.replaceChildren();
  for (const source of rows) {
    const row = document.createElement("tr");
    for (const field of fields) appendCell(row, "td", field(source));
    body.append(row);
  }
}

function setChart(id, config) {
  const previous = charts.get(id);
  previous?.destroy();
  const canvas = document.getElementById(id);
  if (canvas) charts.set(id, new Chart(canvas, config));
}

function selectedScopes(report) {
  const selected = document.getElementById("repository-filter").value;
  return selected === "all" ? report.engine.scopes : report.engine.scopes.filter((scope) => scope.repository_id === selected);
}

function renderEngineCharts(report) {
  const scopes = selectedScopes(report);
  const labels = scopes.map((scope) => scope.repository_id);
  setChart("throughput-chart", {
    type: "bar",
    data: { labels, datasets: [{ label: "Files/s at median", data: scopes.map((scope) => scope.files_per_second_at_median), backgroundColor: colors.teal }] },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (item) => `${formatRate(item.raw)} · ${formatCount(scopes[item.dataIndex].files_scanned)} files` } } }, scales: { y: { beginAtZero: true } } }
  });
  setChart("size-time-chart", {
    type: "scatter",
    data: { datasets: [{ label: "Repository scope", data: scopes.map((scope) => ({ x: scope.source_bytes_read / 1048576, y: scope.wall_time_seconds.median, repository: scope.repository_id })), backgroundColor: colors.blue }] },
    options: { responsive: true, maintainAspectRatio: false, plugins: { tooltip: { callbacks: { label: (item) => `${item.raw.repository}: ${item.raw.x.toFixed(2)} MiB, ${formatSeconds(item.raw.y)}` } } }, scales: { x: { title: { display: true, text: "Source MiB" } }, y: { title: { display: true, text: "Median runtime (seconds)" }, beginAtZero: true } } }
  });
  setChart("memory-chart", {
    type: "bar",
    data: { labels, datasets: [{ label: "Maximum sampled RSS (MiB)", data: scopes.map((scope) => scope.process_tree_rss_bytes.maximum == null ? null : scope.process_tree_rss_bytes.maximum / 1048576), backgroundColor: colors.plum }] },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (item) => item.raw == null ? "RSS not measured" : `${item.raw.toFixed(2)} MiB · ${formatCount(scopes[item.dataIndex].process_tree_rss_bytes.samples?.length ?? 0)} samples` } } }, scales: { y: { beginAtZero: true, title: { display: true, text: "MiB" } } } }
  });
}

function renderCoverageChart(coverage) {
  const outcomes = coverage.outcome_counts;
  const total = coverage.case_count;
  setChart("coverage-chart", {
    type: "bar",
    data: {
      labels: ["All controlled cases"],
      datasets: outcomes.map((item, index) => ({
        label: item.outcome,
        data: [item.case_count],
        backgroundColor: [colors.green, colors.rust, colors.red, colors.blue][index % 4]
      }))
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        tooltip: {
          callbacks: {
            label: (item) => `${item.dataset.label}: ${formatCount(item.raw)} (${total ? (100 * item.raw / total).toFixed(1) : "0.0"}%)`
          }
        }
      },
      scales: { x: { beginAtZero: true, stacked: true, max: total }, y: { stacked: true } }
    }
  });
}

function renderCapabilityChart(coverage) {
  setChart("capability-chart", {
    type: "bar",
    data: {
      labels: coverage.label_counts.map((item) => item.label),
      datasets: [{
        label: "Declared capabilities",
        data: coverage.label_counts.map((item) => item.capability_count),
        backgroundColor: colors.plum
      }]
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: { label: (item) => `${formatCount(item.raw)} declared capabilities` } }
      },
      scales: { x: { beginAtZero: true, ticks: { precision: 0 } } }
    }
  });
}

function renderRtlCharts(rtl) {
  const select = document.getElementById("rtl-cohort-filter");
  const cohort = rtl.corpora.find((item) => item.id === select.value) ?? rtl.corpora[0];
  if (!cohort) return;
  const statuses = [...new Set([...Object.keys(cohort.summary.native.coverage), ...Object.keys(cohort.summary.antlr.coverage)])];
  setChart("rtl-chart", {
    type: "bar",
    data: {
      labels: statuses,
      datasets: [
        { label: "Native", data: statuses.map((status) => cohort.summary.native.coverage[status] ?? 0), backgroundColor: colors.teal },
        { label: "ANTLR", data: statuses.map((status) => cohort.summary.antlr.coverage[status] ?? 0), backgroundColor: colors.blue }
      ]
    },
    options: { responsive: true, maintainAspectRatio: false, plugins: { tooltip: { callbacks: { label: (item) => `${item.dataset.label}: ${formatCount(item.raw)} of ${formatCount(cohort.selected_files)} files` } } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
  });
  const structures = ["modules", "ports", "signals", "assignments", "processes", "instances"];
  setChart("rtl-structure-chart", {
    type: "bar",
    data: {
      labels: structures,
      datasets: [
        { label: "Native", data: structures.map((name) => cohort.summary.native.metrics[name] ?? 0), backgroundColor: colors.teal },
        { label: "ANTLR", data: structures.map((name) => cohort.summary.antlr.metrics[name] ?? 0), backgroundColor: colors.blue }
      ]
    },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: "Extracted count" } } } }
  });
  text("rtl-summary", `${cohort.name}: ${formatCount(cohort.selected_files)} selected files. Native ${formatSeconds(cohort.summary.native.elapsed_ms / 1000)}; ANTLR ${formatSeconds(cohort.summary.antlr.elapsed_ms / 1000)}. Structure counts describe parser output, not equivalence. Corpus ${rtl.corpus_sha256}.`);
  const parserRows = rtl.corpora.flatMap((item) => ["native", "antlr"].map((parser) => ({
    cohort: item.name,
    parser: parser === "native" ? "Native" : "ANTLR",
    files: item.summary[parser].files,
    states: Object.entries(item.summary[parser].coverage).map(([state, count]) => `${state}=${count}`).join(", "),
    syntax_errors: item.summary[parser].metrics.syntax_errors ?? 0,
    units: item.summary[parser].metrics.units ?? 0,
    metrics: item.summary[parser].metrics,
    elapsed_ms: item.summary[parser].elapsed_ms
  })));
  fillTable("rtl-cohort-table", parserRows, [
    (item) => item.cohort,
    (item) => item.parser,
    (item) => formatCount(item.files),
    (item) => item.states,
    (item) => formatCount(item.syntax_errors),
    (item) => formatCount(item.units),
    (item) => formatCount(item.metrics.modules ?? 0),
    (item) => formatCount(item.metrics.ports ?? 0),
    (item) => formatCount(item.metrics.signals ?? 0),
    (item) => formatCount(item.metrics.assignments ?? 0),
    (item) => formatCount(item.metrics.processes ?? 0),
    (item) => formatCount(item.metrics.instances ?? 0),
    (item) => formatCount(item.metrics.security_evidence ?? 0),
    (item) => `${formatCount(item.elapsed_ms)} ms`
  ]);
}

function render(report, analysis, index, snapshot) {
  const metrics = projectBenchmarkMetrics(report);
  const hero = document.getElementById("hero-metrics");
  hero.replaceChildren();
  appendMetric(hero, "FUSE version", metrics.fuse_version);
  appendMetric(hero, "FUSE source revision", metrics.fuse_sha?.slice(0, 12) ?? "unknown", report.benchmark.fuse_source_working_tree_dirty ? "source tree contained changes" : "clean FUSE source tree");
  appendMetric(hero, "Benchmark harness", metrics.harness_sha?.slice(0, 12) ?? "unknown", report.benchmark.harness_working_tree_dirty ? "harness tree contained changes" : "clean harness tree");
  appendMetric(hero, "Pinned repositories", formatCount(metrics.repositories));
  appendMetric(hero, "Scanned files", formatCount(metrics.files_scanned));
  appendMetric(hero, "Source size", formatMiB(metrics.source_mebibytes), formatBytes(metrics.source_bytes_read));
  appendMetric(hero, "Median scope throughput", formatRate(metrics.median_scope_files_per_second), `median of ${formatCount(report.engine.scope_count)} repository scope rates`);
  appendMetric(hero, "Peak sampled RSS", formatMiB(metrics.peak_rss_mib), "maximum measured process-tree RSS across scopes");
  appendMetric(hero, "CLI version startup", formatSeconds(metrics.startup_version_seconds), "median fresh process launch");
  appendMetric(hero, "Controlled cases", formatCount(metrics.controlled_cases), "fixture coverage, not vulnerability accuracy");
  appendMetric(hero, "Platforms checked", formatCount(metrics.platforms_checked), "at least one recorded PASS or FAIL check");

  const snapshotSelect = document.getElementById("snapshot-select");
  snapshotSelect.replaceChildren();
  for (const item of index.snapshots) {
    const label = `${item.fuse_version} · ${item.fuse_sha?.slice(0, 7) ?? "unknown"} · method ${item.method_version || "unknown"} · ${item.generated_at_utc || "date unknown"}${item.current ? " · current" : ""}${item.compatible ? "" : " · NOT COMPARABLE"}`;
    const option = new Option(label, item.id);
    option.disabled = !item.compatible;
    snapshotSelect.add(option);
  }
  snapshotSelect.value = snapshot.id;
  snapshotSelect.onchange = () => showSnapshot(snapshotSelect.value);
  const incompatibleCount = index.snapshots.filter((item) => !item.compatible).length;
  text("snapshot-compatibility", `${incompatibleCount} archived snapshot(s) are disabled because schema, method, or corpus differs. Comparisons are available only for compatible snapshots.`);
  document.getElementById("canonical-json-link").href = `/data/project-benchmark/${snapshot.benchmark_path}`;
  document.getElementById("analysis-json-link").href = `/data/project-benchmark/${snapshot.analysis_path}`;
  document.getElementById("markdown-report-link").href = `/data/project-benchmark/${snapshot.markdown_path}`;

  const provenance = document.getElementById("provenance-grid");
  provenance.replaceChildren();
  appendDefinition(provenance, "Machine", `${report.benchmark.machine.operating_system} ${report.benchmark.machine.os_release} · ${report.benchmark.machine.architecture}`);
  appendDefinition(provenance, "Processor", report.benchmark.machine.processor);
  appendDefinition(provenance, "Python", report.benchmark.machine.python_version);
  appendDefinition(provenance, "Corpus version", report.benchmark.corpus.version);
  appendDefinition(provenance, "Corpus SHA-256", report.benchmark.corpus.sha256);
  appendDefinition(provenance, "FUSE source tree ID", report.benchmark.fuse_source_tree_oid ?? "unknown");
  appendDefinition(provenance, "Warmups / repetitions", `${report.benchmark.method.warmups} / ${report.benchmark.method.measured_repetitions}`);
  appendDefinition(provenance, "R", `${analysis.r.version}; jsonlite ${analysis.r.packages.jsonlite}, ggplot2 ${analysis.r.packages.ggplot2}, svglite ${analysis.r.packages.svglite}`);

  const repoSelect = document.getElementById("repository-filter");
  const previousSelection = repoSelect.value;
  repoSelect.replaceChildren(new Option("All repositories", "all"));
  for (const repository of report.benchmark.corpus.repositories) repoSelect.add(new Option(repository.id, repository.id));
  repoSelect.value = report.benchmark.corpus.repositories.some((item) => item.id === previousSelection) ? previousSelection : "all";
  repoSelect.onchange = () => renderEngineCharts(report);
  renderEngineCharts(report);
  renderCoverageChart(report.controlled_coverage);
  renderCapabilityChart(report.capability_coverage);
  const rtlSelect = document.getElementById("rtl-cohort-filter");
  const previousRtlSelection = rtlSelect.value;
  rtlSelect.replaceChildren();
  for (const cohort of report.rtl.corpora) rtlSelect.add(new Option(cohort.name, cohort.id));
  rtlSelect.value = report.rtl.corpora.some((item) => item.id === previousRtlSelection) ? previousRtlSelection : report.rtl.corpora[0]?.id ?? "";
  rtlSelect.onchange = () => renderRtlCharts(report.rtl);
  renderRtlCharts(report.rtl);

  fillTable("engine-table", report.engine.scopes, [
    (item) => item.repository,
    (item) => item.repository_commit.slice(0, 12),
    (item) => formatCount(item.files_scanned),
    (item) => formatBytes(item.source_bytes_read),
    (item) => formatSeconds(item.wall_time_seconds.median),
    (item) => formatRate(item.files_per_second_at_median),
    (item) => `${item.mebibytes_per_second_at_median ?? "n/a"} MiB/s`,
    (item) => `${formatMiB(item.process_tree_rss_bytes.maximum == null ? null : item.process_tree_rss_bytes.maximum / 1048576)} (${item.process_tree_rss_bytes.status})`,
    (item) => `${item.native_analysis_status}; ${item.discovery_complete ? "discovery complete" : "discovery incomplete"}`
  ]);

  const coverage = report.controlled_coverage;
  const coverageGrid = document.getElementById("coverage-metrics");
  coverageGrid.replaceChildren();
  appendMetric(coverageGrid, "Supported", formatCount(coverage.supported_cases));
  appendMetric(coverageGrid, "Partial", formatCount(coverage.partial_cases));
  appendMetric(coverageGrid, "Expected abstentions", formatCount(coverage.expected_abstentions));
  appendMetric(coverageGrid, "Unsupported", formatCount(coverage.unsupported_cases));
  appendMetric(coverageGrid, "Expected signal matches", `${formatCount(coverage.expected_signal_matches)} / ${formatCount(coverage.expected_signal_match_eligible)}`, "eligible controlled cases only");
  text("coverage-interpretation", coverage.interpretation);
  fillTable("coverage-table", coverage.cases, [
    (item) => item.case_id,
    (item) => item.coverage_status,
    (item) => item.expected_signal,
    (item) => item.observed_signal,
    (item) => item.outcome
  ]);
  fillTable("capability-table", report.capability_coverage.capabilities, [
    (item) => item.id,
    (item) => item.label,
    (item) => item.execution_classes.join(", ")
  ]);

  text("rtl-summary", `${report.rtl.selected_files} maintained RTL fixtures. Native: ${report.rtl.summary.native.elapsed_ms.toFixed(3)} ms, ${JSON.stringify(report.rtl.summary.native.coverage)}. ANTLR: ${report.rtl.summary.antlr.elapsed_ms.toFixed(3)} ms, ${JSON.stringify(report.rtl.summary.antlr.coverage)}. Corpus ${report.rtl.corpus_sha256}.`);
  text("formal-status", `${report.formal.status}: ${report.formal.reason}. Model-incomplete fixture: ${report.formal.model_incomplete_fixture ?? "not represented"}.`);
  const formalRows = (report.formal.cases ?? []).flatMap((item) => (item.backend_results ?? []).map((result) => ({
    fixture: item.fixture,
    backend: result.backend,
    tool_version: report.formal.tool_versions?.[result.backend] ?? "not reported",
    result: result.result,
    bound: report.formal.bound_transitions,
    runtime_seconds: result.runtime_seconds,
    trace_produced: result.trace_produced,
    artifact_size_bytes: result.artifact_size_bytes
  })));
  fillTable("formal-table", formalRows, [
    (item) => item.fixture,
    (item) => item.backend,
    (item) => item.tool_version,
    (item) => item.result,
    (item) => item.bound == null ? "not reported" : formatCount(item.bound),
    (item) => formatSeconds(item.runtime_seconds),
    (item) => item.trace_produced == null ? "not reported" : item.trace_produced ? "yes" : "no",
    (item) => item.artifact_size_bytes == null ? "not reported" : formatBytes(item.artifact_size_bytes)
  ]);
  fillTable("startup-table", report.startup_overhead.commands ?? [], [
    (item) => item.command,
    (item) => formatCount(item.measured_repetitions),
    (item) => formatSeconds(item.median_seconds),
    (item) => formatSeconds(item.minimum_seconds),
    (item) => formatSeconds(item.maximum_seconds),
    (item) => formatSeconds(item.median_absolute_deviation_seconds)
  ]);
  const active = report.active_validation;
  if (active.policy_case_count != null) {
    text("active-validation-status", `Authorization policy invariants: ${formatCount(active.policy_cases_passed)} / ${formatCount(active.policy_case_count)} passed; ${formatCount(active.policy_cases_failed)} failed. Live target runs: ${formatCount(active.live_target_runs)}. Network enabled: ${active.network_enabled ? "yes" : "no"}. ${active.policy_note}`);
  } else {
    text("active-validation-status", `${active.status}: ${active.policy_note}`);
  }
  const tlsLab = active.tls_lab ?? {};
  text("tls-lab-status", `Historical private TLS lab: ${tlsLab.status ?? "NOT_RECORDED"}. Protocol observations: ${tlsLab.protocol_observations == null ? "not retained" : tlsLab.protocol_observations.join(", ")}. Runtime: ${tlsLab.runtime_seconds == null ? "not retained" : formatSeconds(tlsLab.runtime_seconds)}.`);
  fillTable("active-validation-policy-table", active.policy_cases ?? [], [
    (item) => item.case_id,
    (item) => item.expected,
    (item) => item.observed,
    (item) => item.status
  ]);
  const determinism = report.determinism;
  text("determinism-status", `${determinism.status} across ${determinism.scope_count} scopes. Manifest: ${determinism.manifest_stable ? "stable" : "changed"}; finding IDs: ${determinism.finding_ids_stable ? "stable" : "changed"}; coverage: ${determinism.coverage_stable ? "stable" : "changed"}; normalized reports: ${determinism.normalized_report_stable ? "stable" : "changed"}.`);
  fillTable("report-table", ["json", "txt", "sarif", "pdf"].map((format) => ({ format, ...report.report_generation[format] })), [
    (item) => item.format.toUpperCase(),
    (item) => item.status,
    (item) => formatSeconds(item.elapsed_seconds),
    (item) => item.size_bytes == null ? "n/a" : formatBytes(item.size_bytes),
    (item) => item.validation
  ]);
  const artifacts = ["wheel", "sdist"].map((name) => ({ name, ...report.packaging[name] })).filter((item) => item.size_bytes != null);
  fillTable("package-table", artifacts, [
    (item) => item.name,
    (item) => item.version,
    (item) => formatBytes(item.size_bytes),
    (item) => formatCount(item.package_file_count),
    (item) => item.sha256
  ]);
  text("package-status", `Build and installed smoke: ${report.packaging.status}.`);
  fillTable("platform-table", Object.entries(report.cross_platform).map(([platform, row]) => ({ platform, ...row })), [
    (item) => item.platform,
    (item) => item.tests,
    (item) => item.wheel_install,
    (item) => item.core_scan,
    (item) => item.doctor,
    (item) => item.pip_check ?? "NOT_TESTED"
  ]);
  const evidenceBody = document.querySelector("#python-platform-table tbody");
  evidenceBody.replaceChildren();
  for (const item of report.platform_evidence.checks) {
    const row = document.createElement("tr");
    appendCell(row, "td", item.platform);
    appendCell(row, "td", item.python_version);
    appendCell(row, "td", item.job_name);
    appendCell(row, "td", item.status);
    const evidenceCell = document.createElement("td");
    const link = document.createElement("a");
    link.href = item.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "View job";
    evidenceCell.append(link);
    row.append(evidenceCell);
    evidenceBody.append(row);
  }
  const comparison = report.release_comparison;
  const aggregateComparison = comparison.aggregate ?? {};
  const speedup = aggregateComparison.speedup_baseline_over_candidate;
  let speedSummary = "";
  if (comparison.status === "MEASURED" && Number.isFinite(speedup) && speedup > 0) {
    const relativeChange = (1 / speedup - 1) * 100;
    const direction = relativeChange > 0 ? "slower" : relativeChange < 0 ? "faster" : "unchanged";
    speedSummary = ` Summed median runtime: ${formatSeconds(aggregateComparison.baseline_summed_median_seconds)} at 0.6.0 and ${formatSeconds(aggregateComparison.candidate_summed_median_seconds)} at 0.7.0rc2; candidate was ${Math.abs(relativeChange).toFixed(1)}% ${direction} by summed medians. Baseline/candidate ratio ${speedup.toFixed(3)}.`;
  }
  text("release-comparison-status", `${comparison.status}: ${comparison.reason}${speedSummary}`);
  fillTable("release-comparison-table", comparison.scopes ?? [], [
    (item) => item.repository_id,
    (item) => formatSeconds(item.baseline_median_seconds),
    (item) => formatSeconds(item.candidate_median_seconds),
    (item) => Number.isFinite(item.baseline_median_seconds) && Number.isFinite(item.candidate_median_seconds)
      ? `${(item.candidate_median_seconds - item.baseline_median_seconds).toFixed(3)} s`
      : "n/a",
    (item) => Number.isFinite(item.speedup_baseline_over_candidate)
      ? `${item.speedup_baseline_over_candidate.toFixed(3)}x`
      : "n/a",
    (item) => `0.6.0 ${item.baseline_coverage_status}; 0.7.0rc2 ${item.candidate_coverage_status}`
  ]);
  fillTable("repository-table", report.benchmark.corpus.repositories, [
    (item) => item.name,
    (item) => item.commit
  ]);
  const limitationList = document.getElementById("limitation-list");
  limitationList.replaceChildren();
  const list = document.createElement("ul");
  for (const limitation of report.engine.limitations) {
    const item = document.createElement("li");
    item.textContent = limitation;
    list.append(item);
  }
  limitationList.append(list);
  text("benchmark-load-status", `Loaded ${report.benchmark.fuse_version} at ${report.benchmark.fuse_sha?.slice(0, 12) ?? "unknown revision"}.`);
}

const status = document.getElementById("benchmark-load-status");
loadProjectBenchmark()
  .then(({ benchmark, analysis, index, snapshot }) => render(benchmark, analysis, index, snapshot))
  .catch((error) => {
    status.textContent = `Benchmark unavailable: ${error.message}`;
    status.classList.add("benchmark-error");
  });
