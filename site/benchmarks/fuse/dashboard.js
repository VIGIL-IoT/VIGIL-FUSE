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

const colors = { teal: "#187782", blue: "#345a89", plum: "#69599a", rust: "#b56b3c", green: "#4e8e6f", red: "#c2514a" };
const charts = new Map();
const text = (id, value) => {
  const element = document.getElementById(id);
  if (element) element.textContent = value == null || value === "" ? "n/a" : String(value);
};
const formatCount = (value) => Number(value).toLocaleString("en-US");
const formatBytes = (value) => `${formatCount(value)} bytes`;
const formatMiB = (value) => `${Number(value).toLocaleString("en-US", { maximumFractionDigits: 3 })} MiB`;
const formatSeconds = (value) => `${Number(value).toFixed(3)} s`;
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
    data: { labels, datasets: [{ label: "Maximum sampled RSS (MiB)", data: scopes.map((scope) => scope.process_tree_rss_bytes.maximum / 1048576), backgroundColor: colors.plum }] },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (item) => `${item.raw.toFixed(2)} MiB · ${formatCount(scopes[item.dataIndex].process_tree_rss_bytes.samples.length)} samples` } } }, scales: { y: { beginAtZero: true, title: { display: true, text: "MiB" } } } }
  });
}

function renderCoverageChart(coverage) {
  const labels = ["Supported", "Partial", "Expected abstention", "Unsupported", "Expected signal match"];
  const values = [coverage.supported_cases, coverage.partial_cases, coverage.expected_abstentions, coverage.unsupported_cases, coverage.expected_signal_matches];
  setChart("coverage-chart", {
    type: "bar",
    data: { labels, datasets: [{ label: "Controlled case count", data: values, backgroundColor: [colors.green, colors.blue, colors.rust, colors.red, colors.teal] }] },
    options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (item) => item.dataIndex === 4 ? `${item.raw} of ${coverage.expected_signal_match_eligible} eligible cases` : `${item.raw} cases` } } }, scales: { x: { beginAtZero: true } } }
  });
}

function renderRtlChart(rtl) {
  const statuses = [...new Set([...Object.keys(rtl.summary.native.coverage), ...Object.keys(rtl.summary.antlr.coverage)])];
  setChart("rtl-chart", {
    type: "bar",
    data: {
      labels: statuses,
      datasets: [
        { label: "Native", data: statuses.map((status) => rtl.summary.native.coverage[status] ?? 0), backgroundColor: colors.teal },
        { label: "ANTLR", data: statuses.map((status) => rtl.summary.antlr.coverage[status] ?? 0), backgroundColor: colors.blue }
      ]
    },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
  });
}

function render(report, analysis) {
  const metrics = projectBenchmarkMetrics(report);
  const hero = document.getElementById("hero-metrics");
  hero.replaceChildren();
  appendMetric(hero, "FUSE version", metrics.fuse_version);
  appendMetric(hero, "FUSE source revision", metrics.fuse_sha?.slice(0, 12) ?? "unknown", report.benchmark.fuse_source_working_tree_dirty ? "source tree contained changes" : "clean FUSE source tree");
  appendMetric(hero, "Benchmark harness", metrics.harness_sha?.slice(0, 12) ?? "unknown", report.benchmark.harness_working_tree_dirty ? "harness tree contained changes" : "clean harness tree");
  appendMetric(hero, "Pinned repositories", formatCount(metrics.repositories));
  appendMetric(hero, "Scanned files", formatCount(metrics.files_scanned));
  appendMetric(hero, "Source size", formatMiB(metrics.source_mebibytes), formatBytes(metrics.source_bytes_read));
  appendMetric(hero, "Aggregate throughput", formatRate(metrics.aggregate_files_per_second), "sum of files divided by summed scope median times");
  appendMetric(hero, "Controlled cases", formatCount(metrics.controlled_cases), "fixture coverage, not vulnerability accuracy");
  appendMetric(hero, "Platforms checked", formatCount(metrics.platforms_checked), "at least one recorded PASS or FAIL check");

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
  renderRtlChart(report.rtl);

  fillTable("engine-table", report.engine.scopes, [
    (item) => item.repository,
    (item) => item.repository_commit.slice(0, 12),
    (item) => formatCount(item.files_scanned),
    (item) => formatBytes(item.source_bytes_read),
    (item) => formatSeconds(item.wall_time_seconds.median),
    (item) => formatRate(item.files_per_second_at_median),
    (item) => `${item.mebibytes_per_second_at_median ?? "n/a"} MiB/s`,
    (item) => `${formatMiB(item.process_tree_rss_bytes.maximum / 1048576)} (${item.process_tree_rss_bytes.sampling_complete ? "sampling complete" : "sampling incomplete"})`,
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

  text("rtl-summary", `${report.rtl.selected_files} maintained RTL fixtures. Native: ${report.rtl.summary.native.elapsed_ms.toFixed(3)} ms, ${JSON.stringify(report.rtl.summary.native.coverage)}. ANTLR: ${report.rtl.summary.antlr.elapsed_ms.toFixed(3)} ms, ${JSON.stringify(report.rtl.summary.antlr.coverage)}. Corpus ${report.rtl.corpus_sha256}.`);
  text("formal-status", `${report.formal.status}: ${report.formal.reason}`);
  text("active-validation-status", `${report.active_validation.status}: ${report.active_validation.policy_note}`);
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
    (item) => item.doctor
  ]);
  text("release-comparison-status", `${report.release_comparison.status}: ${report.release_comparison.reason}`);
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
  .then(({ benchmark, analysis }) => render(benchmark, analysis))
  .catch((error) => {
    status.textContent = `Benchmark unavailable: ${error.message}`;
    status.classList.add("benchmark-error");
  });
