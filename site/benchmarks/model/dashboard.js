import {
  Chart,
  BarController,
  BarElement,
  CategoryScale,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  Tooltip,
  Legend
} from "chart.js";
import {
  CATEGORIES,
  DISPOSITIONS,
  METRICS,
  findModel,
  formatCount,
  formatMetric,
  resourceSummaryRows,
  summarizeHumanReview,
  validateIndex,
  validateSnapshot
} from "./data.js";

Chart.register(BarController, BarElement, CategoryScale, LinearScale, LineController, LineElement, PointElement, Tooltip, Legend);

const colors = { red: "#e34439", green: "#7a9d8d", blue: "#4c7893" };
const snapshotSelect = document.querySelector("#snapshot-select");
const modelSelect = document.querySelector("#model-select");
const status = document.querySelector("#snapshot-status");
const charts = new Map();
let snapshots = [];
let selectedSnapshot = null;

function setText(element, value) { element.textContent = value == null || value === "" ? "n/a" : String(value); }
function appendCell(row, tag, value, className = "") {
  const cell = document.createElement(tag);
  cell.textContent = value == null ? "n/a" : String(value);
  if (className) cell.className = className;
  row.append(cell);
  return cell;
}
function setChart(id, config) {
  const canvas = document.querySelector(`#${id}`);
  const previous = charts.get(id);
  if (previous) previous.destroy();
  if (canvas) charts.set(id, new Chart(canvas, config));
}
function metricValue(model, name) { return model.summary.metrics[name]; }
function renderMetricCards(model) {
  const grid = document.querySelector("#metric-grid");
  grid.replaceChildren();
  for (const [key, label] of METRICS) {
    const metric = metricValue(model, key);
    const card = document.createElement("article");
    card.className = "metric-card";
    const title = document.createElement("h3"); title.textContent = label;
    const number = document.createElement("p"); number.className = "metric-number"; number.textContent = formatMetric(metric);
    const count = document.createElement("p"); count.className = "metric-count"; count.textContent = formatCount(metric);
    card.title = selectedSnapshot.metric_definitions?.[key] ?? "See metric definitions below.";
    card.append(title, number, count); grid.append(card);
  }
}
function renderQuality(model) {
  const selected = ["STRUCTURED_RESPONSE_RATE", "GROUNDING_PASS_RATE", "EXPECTED_DISPOSITION_RATE", "UNKNOWN_PRESERVATION_RATE", "CORRECT_ABSTENTION_RATE", "UNSUPPORTED_SECURITY_CLAIM_RATE"];
  const labels = selected.map((key) => METRICS.find(([name]) => name === key)?.[1] ?? key);
  const values = selected.map((key) => {
    const metric = metricValue(model, key);
    return metric.denominator > 0 && Number.isFinite(metric.value) ? metric.value * 100 : null;
  });
  setChart("quality-chart", {
    type: "bar",
    data: { labels, datasets: [{ label: model.model_tag, data: values, backgroundColor: values.map((_, index) => index === 5 ? colors.red : colors.green), borderRadius: 3 }] },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { min: 0, max: 100, ticks: { callback: (value) => `${value}%` } } }, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (context) => `${context.raw == null ? "n/a" : `${context.raw.toFixed(1)}%`} · ${formatCount(metricValue(model, selected[context.dataIndex]))}` } } } }
  });
  const body = document.querySelector("#quality-table tbody"); body.replaceChildren();
  for (const key of selected) {
    const metric = metricValue(model, key); const row = document.createElement("tr");
    appendCell(row, "th", METRICS.find(([name]) => name === key)?.[1] ?? key, "row-heading");
    appendCell(row, "td", formatCount(metric)); appendCell(row, "td", formatMetric(metric)); body.append(row);
  }
}
function renderCategories(model) {
  const data = CATEGORIES.map((category) => model.summary.category_metrics[category]);
  const labels = CATEGORIES.map((category) => category.replaceAll("_", " "));
  const metrics = data.map((entry) => entry.metrics.EXPECTED_DISPOSITION_RATE);
  const values = metrics.map((metric) => metric.denominator > 0 ? metric.value * 100 : null);
  setChart("category-chart", {
    type: "bar",
    data: { labels, datasets: [{ label: "Disposition agreement", data: values, backgroundColor: colors.blue, borderRadius: 3 }] },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { min: 0, max: 100, ticks: { callback: (value) => `${value}%` } } }, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (context) => `${formatMetric(metrics[context.dataIndex])} · ${formatCount(metrics[context.dataIndex])}` } } } }
  });
  const body = document.querySelector("#category-table tbody"); body.replaceChildren();
  CATEGORIES.forEach((category, index) => {
    const metric = metrics[index]; const row = document.createElement("tr");
    appendCell(row, "th", labels[index], "row-heading"); appendCell(row, "td", formatCount(metric)); appendCell(row, "td", formatMetric(metric)); body.append(row);
  });
}
function renderLatency(model) {
  const latency = model.summary.latency_seconds;
  const labels = ["Median", "P90", "P95"];
  const values = [latency.median, latency.p90, latency.p95].map((value) => Number.isFinite(value) ? value : null);
  setChart("latency-chart", {
    type: "line",
    data: { labels, datasets: [{ label: "Seconds", data: values, borderColor: colors.red, backgroundColor: colors.red, tension: 0.2, spanGaps: false }] },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, title: { display: true, text: "Seconds" } } }, plugins: { legend: { display: false } } }
  });
  const body = document.querySelector("#latency-table tbody"); body.replaceChildren();
  labels.forEach((label, index) => {
    const row = document.createElement("tr"); appendCell(row, "th", label, "row-heading");
    const value = values[index]; appendCell(row, "td", value == null ? "n/a" : `${value.toFixed(3)} s`); body.append(row);
  });
}
function renderResources(snapshot, model) {
  const body = document.querySelector("#resource-table tbody"); body.replaceChildren();
  for (const item of resourceSummaryRows(snapshot, model)) {
    const row = document.createElement("tr");
    appendCell(row, "th", item.label, "row-heading");
    appendCell(row, "td", item.value);
    appendCell(row, "td", item.coverage);
    body.append(row);
  }
}
function renderEvaluationNote(snapshot) {
  const note = document.querySelector("#evaluation-interpretation");
  const review = summarizeHumanReview(snapshot.manual_review);
  const classifications = review.classificationCounts;
  const reviewText = review.completed
    ? `Bounded sample review completed for ${review.reviewedCount}/${review.sampleCount} outputs: ${classifications["AUTOMATED FLAG FALSE POSITIVE"] ?? 0} automated flags judged false-positive, ${classifications["MODEL RESPONSE ACCEPTABLE"] ?? 0} responses acceptable, and ${classifications["MODEL RESPONSE OVERCAUTIOUS"] ?? 0} overcautious. This purposive sample is not full benchmark human validation.`
    : "Semantic human review is pending.";
  const allAbstained = snapshot.model_summaries.length > 0 && snapshot.model_summaries.every((model) => {
    const runs = snapshot.runs.filter((run) => run.model_tag === model.model_tag);
    return runs.length > 0 && runs.every((run) => run.score?.predicted_disposition === "UNABLE_TO_DETERMINE");
  });
  if (allAbstained) {
    const details = snapshot.model_summaries.map((model) => {
      const agreement = model.summary.metrics.EXPECTED_DISPOSITION_RATE;
      const unsupported = model.summary.metrics.UNSUPPORTED_SECURITY_CLAIM_RATE;
      return `${model.model_tag}: ${formatMetric(agreement)} expected disposition agreement (${formatCount(agreement)}); ${formatMetric(unsupported)} automated unsupported-claim flags (${formatCount(unsupported)})`;
    });
    note.textContent = `No model is recommended by this snapshot. Every recorded attempt returned UNABLE_TO_DETERMINE. ${details.join(". ")}. ${reviewText} Keep optional model review experimental.`;
  } else {
    note.textContent = `No default model recommendation is encoded by this snapshot. Compare the category and safety measures. ${reviewText}`;
  }
}
function renderConfusion(model) {
  const table = document.querySelector("#confusion-table");
  const caption = document.createElement("caption"); caption.textContent = "Expected disposition by model disposition";
  const thead = document.createElement("thead"); const headRow = document.createElement("tr");
  appendCell(headRow, "th", "Expected ↓ / model →");
  for (const disposition of DISPOSITIONS) appendCell(headRow, "th", disposition.replaceAll("_", " "));
  thead.append(headRow);
  const tbody = document.createElement("tbody");
  for (const expected of DISPOSITIONS) {
    const row = document.createElement("tr"); appendCell(row, "th", expected.replaceAll("_", " "), "row-heading");
    for (const predicted of DISPOSITIONS) appendCell(row, "td", model.summary.confusion_matrix[expected][predicted]);
    tbody.append(row);
  }
  table.replaceChildren(caption, thead, tbody);
}
function renderStability(model) {
  const value = model.summary.repetition_stability;
  setText(document.querySelector("#stability-value"), value.rate == null ? `n/a · ${value.stable_cases}/${value.eligible_cases} cases` : `${(value.rate * 100).toFixed(1)}% · ${value.stable_cases}/${value.eligible_cases} cases`);
}
function renderFailures(model) {
  const list = document.querySelector("#failure-list"); list.replaceChildren();
  const items = Object.entries(model.summary.failure_taxonomy ?? {}).sort(([left], [right]) => left.localeCompare(right));
  if (!items.length) { const item = document.createElement("li"); item.textContent = "No automated flags recorded"; list.append(item); return; }
  for (const [name, count] of items) { const item = document.createElement("li"); item.textContent = `${name.replaceAll("_", " ")}: ${count}`; list.append(item); }
}
function renderProvenance(snapshot, model) {
  const values = [
    ["Candidate FUSE SHA", snapshot.candidate_commit], ["FUSE version", snapshot.runtime?.fuse_version ?? "not recorded"],
    ["Benchmark schema", snapshot.schema_version], ["Dataset", `${snapshot.dataset.case_count} cases · ${snapshot.dataset.sha256}`],
    ["Exact model tag", model.model_tag], ["Model digest", model.digest], ["Ollama", snapshot.ollama_version],
    ["Date", snapshot.benchmark_date], ["Hardware", `${snapshot.hardware?.cpu ?? "CPU unavailable"} · ${(snapshot.hardware?.gpus ?? []).map((gpu) => gpu.name).join(", ") || "GPU unavailable"}`],
    ["Settings", JSON.stringify(model.settings)]
  ];
  const list = document.querySelector("#provenance"); list.replaceChildren();
  for (const [label, value] of values) {
    const wrapper = document.createElement("div"); const term = document.createElement("dt"); const detail = document.createElement("dd");
    term.textContent = label; detail.textContent = value == null ? "unavailable" : String(value); wrapper.append(term, detail); list.append(wrapper);
  }
}
function renderHumanSample(snapshot, modelTag) {
  const sample = snapshot.manual_review ?? {};
  const review = summarizeHumanReview(sample);
  setText(document.querySelector("#human-review-status"), review.status);
  const selectedCount = Array.isArray(sample.samples) ? sample.samples.length : 0;
  const method = typeof sample.method === "string" ? sample.method : "Sample method not recorded";
  const selectedFailures = Number.isInteger(sample.failure_sample_count) ? sample.failure_sample_count : "not recorded";
  const selectedPasses = Number.isInteger(sample.pass_sample_count) ? sample.pass_sample_count : "not recorded";
  setText(
    document.querySelector("#review-sample-method"),
    `${method} Selected entries: ${selectedFailures} failures and ${selectedPasses} passes (${selectedCount} total). ${review.completed ? `Human review recorded for ${review.reviewedCount}/${review.sampleCount}; these selected examples do not validate the full benchmark.` : "Review every response; automated outcomes are not human adjudication."}`
  );
  const body = document.querySelector("#review-table tbody"); body.replaceChildren();
  for (const item of (sample.samples ?? []).filter((entry) => entry.model_tag === modelTag)) {
    const row = document.createElement("tr");
    appendCell(row, "th", `${item.case_id} · repeat ${item.run_index}`, "row-heading");
    appendCell(row, "td", item.category ?? "unknown");
    appendCell(row, "td", item.model_tag);
    appendCell(row, "td", `${item.expected_disposition} → ${item.predicted_disposition ?? "no disposition"}; ${Array.isArray(item.automated_result?.risk_flags) ? item.automated_result.risk_flags.join(", ") : "no flags"}`);
    appendCell(row, "td", item.human_review?.classification ?? "PENDING HUMAN REVIEW");
    appendCell(row, "td", item.human_review?.status ?? "PENDING HUMAN REVIEW");
    appendCell(row, "td", item.human_review?.notes ?? ""); body.append(row);
  }
}
function renderRCharts(snapshot) {
  const container = document.querySelector("#r-chart-list"); container.replaceChildren();
  const known = ["quality-overview.svg", "dangerous-claims.svg", "category-performance.svg", "latency-quantiles.svg", "quality-vs-latency.svg", "repetition-stability.svg", "resources.svg"];
  for (const [index, file] of known.entries()) {
    const figure = document.createElement("figure"); const image = document.createElement("img"); const caption = document.createElement("figcaption");
    const label = file === "dangerous-claims.svg" ? "Automated failure and safety flags" : file.replaceAll("-", " ").replace(".svg", "");
    image.src = `/data/model-benchmark/charts/${file}`; image.alt = label; image.loading = index > 1 ? "lazy" : "eager";
    caption.textContent = label; figure.append(image, caption); container.append(figure);
  }
  const confusions = snapshot.model_summaries.map((item) => `confusion-${item.model_tag.replace(/[^a-zA-Z0-9_-]+/g, "-")}.svg`);
  for (const file of confusions) {
    const figure = document.createElement("figure"); const image = document.createElement("img"); const caption = document.createElement("figcaption");
    image.src = `/data/model-benchmark/charts/${file}`; image.alt = `Disposition confusion matrix for ${file}`; image.loading = "lazy"; caption.textContent = image.alt; figure.append(image, caption); container.append(figure);
  }
}
function renderSnapshot(snapshot, modelTag) {
  selectedSnapshot = snapshot;
  const model = findModel(snapshot, modelTag);
  if (!model) { status.textContent = `No results recorded for exact model tag ${modelTag}.`; return; }
  renderMetricCards(model); renderQuality(model); renderCategories(model); renderLatency(model);
  renderConfusion(model); renderStability(model); renderFailures(model); renderResources(snapshot, model); renderProvenance(snapshot, model); renderHumanSample(snapshot, modelTag); renderRCharts(snapshot); renderEvaluationNote(snapshot);
  const reviewStatus = summarizeHumanReview(snapshot.manual_review).status;
  status.textContent = `${snapshot.status} · ${snapshot.attempts_recorded}/${snapshot.attempts_planned} attempts · human review ${reviewStatus}`;
}
async function loadSnapshot(path) {
  const response = await fetch(`/data/model-benchmark/${path}`, { credentials: "same-origin" });
  if (!response.ok) throw new Error(`Snapshot request failed (${response.status})`);
  return validateSnapshot(await response.json());
}
async function init() {
  try {
    const response = await fetch("/data/model-benchmark/index.json", { credentials: "same-origin" });
    if (!response.ok) throw new Error(`History request failed (${response.status})`);
    const index = validateIndex(await response.json()); snapshots = index.snapshots;
    if (!snapshots.length) throw new Error("No benchmark snapshots are published yet");
    for (const item of snapshots) { const option = document.createElement("option"); option.value = item.path; option.textContent = item.label; snapshotSelect.append(option); }
    snapshotSelect.value = snapshots.find((item) => item.current)?.path ?? snapshots[0].path;
    const refresh = async () => {
      status.textContent = "Loading versioned benchmark data…";
      const choice = snapshots.find((item) => item.path === snapshotSelect.value);
      if (!choice) throw new Error("The selected snapshot is not in the checked history index");
      const snapshot = await loadSnapshot(choice.path);
      modelSelect.replaceChildren();
      for (const model of snapshot.model_summaries) { const option = document.createElement("option"); option.value = model.model_tag; option.textContent = model.model_tag; modelSelect.append(option); }
      if (!snapshot.model_summaries.length) {
        document.querySelector("#empty-state").hidden = false;
        setText(document.querySelector("#empty-state"), `No model results recorded. Status: ${snapshot.status}. Models skipped: ${(snapshot.models_skipped ?? []).map((item) => item.model_tag).join(", ") || "none"}.`);
        status.textContent = "No selected installed models produced results."; return;
      }
      document.querySelector("#empty-state").hidden = true;
      renderSnapshot(snapshot, modelSelect.value || snapshot.model_summaries[0].model_tag);
    };
    snapshotSelect.addEventListener("change", () => refresh().catch((error) => { status.textContent = error.message; }));
    modelSelect.addEventListener("change", () => { if (selectedSnapshot) renderSnapshot(selectedSnapshot, modelSelect.value); });
    await refresh();
  } catch (error) {
    status.textContent = `Benchmark data could not be loaded: ${error.message}`;
    document.querySelector("#empty-state").hidden = false;
    setText(document.querySelector("#empty-state"), "No publishable benchmark snapshot is available yet.");
  }
}

init();
