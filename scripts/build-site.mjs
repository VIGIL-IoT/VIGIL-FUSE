import { cp, mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { build } from "vite";
import { validateGeneratedData, writeStaticCasePages } from "./export_fuse_in_action.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const site = resolve(root, "site");
const output = resolve(root, "dist");

await validateGeneratedData();
await build({ configFile: resolve(root, "vite.config.mjs") });

for (const directory of ["assets", "data", "diagrams", "fresh-validation", "regression"]) {
  await cp(resolve(site, directory), resolve(output, directory), { recursive: true });
}
await cp(resolve(site, "styles.css"), resolve(output, "styles.css"));

await writeStaticCasePages(output);

const figureOutput = resolve(output, "assets", "figures");
const diagramOutput = resolve(output, "assets", "diagrams");
await mkdir(figureOutput, { recursive: true });
await mkdir(diagramOutput, { recursive: true });
await cp(resolve(root, "docs", "figures", "vigil-fuse-cybersecurity-scanner-banner.png"), resolve(figureOutput, "vigil-fuse-cybersecurity-scanner-banner.png"));
await cp(resolve(root, "docs", "figures", "fuse-finding-model.svg"), resolve(figureOutput, "fuse-finding-model.svg"));
await cp(resolve(root, "docs", "figures", "fuse-trust-boundaries.svg"), resolve(figureOutput, "fuse-trust-boundaries.svg"));
await cp(resolve(root, "docs", "diagrams", "fuse-trust-boundaries.html"), resolve(diagramOutput, "fuse-trust-boundaries.html"));

const benchmarkSource = resolve(root, "reports", "model-benchmark");
const benchmarkOutput = resolve(output, "data", "model-benchmark");
await mkdir(resolve(benchmarkOutput, "charts"), { recursive: true });
await mkdir(resolve(benchmarkOutput, "snapshots"), { recursive: true });
for (const name of ["current.json", "analysis-summary.json", "review-sample.json", "current.md"]) {
  try {
    await cp(resolve(benchmarkSource, name), resolve(benchmarkOutput, name));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}
for (const directory of ["charts", "snapshots"]) {
  const sourceDirectory = resolve(benchmarkSource, directory);
  try {
    for (const name of await readdir(sourceDirectory)) {
      if (!name.endsWith(".svg") && !name.endsWith(".json")) continue;
      await cp(resolve(sourceDirectory, name), resolve(benchmarkOutput, directory, name));
    }
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}
const snapshotEntries = [];
for (const name of await readdir(resolve(benchmarkOutput, "snapshots"))) {
  if (!name.endsWith(".json")) continue;
  const artifact = JSON.parse(await readFile(resolve(benchmarkOutput, "snapshots", name), "utf8"));
  snapshotEntries.push({
    label: `${artifact.benchmark_date} · ${String(artifact.candidate_commit || "unavailable").slice(0, 7)} · ${artifact.attempts_recorded}/${artifact.attempts_planned} runs · ${name.slice(-16, -5)}`,
    path: `snapshots/${name}`,
    current: false
  });
}
try {
  const artifact = JSON.parse(await readFile(resolve(benchmarkOutput, "current.json"), "utf8"));
  snapshotEntries.push({
    label: `${artifact.benchmark_date} · ${String(artifact.candidate_commit || "unavailable").slice(0, 7)} · ${artifact.attempts_recorded}/${artifact.attempts_planned} runs · current`,
    path: "current.json",
    current: true
  });
} catch (error) {
  if (error.code !== "ENOENT") throw error;
}
snapshotEntries.sort((left, right) => right.label.localeCompare(left.label));
await writeFile(resolve(benchmarkOutput, "index.json"), `${JSON.stringify({ snapshots: snapshotEntries }, null, 2)}\n`, "utf8");

console.log("Built the Vite site and copied its static benchmark, report, diagram, archive, and FUSE in Action routes to dist/.");
