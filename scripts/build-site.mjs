import { cp, lstat, mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { build } from "vite";
import { assertRegularTree } from "./site_build_safety.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const site = resolve(root, "site");
const output = resolve(root, "dist");

await build({ configFile: resolve(root, "vite.config.mjs") });

for (const directory of ["assets", "data", "diagrams", "fresh-validation", "regression"]) {
  await cp(resolve(site, directory), resolve(output, directory), { recursive: true });
}
await cp(resolve(site, "styles.css"), resolve(output, "styles.css"));

const figureOutput = resolve(output, "assets", "figures");
const diagramOutput = resolve(output, "assets", "diagrams");
await mkdir(figureOutput, { recursive: true });
await mkdir(diagramOutput, { recursive: true });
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

const projectBenchmarkSource = resolve(root, "reports", "project-benchmark");
const projectBenchmarkOutput = resolve(output, "data", "project-benchmark");
let projectBenchmarkSourceExists = true;
try {
  await lstat(projectBenchmarkSource);
} catch (error) {
  if (error.code === "ENOENT") projectBenchmarkSourceExists = false;
  else throw error;
}
if (projectBenchmarkSourceExists) {
  await assertRegularTree(projectBenchmarkSource);
}
await mkdir(resolve(projectBenchmarkOutput, "charts"), { recursive: true });
await mkdir(resolve(projectBenchmarkOutput, "snapshots"), { recursive: true });
for (const name of ["current.json", "analysis-summary.json", "controlled-coverage.json", "current.md", "index.json"]) {
  try {
    await cp(resolve(projectBenchmarkSource, name), resolve(projectBenchmarkOutput, name));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}
try {
  for (const name of await readdir(resolve(projectBenchmarkSource, "charts"))) {
    if (name.endsWith(".svg")) {
      await cp(
        resolve(projectBenchmarkSource, "charts", name),
        resolve(projectBenchmarkOutput, "charts", name)
      );
    }
  }
} catch (error) {
  if (error.code !== "ENOENT") throw error;
}
try {
  await cp(
    resolve(projectBenchmarkSource, "snapshots"),
    resolve(projectBenchmarkOutput, "snapshots"),
    { recursive: true }
  );
} catch (error) {
  if (error.code !== "ENOENT") throw error;
}

console.log("Built the Vite site and copied its static benchmark, report, diagram, and archive routes to dist/.");
