import { cp, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { build } from "vite";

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

console.log("Built the Vite site and copied its static report, diagram, and archive routes to dist/.");
