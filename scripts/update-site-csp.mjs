import { createHash } from "node:crypto";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const root = fileURLToPath(new URL("..", import.meta.url));

async function collectHtml(directory) {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) files.push(...await collectHtml(path));
    else if (entry.isFile() && entry.name.endsWith(".html")) files.push(path);
  }
  return files;
}

function hashesFor(contents, tagName) {
  const hashes = new Set();
  contents = contents.replace(/\r\n?/g, "\n");
  const expression = new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}\\s*>`, "gi");
  for (const [, body] of contents.matchAll(expression)) {
    if (!body.trim()) continue;
    const digest = createHash("sha256").update(body, "utf8").digest("base64");
    hashes.add(`'sha256-${digest}'`);
  }
  return [...hashes].sort();
}

const htmlPaths = [
  ...await collectHtml(resolve(root, "site")),
  ...await collectHtml(resolve(root, "docs", "diagrams")),
];
const html = await Promise.all(htmlPaths.map(path => readFile(path, "utf8")));
const scriptHashes = [...new Set(html.flatMap(contents => hashesFor(contents, "script")))].sort();
const styleHashes = [...new Set(html.flatMap(contents => hashesFor(contents, "style")))].sort();
const configPath = resolve(root, "vercel.json");
const config = JSON.parse(await readFile(configPath, "utf8"));
const header = config.headers.find(rule => rule.source === "/(.*)");
if (!header) throw new Error("Could not find the site-wide Vercel headers rule.");
const csp = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "form-action 'self'",
  "frame-ancestors 'self'",
  `script-src 'self' ${scriptHashes.join(" ")}`.trim(),
  "script-src-attr 'none'",
  `style-src 'self' ${styleHashes.join(" ")}`.trim(),
  "style-src-attr 'unsafe-inline'",
  "font-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-src 'self'",
  "upgrade-insecure-requests",
].join("; ");
const cspHeader = header.headers.find(item => item.key.toLowerCase() === "content-security-policy");
if (!cspHeader) throw new Error("Could not find the Content-Security-Policy header.");
cspHeader.value = csp;
await writeFile(configPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
console.log(`Updated Vercel CSP hashes for ${htmlPaths.length} local HTML documents.`);
