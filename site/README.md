# Website source

The FUSE website is a static product guide. `npm run build:site` bundles the page and local Three.js scene, then copies standalone diagrams, support data, and dated report routes to `dist/` for Vercel.

This source tree does not run scans or upload project data. The README and `docs/` remain the canonical technical references. A successful local build does not prove that a hosted deployment is current.
