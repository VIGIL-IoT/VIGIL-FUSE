# FUSE website

**Status:** active static source in this branch. Vercel builds the site into `dist/`; this repository change does not confirm a production deployment.

## Source and build

- `site/index.html`, `site/styles.css`, and `site/script.js` define the semantic page, visual system, and small interactions.
- `site/hero-scene.js` is a lazy-loaded Three.js enhancement. The HTML SVG remains visible if JavaScript, WebGL, or motion support is unavailable.
- `scripts/build-site.mjs` runs Vite and copies the support matrix, diagrams, historical scan routes, and selected figures into `dist/`.
- `vercel.json` serves the generated static directory and applies the security headers to every route.
- `docs/decisions/ADR-0008-static-vite-site.md` records why the site remains static.

The site describes the stable FUSE 0.6.0 package and finding report schema 1.18. The capability descriptions come from the packaged support matrix. Repository scan snapshots are dated historical records and are not presented as current product metrics.

## Local preview

```powershell
npm ci
npm run update:site-csp
npm run build:site
python -m http.server 4173 --directory dist
```

Open `http://127.0.0.1:4173/`. To run the site checks after the build:

```powershell
python -m pytest tests/test_site_security_headers.py tests/test_site_build.py
```

The Archify workflow source and regeneration procedure are documented in [generated artifacts](generated-artifacts.md). The finding Anatomy and Diagram Design figures are existing checked-in FUSE artifacts.
