# ADR-0008: Static Vite website with a local Three.js enhancement

- **Status:** accepted
- **Date:** 2026-12-05

## Context

FUSE already serves a static product site through Vercel. The website has no server-side route or service requirement. It does need a local Three.js bundle, a lazy scene chunk, and a reproducible copy step for its existing standalone diagrams, support data, and dated report routes. Semantic HTML must remain usable if JavaScript or WebGL is unavailable.

## Decision

Keep the site static. Use Vite to bundle the page, CSS, and locally installed Three.js package into `dist/`. Keep `site/` as authored source and copy the preserved static routes and selected documentation figures during the build. Vercel serves only the generated static output.

Load the procedural scene from a dynamic import after the hero approaches the viewport. The SVG fallback remains visible until a successful WebGL render. Reduced-motion users keep the static illustration. The scene has no remote runtime assets, external model downloads, or post-processing dependency.

Use direct Three.js. The scene is a background explanation of selected evidence layers, not a scan simulator. Finding semantics, scan states, and limitations stay in ordinary HTML and the checked Archify workflow.

## Options considered

| Option | Decision |
| --- | --- |
| Keep handwritten static files with a remote Three.js import | Rejected because it adds a network dependency and makes the site CSP looser. |
| Migrate to Next.js and React | Rejected because the site has one primary page, existing static child routes, no server behavior, and no component system that needs React. |
| Static site with Vite and direct Three.js | Chosen because it preserves Vercel's static delivery while providing a local dependency, a separate lazy scene chunk, and a reproducible output directory. |
| React Three Fiber | Rejected because the scene is one small custom illustration and does not need a React renderer. |

## Consequences

- A Node build is required to produce the Vercel output. Production pages remain static and need no Node server.
- Vite and Three.js are exact-pinned in `package.json` and `package-lock.json`; both packages publish under MIT licenses.
- Vercel's output directory changes from `site/` to `dist/`. The ignore command must include every source and configuration input that changes the generated output.
- The page remains readable without the scene. The site build and tests check local assets, copied routes, reduced-motion handling, CSP, and generated output references.
- The production deployment remains unverified until the draft branch is reviewed and merged under repository policy.
