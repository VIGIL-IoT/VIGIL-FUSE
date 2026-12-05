# Website generated artifacts

This page records the source and regeneration path for diagrams that the Vercel site serves. The site build copies these artifacts into `dist/`; it does not regenerate their authored content.

## Interactive scan workflow

- Source: `site/diagrams/fuse-scan.workflow.json`
- Output: `site/diagrams/fuse-scan.html`
- Generator: Archify `v3.3.4`, Apache-2.0, from `https://github.com/tt-a1i/archify` tag commit `6505e18b86000b064598a3019c3d943766bd9375`.
- FUSE source citations are pinned to the clean repository revision `4afc396d8e7becb881806641083e2898efe6c24a`. The CLI validates cited files and line ranges before delivery.

To regenerate, check out the recorded Archify tag into a local directory and run:

```powershell
$env:ARCHIFY_CHECKOUT = 'C:\tools\archify-v3.3.4'
node "$env:ARCHIFY_CHECKOUT\archify\bin\archify.mjs" finalize workflow site/diagrams/fuse-scan.workflow.json site/diagrams/fuse-scan.html --repo-root . --quality showcase --json
npm run update:site-csp
node "$env:ARCHIFY_CHECKOUT\archify\bin\archify.mjs" check site/diagrams/fuse-scan.html --json
```

The `finalize` command runs schema validation, delivery, strict artifact checks, and the Archify browser check. It writes local `.delivery.json`, `.finalize.json`, `.finalize-summary.json`, and `.browser-check.json` receipts beside the artifact. These machine-specific receipts are ignored by Git. If a local browser cannot shut down cleanly, inspect the receipt and use the manual responsive site review as separate evidence.

The workflow represents the current default native scan path and a selected-evidence branch. It describes coverage outcomes explicitly and keeps severity, confidence, applicability, and validation as separate finding fields. Its claims are tied to the cited CLI, scanner, model, and report source ranges.

## Reused FUSE diagrams

- `docs/figures/fuse-finding-model.svg` is the existing conceptual Anatomy model of a finding. The site identifies it as a teaching figure, not a scan output.
- `docs/figures/fuse-trust-boundaries.svg` and `docs/diagrams/fuse-trust-boundaries.html` are the existing trust-boundary figure and editable Diagram Design source.
- `site/diagrams/fuse-ghidra-pipeline.html` remains the existing optional Ghidra path figure.

These figures were reused instead of creating parallel versions. The Vite build copies the SVGs and editable trust-boundary source into `dist/assets/`.

## Content Security Policy hashes

Inline script and style blocks in the shipped HTML are covered by SHA-256 sources in `vercel.json`. After editing or regenerating any HTML page, run `npm run update:site-csp`, then review the Vercel diff and run `python -m pytest tests/test_site_security_headers.py`. The policy keeps scripts free of `unsafe-inline` and `unsafe-eval`; style attributes remain allowed only for the existing standalone diagram readers.
