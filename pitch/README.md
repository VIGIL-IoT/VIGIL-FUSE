# VIGIL-FUSE pitch deck

The static presentation lives in this directory. It uses plain HTML, CSS, and JavaScript with no build step or runtime service.

## Edit

- Add or revise a slide in `index.html`. Keep `data-kind="primary"` on the 18 main slides and `data-kind="appendix"` on technical appendix slides.
- Adjust layout and colors in `styles.css`.
- Navigation, keyboard input, direct slide hashes, full-screen mode, and touch swipes are in `deck.js`.
- Keep repository claims linked to their source and preserve the current, partial, experimental, and planned distinctions.

## Preview locally

From the repository root, run:

```powershell
python -m http.server 8000
```

Open `http://localhost:8000/pitch/`. Stop the server with `Ctrl+C`.

## Export to PDF

Open the presentation in a browser, choose Print, and select Save to PDF. The print stylesheet uses one 16:9 page per slide, includes the appendix, and hides browser controls. Enable background graphics in the print dialog for the intended colors.

## GitHub Pages

The existing `report-pages.yml` workflow publishes the pitch at `/pitch/` alongside the evaluation report. Pull requests run the pitch validator and upload a preview artifact; only the normal `main` deployment publishes Pages. After a change is merged to `main`, the existing Pages workflow deploys the updated pitch.