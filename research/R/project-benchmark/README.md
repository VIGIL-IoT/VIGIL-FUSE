# FUSE project benchmark analysis

This renv project analyzes the canonical artifact at
`reports/project-benchmark/current.json`. It writes the parity summary,
`current.md`, and SVG charts into `reports/project-benchmark/`.

Restore the pinned R environment, then run from this directory:

```powershell
Rscript analyze.R
```

The runner records measurements before this analysis step. The R script does
not rescan repositories or change benchmark cases. It verifies that its
aggregates match the Python summary embedded in the canonical JSON.

Run `Rscript analyze.R --check` from this directory to recompute and compare
the checked-in Markdown, summary JSON, and SVG charts. The script resolves the
repository root from this working directory so renv activates the locked
packages and the default input and output paths point to the repository.
