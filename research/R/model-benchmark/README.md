# FUSE model benchmark R analysis

The analysis reads the versioned Python result artifact, independently recomputes
its run-level aggregates, and writes the statistical summary, Markdown report,
and SVG charts under `reports/model-benchmark/`.

The project uses `renv.lock` to pin R and package versions, including `svglite`
for text based SVG output with a fixed Arial family. From this directory,
restore the library with `Rscript -e "renv::restore(prompt = FALSE)"`. Run
`Rscript analyze.R` to regenerate outputs and `Rscript analyze.R --check` to
check parity and generated files without changing the checked-in outputs.

The R results are descriptive. Wilson intervals use the 95% score method and do
not imply significance. The Python aggregate remains in the source artifact; R
fails closed if its independently calculated counts or rates disagree.
