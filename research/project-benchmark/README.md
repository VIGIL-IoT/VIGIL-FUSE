# FUSE project benchmark

This benchmark measures FUSE itself. It is separate from the optional model
review benchmark at `/benchmarks/model/`.

## Reproduce a run

Prepare clean checkouts from the pinned manifest. The preparation script uses
the manifest's repository URLs and exact commits:

```powershell
python scripts/prepare_repository_benchmark_cohort.py `
  --manifest reports/repository-scans/fresh-validation-next/manifest.json `
  --checkouts ..\fuse-project-benchmark-checkouts
```

Then run the project benchmark with one warmup and three measured repetitions:

```powershell
python scripts/run_project_benchmark.py `
  --manifest reports/repository-scans/fresh-validation-next/manifest.json `
  --checkouts ..\fuse-project-benchmark-checkouts `
  --output-dir reports/project-benchmark `
  --warmups 1 `
  --repetitions 3 `
  --rscript Rscript
```

Install the locked R dependencies first from
`research/R/project-benchmark` with `renv::restore()`. If `Rscript` is already
on `PATH`, omit `--rscript`. The runner does not fetch source repositories; it
expects clean local checkouts whose commit IDs match the manifest.

The runner uses FUSE's existing pinned cohort harness. It disables network
access and optional external analyzers, checks scan coverage, captures wall
time samples and sampled process-tree RSS, compares normalized report contents
across repetitions, measures JSON/TXT/SARIF/PDF generation from one additional
canonical scan result, builds wheel and source distributions, and performs an
offline wheel install smoke check. It compares native and ANTLR RTL parsing on
the bounded maintained fixture corpus. The additional report-generation scan
is not included in engine throughput totals.

## Interpretation

The canonical JSON is `reports/project-benchmark/current.json`. It records the
FUSE version and source revision, machine and Python details, manifest and
repository commit hashes, per-scope measures, controlled coverage cases,
parser results, determinism checks, report-generation validation, package
sizes, and platform checks.

SHA-256 values for tracked text inputs normalize CRLF checkout endings to LF,
so the same repository content has the same source and RTL corpus hashes on
Windows, Linux, and macOS. Built wheel and sdist hashes cover their raw bytes.

Aggregate throughput is total scanned files divided by the sum of per-scope
median runtimes. Per-repository throughput and memory values remain visible.
RSS is sampled and may miss short peaks. Findings are scan observations, not
accuracy measurements.

Controlled coverage is copied from the existing security-coverage artifact.
Supported, partial, expected abstention, unsupported, and expected signal
match counts describe controlled fixtures. They are not vulnerability
accuracy or field precision. Formal measurements remain `NOT_MEASURED` unless
an actual tool-backed evidence artifact is supplied. Active validation is not
run by this benchmark. The 0.6.0 comparison remains `NOT_MEASURED` until a
same-host, same-Python, same-repository, common-core run is available.

Cross-platform rows use `PASS`, `FAIL`, `NOT_TESTED`, or `NOT_APPLICABLE` for
each check. A local run records only checks performed on that host. Windows,
Linux, and macOS results are never inferred from a different operating system.

## R report and site

R reads the canonical JSON and verifies that its aggregates match the Python
summary. It writes `analysis-summary.json`, `current.md`, and SVG charts into
`reports/project-benchmark/`. Recompute and verify those files with:

```powershell
Set-Location research/R/project-benchmark
Rscript analyze.R --check
```

The Vite build copies the canonical artifact and R outputs into the static
site. `/benchmarks/` links this engine benchmark and the separate model review
benchmark. `/benchmarks/fuse/` renders the engine data from the same JSON.
Normal CI validates the committed data, R parity, generated outputs, dashboard
loader, and site build. It does not rescan the real repositories.
