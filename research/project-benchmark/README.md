# FUSE project benchmark

This benchmark measures FUSE as a scanner, analysis engine, RTL parser, bounded
validation tool, report generator, and installable package. It is independent of
the optional model review benchmark at `/benchmarks/model/`. It defines no
composite FUSE score and makes no vulnerability-accuracy claim.

## Frozen corpus and candidate

The purposive six-repository cohort is pinned in [`corpus.json`](corpus.json)
(corpus 1.0.0, SHA-256
`a5d859d42a26ddd49dca2dbc266d088c00bc4f9b70dfa511393faa1eb876435e`). The
selection covers Mynewt, Mbed TLS, OpenThread, ESP-IoT-Solution, Home Assistant
Core, and Verilator. It is an engineering sample, not a representative
population or a security-accuracy dataset. Repository commits, license metadata,
selected paths, and selection rationale are recorded in the manifest and the
canonical result.

The measured scanner was the published FUSE 0.7.0rc2 wheel from PyPI, SHA-256
`418603921ca1d7a4b1fa888dc32051dea1e50fe7247ea387f421b37e57bd28ac`. The
paired 0.6.0 baseline wheel was also installed from PyPI. Both ran on Windows 11
with Python 3.14.7 and the same six repository commits, common scan settings,
and offline core-only configuration. The 0.7.0rc2 run used one warmup and three
measured repetitions. Network access and optional external analyzers were
disabled during scans. The current result records all machine, artifact,
configuration, timing, and coverage provenance.

## Reproduce on Windows

Run these commands from the repository root. They prepare the exact pinned
checkouts and install the published artifacts into isolated Python 3.14
environments. Repository checkout preparation uses Git network access; the
scanner measurements themselves run with network access disabled.

```powershell
New-Item -ItemType Directory -Force ..\artifacts | Out-Null
py -3.14 scripts\prepare_repository_benchmark_cohort.py `
  --manifest research\project-benchmark\corpus.json `
  --checkouts ..\fuse-project-benchmark-checkouts

py -3.14 -m pip download --no-deps --dest ..\artifacts vigil-fuse==0.7.0rc2
py -3.14 -m pip download --no-deps --no-binary :all: --dest ..\artifacts vigil-fuse==0.7.0rc2
py -3.14 -m pip download --no-deps --dest ..\artifacts vigil-fuse==0.6.0

py -3.14 -m venv ..\fuse-project-benchmark-env
py -3.14 -m venv ..\fuse-project-benchmark-0.6-py3147-env
$benchmarkPython = (Resolve-Path ..\fuse-project-benchmark-env\Scripts\python.exe).Path
$baselinePython = (Resolve-Path ..\fuse-project-benchmark-0.6-py3147-env\Scripts\python.exe).Path
$wheel = (Resolve-Path ..\artifacts\vigil_fuse-0.7.0rc2-py3-none-any.whl).Path
$baselineWheel = (Resolve-Path ..\artifacts\vigil_fuse-0.6.0-py3-none-any.whl).Path
$sdist = (Resolve-Path ..\artifacts\vigil_fuse-0.7.0rc2.tar.gz).Path
$rscriptCommand = Get-Command Rscript -ErrorAction SilentlyContinue
$rscript = $rscriptCommand.Source
if (-not $rscript) {
  foreach ($rRoot in @("$env:LOCALAPPDATA\Programs\R", "$env:ProgramFiles\R")) {
    if (Test-Path $rRoot) {
      $rscript = Get-ChildItem $rRoot -Filter Rscript.exe -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
      if ($rscript) { break }
    }
  }
}
if (-not $rscript) { throw "Install R 4.6.1 and set the Rscript.exe path in `$rscript." }

& $benchmarkPython -m pip install --upgrade pip
& $benchmarkPython -m pip install --no-deps $wheel
& $benchmarkPython -m pip install jsonschema psutil antlr4-python3-runtime==4.13.2
& $baselinePython -m pip install --upgrade pip
& $baselinePython -m pip install --no-deps $baselineWheel

Set-Location research\R\project-benchmark
& $rscript -e "renv::restore()"
Set-Location ..\..\..

& $benchmarkPython scripts\run_project_benchmark.py `
  --manifest research\project-benchmark\corpus.json `
  --checkouts ..\fuse-project-benchmark-checkouts `
  --output-dir reports\project-benchmark `
  --warmups 1 `
  --repetitions 3 `
  --timeout-seconds 900 `
  --sample-interval-ms 20 `
  --rscript $rscript `
  --distribution-mode installed `
  --artifact-file $wheel `
  --sdist-file $sdist `
  --artifact-source pypi `
  --hosted-platform-evidence ..\artifacts\fuse-project-platform-evidence.json `
  --baseline-python $baselinePython `
  --baseline-wheel $baselineWheel `
  --baseline-artifact-source pypi

py -3.14 scripts\archive_project_benchmark.py
py -3.14 scripts\render_project_benchmark_readme.py
npm run test:site
npm run build:site
py -3.14 -m pytest tests\test_site_build.py -q
```

The runner checks the installed distribution against the supplied wheel, exact
Python-version parity for the release comparison, pinned checkout commits,
corpus and RTL hashes, scan coverage, and platform evidence source identity. It
records partial coverage as partial and unavailable telemetry as not measured.
Do not replace pinned commit IDs with a moving branch or use a source-tree run
as evidence about a published wheel. For a local harness-only run, the
`source_tree` distribution mode is available but is a different measurement.

To validate generated outputs without rewriting them, run
`Rscript analyze.R --check` from `research/R/project-benchmark`, then run
`py -3.14 scripts/archive_project_benchmark.py --check` and
`py -3.14 scripts/render_project_benchmark_readme.py --check` from the repository
root. Install the locked R packages with `renv::restore()` before the first R
run.

## Results and interpretation

The canonical result is [`reports/project-benchmark/current.json`](../../reports/project-benchmark/current.json).
R produces [`current.md`](../../reports/project-benchmark/current.md),
`analysis-summary.json`, and static SVG charts from that JSON. The report and
dashboard keep engine throughput, memory, controlled fixtures, RTL extraction,
formal outcomes, authorization policy, packaging, and platform evidence as
separate measurements. Candidate counts are unadjudicated scan observations,
not vulnerabilities.

The latest run covered six scopes, 18,005 scanned files, and 114,514,690 source
bytes (109.210 MiB). Its summed per-scope medians were 78.523 seconds for
0.7.0rc2 and 67.556 seconds for 0.6.0; the candidate was 16.2% slower on this
single Windows host. All six paired scopes had the same selected files, bytes,
and skip counts. This is an engineering runtime comparison, not a security
quality comparison or cross-platform performance result.

Controlled coverage contains 76 existing fixtures: 20 supported, 56 partial,
17 expected abstentions, and 1 unsupported. Expected-signal matches were 58
of 59 eligible cases. These fixture results are not field precision, recall,
or vulnerability accuracy. The RTL comparison covered 23 files across three
cohorts. Native and ANTLR results are reported separately; their structural
differences do not imply parser equivalence. Formal evidence has five cases,
three comparable cases with agreement, and two not comparable. Runtime, trace,
and artifact-size telemetry for each formal case was not reported. Authorization
policy checks passed 5/5, with zero live target runs. Three repeated normalized
reports were deterministic.

The published wheel is 1,055,641 bytes and the source distribution is 1,234,913
bytes. Hosted platform evidence includes 12 Windows, Linux, and macOS job
records; those checks are not performance measurements. The local package
install smoke checks passed, but package test-suite execution was not part of
that install check. A clean optional-extra install matrix, dedicated doctor
state cases, failure/zero-finding semantics, malformed-input cases, and
cancellation/limit cases were not run. The private TLS lab record is incomplete
and excluded from measured TLS results.

## History and dashboard

[`reports/project-benchmark/index.json`](../../reports/project-benchmark/index.json)
indexes versioned snapshots. A snapshot is directly selectable only when its
schema, method version, and corpus hash match the current compatibility basis.
Older snapshots remain archived and visibly non-comparable. The dashboard is
available at `/benchmarks/fuse/`; the main `/benchmarks/` page keeps the FUSE
product benchmark separate from the model review benchmark. The site build
copies the index and archived artifacts into static routes under
`dist/data/project-benchmark/`.
