# FUSE project benchmark artifacts

`current.json` is the canonical machine-readable result. It records the pinned
FUSE artifact, benchmark harness and method, corpus, machine, scan scopes,
measurements, and limitations. The result is validated against
`research/project-benchmark/project-benchmark.schema.json`.

`analysis-summary.json`, `current.md`, and `charts/*.svg` are generated from the
canonical JSON by `research/R/project-benchmark/analyze.R`. They contain
separate engineering measures; they do not define an aggregate FUSE score or
claim vulnerability accuracy. `controlled-coverage.json` retains the source
fixture data used by the benchmark.

`index.json` lists the current result and preserved history. A history entry is
selectable for direct comparison only when its schema, method version, and
corpus hash match the compatibility basis in the index. Earlier or incompatible
results remain archived and are labelled non-comparable. Do not edit an
archived benchmark or its generated outputs in place. Use
`scripts/archive_project_benchmark.py` to add a validated snapshot; its
`--refresh-existing` option is limited to regeneration from byte-identical
canonical JSON.

The current snapshot identifies FUSE 0.7.0rc2 at
`fc7890eb297a7fa39d343c10c67659cbde544f97`, benchmark method 1.2.0, and the
six-repository corpus 1.0.0. Its reproduction steps and evidence limits are in
[`research/project-benchmark/README.md`](../../research/project-benchmark/README.md).
The interactive view is `/benchmarks/fuse/`; the built site serves the history
index and archived artifacts below `dist/data/project-benchmark/`.
