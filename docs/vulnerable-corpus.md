# Controlled validation corpus

The `validation/vulnerable-corpus` branch is a standalone orphan branch containing only its manifest, schema, tools, documentation, and intentionally insecure synthetic fixtures. It has no FUSE package source. CI fetches the branch and scans a temporary snapshot with the current FUSE checkout.

The corpus checks command-line discovery, analysis, findings, coverage, and analyzer statuses across repository-style cases. Internal unit fixtures continue to test individual functions and rules. Neither set establishes field precision or recall.

## Run locally

From the FUSE repository root, install the test and parser dependencies, then run the inventory comparison and full corpus from both the source checkout and installed package:

```powershell
python -m pip install ".[test,matlab,antlr]"
python scripts/check_vulnerable_corpus_drift.py
python scripts/validate_vulnerable_corpus.py --output-dir reports/vulnerable-corpus
python scripts/validate_vulnerable_corpus.py --installed-package --output-dir reports/vulnerable-corpus/installed
```

The runner fetches `validation/vulnerable-corpus`, validates its schema and fixture hashes, and scans each declared target with network access disabled. By default, subprocesses import FUSE from the current source checkout. `--installed-package` removes the source tree from `PYTHONPATH` and uses the package installed in the active Python environment. Reports are written to the selected output directory as `current.json` and `current.md`. Use `--corpus-path PATH` to run against an existing local checkout without fetching. Use repeatable `--case CASE_ID` arguments only for diagnosis; a selected run is partial evidence and does not replace the full run.

The JSON report identifies both source versions and commits, includes the manifest SHA-256, and records discovered and represented rules, case outcomes, optional tools, and failures. The Markdown report groups the observed results by case type. Do not combine these counts into an accuracy percentage.

## Update policy

Submit fixture, manifest, schema, and documentation changes through a pull request based on `validation/vulnerable-corpus`. Review expected results by hand. CI checks the Draft 2020-12 schema, declared inventory, path safety, and fixture hashes. It never runs fixture programs and never rewrites expected results. See the corpus branch's [update policy](https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/validation/vulnerable-corpus/docs/update-policy.md) and [protection policy](https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/validation/vulnerable-corpus/docs/branch-protection.md).
