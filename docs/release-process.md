**Stable release:** `0.6.0`, published from the verified canonical `v0.6.0` tag through GitHub Trusted Publishing.

# Release process

VIGIL-FUSE remains in the 0.x alpha series. Version 0.6.0 is the current canonical stable release and includes the reviewed 0.6 security-analysis, evaluation, dynamic-evidence, reasoning, and CLI work. Shantanu is the copyright holder for current and future releases. VIGIL-IoT remains the project organization and repository namespace. The source is available under a custom license, not an OSI-approved open-source license.

The license has not received external legal review. PyPI Support issue [#12999](https://github.com/pypi/support/issues/12999) remains open. A successful upload is not PyPI policy approval. The current owner decision and historical license record are in the [rights and distribution record](governance/rights-review-packet.md).

## 0.4.0 release acceptance record

From a clean working tree on the release-preparation branch:

```powershell
python -m pip install -e ".[dev]"
python -m pytest -q
python -m coverage run -m pytest -q
python -m coverage report -m --fail-under=75
python -m ruff check src tests scripts
python -m ruff format --check src tests scripts
python -m mypy
python scripts/validate_docs.py
python scripts/evaluate_rule_benchmark.py --check
python -m build
python -m twine check dist/*
```

Install the built wheel in a fresh virtual environment and verify:

```powershell
vigil-fuse --version
vigil-fuse --help
vigil-fuse doctor
vigil-fuse scan --help
```

Exercise representative text, JSON, and SARIF scans. Confirm machine-readable output contains no terminal banner. Keep build artifacts and test reports out of the repository.

## Version and release gates

- Use `0.4.0` for this authorized final release of the initial development scope. Do not bump to `1.0.0`; the project does not promise stable 1.x APIs.
- Require passing Linux, Windows, and macOS CI, the package build and clean-install smoke test, the quality and coverage job, Docker fixture integration, CodeQL, and the dedicated Ghidra integration workflow.
- Confirm no open secret-scanning alerts, the active `Protect main` ruleset, the `vigil-fuse` package metadata, and inclusion of the license in both distributions.
- Review the final diff for personal paths, secrets, generated temporary files, historical report changes, and unsupported security or firmware claims.
- Merge the release-preparation pull request only after all required checks pass.
- Create the annotated `v0.4.0` tag from the verified main commit, then publish GitHub release `FUSE 0.4.0`. The existing `pypi-publish.yml` workflow builds from that tag, runs Twine validation, checks the artifact version, and publishes through GitHub Trusted Publishing in the `pypi` environment.
- Verify the public PyPI metadata, custom license identifier, included `LICENSE`, artifact hashes, and a clean installation reporting `vigil-fuse --version` as `0.4.0`.
- Record the commit and tag SHAs, wheel and source archive SHA-256 hashes, release and package URLs, publication date, and CI, CodeQL, and Ghidra workflow runs in the [completion record](PROJECT_COMPLETION.md).

PyPI's [Terms of Service](https://policies.python.org/pypi.org/Terms-of-Service/) describe the rights required for PSF, PyPI users, and mirrors to redistribute unmodified package files. License v1.2 includes a narrow grant for Official PyPI Distributions. This project has not received a PyPI-specific approval, and publication must not be described as approval. The [current Acceptable Use Policy](https://policies.python.org/pypi.org/Acceptable-Use-Policy/) and support issue remain documented in the rights record.

## Current release status

The 0.4.0 acceptance record above is historical. The RC1, RC2, and RC3 tags and PyPI distributions remain prerelease evidence. Stable 0.6.0 uses the annotated `v0.6.0` tag and the package version `0.6.0`; the trusted-publishing workflow validates those filenames before upload. The [0.6.0 release audit](releases/0.6-readiness.md) records the stable release gates and their evidence.

## Controlled validation corpus gate

Before cutting any FUSE release candidate or stable release, compare the current rule and capability inventory with the protected [`validation/vulnerable-corpus` branch](https://github.com/VIGIL-IoT/VIGIL-FUSE/tree/validation/vulnerable-corpus). New or materially changed scanners require an explicit corpus review. Resolve drift findings through a pull request to the corpus branch before treating the gate as current.

- [ ] The protected vulnerable corpus is current for this FUSE rule and capability inventory.
- [ ] The full corpus passes against the release artifact.

Run the checks from a clean FUSE checkout:

```powershell
python scripts/check_vulnerable_corpus_drift.py
python -m pip install ".[test,matlab,antlr]"
python scripts/validate_vulnerable_corpus.py --output-dir reports/vulnerable-corpus
python scripts/validate_vulnerable_corpus.py --installed-package --output-dir reports/vulnerable-corpus/installed
```

Release evidence records the FUSE SHA and version, corpus branch SHA and independent corpus version, manifest SHA-256, native rule coverage, and positive, negative, abstention, partial, skipped, and optional-unavailable case counts. Review the machine-readable `current.json` and Markdown `current.md`; do not summarize the corpus as a single accuracy percentage. A passing corpus run demonstrates controlled regression behavior only. It does not establish field precision or recall. Relevant pull requests, main branch updates, and version tags run the [corpus CI gate](../.github/workflows/fuse-vulnerable-corpus.yml).
