**Current stable release:** `0.5.0`, published from the canonical `v0.5.0` tag through GitHub Trusted Publishing.

**Source candidate:** `0.6.0rc3`, prepared after the clean campaign handoff. It is not stable and does not replace 0.5.0.

# Release process

VIGIL-FUSE remains in the 0.x alpha series. Version 0.5.0 is the current canonical stable release and includes the reviewed standalone migration and security adapters. The 0.6.0rc3 source candidate is undergoing separate release validation. Shantanu is the copyright holder for current and future releases. VIGIL-IoT remains the project organization and repository namespace. The source is available under a custom license, not an OSI-approved open-source license.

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

The 0.4.0 acceptance record above is historical. Version 0.5.0 remains the latest stable package. The 0.6.0rc3 candidate uses the Git tag `v0.6.0-rc3` and PyPI version `0.6.0rc3`; the existing trusted-publishing workflow validates those filenames before upload. A GitHub prerelease and PyPI RC may be created only after the clean release pull request is merged with required checks passing. Stable 0.6.0 requires a later release decision and is not part of this candidate.
