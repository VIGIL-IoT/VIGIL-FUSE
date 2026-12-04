# FUSE 0.6.1 Field Candidate Review

Status: complete

Baseline: `origin/main` at `835216d88fdf4bc50718b10cbfb99cfae9e532b0`

Release state: 0.6.0 remains unchanged. No 0.6.1 release was created.

## Candidate identity

- Review metadata ID: `FUSE-0.6.1-LOW-YAML-LOAD-COVERAGE`
- Rule: `FUSE-SW003`
- Repository: `marshmallow-code/apispec`
- Vulnerable revision: `dbcf142edcde81addb35b41f0159f9f2ac052b180`
- Fixed revision: `56fe1c66d917490f86b1feec8b7b7934853c0e4c`
- Finding identity and fingerprint: none. This is a review-metadata candidate, and neither scan emitted a finding.
- Candidate severity and confidence: not applicable because no finding exists. `FUSE-SW003` itself is medium severity and high confidence for the explicit unsafe call forms it recognizes.

## Raw campaign evidence

The campaign pair manifest pins both revisions and points to the fix commit and GitHub advisory. The 0.6.0 report bundles show 39 files discovered, selected, and scanned at each revision, with zero skipped files and zero findings. `FUSE-SW003` completed on each revision, evaluated six selected inputs, and conservatively excluded 33 inputs without its required markers. The scanner did not fail or skip the rule.

At the vulnerable revision, the production utility `apispec/yaml_utils.py` defines `load_yaml_from_docstring` and calls unqualified `yaml.load` on YAML extracted from a Python docstring. The fix changes this call to `yaml.safe_load`; the fix commit also updates documentation and a test. The commit message describes known security issues with `load()`.

The historical `setup.py` requirement is `PyYAML>=3.10` with no upper bound. That range permits versions older than 5.1, but the repository does not pin the environment used by the scan or prove which version a deployment resolved. GitHub's advisory says PyYAML versions before 5.1 allowed `yaml.load()` to execute code. This establishes a dependency-compatible risk, not the affected application's resolved dependency state.

The parser input is a docstring supplied to the utility. The available source and commit evidence do not establish attacker control of that docstring, a deployed call path, or runtime execution. No target code was executed.

## Authored controls

The controls below were passed directly to `FUSE-SW003` from the local 0.6.0 source at the recorded baseline. These tests invoke only FUSE's static analyzer. Each source snippet parsed fully.

| Control | Authored source | Expected | Observed |
| --- | --- | --- | --- |
| Positive | `import yaml; yaml.unsafe_load(data)` | One `FUSE-SW003` finding | One finding |
| Negative | `import yaml; yaml.safe_load(data)` | No finding | No finding |
| Context | `import yaml; yaml.load(docstring_yaml) or {}` | No finding under 0.6.0 semantics | No finding |

The context control matches the candidate's unqualified call shape. It demonstrates current rule scope, not that the historical application was safe.

## Classification and decision

- Application candidate classification: `INSUFFICIENT_EVIDENCE`
- Root cause: none established in the released product. The review candidate represents an unqualified-`load` coverage question; dependency resolution and attacker reachability are unknown.
- 0.6.1 decision: `NO_PATCH_REQUIRED`
- Fix branch: not created
- Product patch: none
- PR: none

An unconditional 0.6.1 expansion to all unqualified `yaml.load` calls would lack evidence about resolved PyYAML versions and input trust, while changing a rule that currently reports only explicit unsafe forms. Revisit as a separately labeled 0.7 coverage experiment if FUSE gains reliable dependency-version and input-context evidence. Do not treat the pair as an accuracy label.

## References

- [GitHub Advisory GHSA-rprw-h62v-c2w7](https://github.com/advisories/GHSA-rprw-h62v-c2w7)
- [apispec fix commit 56fe1c66d917490f86b1feec8b7b7934853c0e4c](https://github.com/marshmallow-code/apispec/commit/56fe1c66d917490f86b1feec8b7b7934853c0e4c)
