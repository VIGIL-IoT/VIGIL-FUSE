# VIGIL-FUSE controlled validation corpus

> **INTENTIONALLY INSECURE SYNTHETIC FIXTURES. DO NOT DEPLOY.**

This branch contains original synthetic controlled security fixtures. They are intentionally constructed to exercise FUSE detectors and analysis paths. Credential-shaped inputs use dummy text only and contain no usable key or account material. They are not evidence of vulnerabilities in any third-party product.

## Purpose

The corpus checks whether a current FUSE checkout scans an external repository and emits the expected candidates, evidence, coverage, and analyzer status. It complements function-level tests by exercising the command-line scanner and file discovery together. It does not measure field precision or recall.

## Architecture

`validation/vulnerable-corpus` is an orphan branch. Its history contains the corpus, manifest, and maintenance tools, without the FUSE package or website source. The development checkout fetches this branch and scans a temporary read-only snapshot with its current FUSE code. The manifest is the reviewed expected-result contract.

A normal corpus scan is passive. It does not compile or run fixture programs, start vulnerable services, install optional analyzers, or contact external targets. External tools and solver-backed paths remain optional.

## Validate and update

Install the schema validator and run the integrity check:

```sh
python -m pip install "jsonschema>=4.26.0,<5"
python tools/validate_manifest.py
```

The check validates the manifest against the checked-in Draft 2020-12 schema, then checks rule pairs, capability dispositions, fixture paths, and fixture hashes. The current FUSE checkout provides the separate end-to-end scanner runner.

Add or change fixtures through a pull request whose base is `validation/vulnerable-corpus`. Include positive and safe negative controls for deterministic rules, and abstention or partial controls where meaningful. Update expected results and hashes by hand after review. CI never rewrites expectations from current scanner output. See the pull request template and `docs/update-policy.md`.

The corpus version is independent of the FUSE package version. Rule version changes require explicit review using `reviewed_against_rule_version`. Removed rules remain visible as orphaned entries until a maintainer decides whether the rule was removed, renamed, or lost accidentally.

The current validation report records the corpus branch commit and manifest SHA-256 for recovery. Repository rules can block normal deletion and force-push workflows, but administrators or configured bypass actors may still override them.

## Limitations

A passing run demonstrates regression behavior only on these controlled fixtures. It does not establish exploitability, build inclusion, device reachability, physical accessibility, solver coverage, external tool availability, or general security accuracy.
