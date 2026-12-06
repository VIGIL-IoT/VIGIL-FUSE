# Evidence Producer Federation Plan

> **For agentic workers:** Continue this plan in the existing isolated branch, using test first development and the user task attachment as the binding specification.

**Goal:** Add a FUSE owned producer contract and deterministic capability router for optional external evidence producers.

**Architecture:** Keep FUSE authoritative for normalized evidence, coverage, provenance, applicability, correlation, policy, and unknown states. Reuse existing analyzer adapters and expose profile plans without implicitly executing or installing tools.

**Tech Stack:** Python, pytest, JSON Schema, Ruff, mypy, CLI and existing analyzer adapters.

**Spec:** user-supplied attachment text (not copied into the repository)

## Global Constraints

- No analyzer auto installation, image pulls, or implicit network access.
- Profile routing is a plan only; existing explicit analyzer options continue to control execution.
- External output is untrusted and bounded before it enters FUSE evidence.
- Missing or failed evidence never becomes a clean result.
- Do not commit, push, merge, publish, or modify another worktree.
- Joern and EMBA live execution remain pending until a safe, verifiable integration exists.

## Review Focus

- Unavailable and unsupported producers must not be reported as clean.
- Unexecuted routes must not claim sandbox controls were applied.
- Producer references must not leak finding evidence or secret material.
- Imported coverage rows must remain one-to-one with producer capabilities and must not collapse into misleading graph counts.
- Analyzer error details must not serialize local filesystem paths from caught exceptions.
- Profile plans must not launch analyzers or cause network access.
- Report schema and older report compatibility must remain valid.

## Goal

Add a FUSE-owned contract and deterministic capability router for optional external evidence producers. Reuse the existing Semgrep, Trivy, Ghidra, Gitleaks, Syft, OSV, Binwalk, CodeQL, and LIEF adapters. Preserve FUSE-owned coverage, provenance, build context, evidence graph, and unknown-state interpretation.

## Design

- Model producer capabilities, individual runs, coverage, normalized finding references, artifacts, limitations, sandbox mode, and provenance in one bounded contract.
- Route explicit producer profiles by requested capability, target kind, readiness, cost, fallback, and authorization. A missing producer is unavailable, not clean. Routing never installs tools, pulls images, or enables network access.
- Keep existing per-tool flags and defaults compatible. Profile selection is explicit; import-only Joern and unsupported EMBA execution remain clearly incomplete until their interfaces and isolation can be validated.
- Serialize producer runs in a versioned report schema while retaining existing analyzer status fields.
- Keep external tool licenses and detection content outside the FUSE distribution. Record the chosen tool roles and license boundary in an ADR.

## Implementation sequence

1. Validate current adapter and report contracts; record tool availability and official license/interface sources.
2. Add the producer contract, capability registry, deterministic profile router, and schema validation.
3. Map completed, partial, unavailable, unsupported, failed, timeout, blocked, and skipped existing stages into producer runs without changing their finding semantics.
4. Expose profile planning and readiness through the existing CLI and doctor conventions; preserve explicit execution and network controls.
5. Add a benign hybrid fixture and prove normalized producer evidence can enter the evidence graph with provenance and coverage intact.
6. Document the roles, fallbacks, costs, limitations, and decisions. Run focused and repository quality checks.
7. Use the reviewed Cloudflare security-audit skill for an independent hunter/verifier pass over the changed execution, parsing, path, and provenance boundaries.

## Validation and limits

Tests will cover deterministic routing, unavailable and unsupported producers, malformed and oversized producer data, duplicate records, unsafe paths, control characters, partial coverage, artifact hashes, and sandbox metadata. Run only locally available analyzers using pre-existing pinned images; never pull or install tools as part of validation.

Joern, Semgrep, Trivy, Ghidra, EMBA, and Gitleaks binaries are not currently on PATH. Docker is available with a local Syft image, but no images for the six requested core producers were found. Their controlled live runs therefore remain pending unless a pinned installation or image is already supplied. The Cloudflare skill requires an OS-enforced sandbox for target execution; this Windows host cannot provide it, so the new final-delta regression tests remain unrun and the Cloudflare audit cannot be closed with runtime evidence. The campaign merge gate stays open until representative core producers, security review, and hosted checks are available.

## Tasks

### Task 1: Producer contract and report schema

**Files:** `src/vigil_fuse/producer_federation.py`, `src/vigil_fuse/model.py`, `src/vigil_fuse/reporting.py`, `src/vigil_fuse/attribution.py`, `src/vigil_fuse/report_compatibility.py`, `src/vigil_fuse/baseline.py`, `src/vigil_fuse/reasoning/context.py`, `src/vigil_fuse/schemas/fuse-report-1.19.schema.json`, `tests/test_producer_federation.py`.

- [x] Contract, bounded serialization, and schema validation tests were written first and observed failing during the earlier task turn.
- [x] Re-run focused producer contract, graph import, and report serialization tests. Latest result: 41 passed.
- [x] Correct reviewed contract defects with regression coverage. Runs enforce registry-compatible capabilities and modes; imported routes must match producer and capability registration, fallback preference, and supported execution mode. A non-plan-only selected route must have a matching producer/capability/mode run. Coverage rows and counters must agree with the run and evidence references.

### Task 2: CLI profile route planning

**Files:** `src/vigil_fuse/cli.py`, `tests/test_cli_producer_profiles.py`.

- [x] Add tests proving a requested producer profile appears in plan output without executing a producer.
- [x] Add a distinct `--producer-profile` option and deterministic route output to scan plan JSON and text.
- [x] Verify the plan commands run without starting analyzers or requesting network access.

### Task 3: Scan report integration and doctor readiness

**Files:** `src/vigil_fuse/cli.py`, `src/vigil_fuse/producer_federation.py`, `tests/test_cli_producer_profiles.py`.

- [x] Add tests for producer run status, capability, input identity, safe finding references, and route serialization.
- [x] Connect existing analyzer summaries to the FUSE owned producer envelope without changing analyzer execution behavior.
- [x] Show bounded version and availability information for configured producer capabilities in doctor output.

### Task 4: Evidence graph fixture, ADR, and documentation

**Files:** `tests/fixtures/producer-federation/`, `tests/test_producer_federation.py`, `docs/adr/`, `docs/architecture.md`, `docs/finding-schema.md`, `docs/support-matrix.md`, `docs/installation.md`, analyzer guides, `docs/threat-model.md`, `docs/deep-engine.md`, `docs/roadmap.md`.

- [x] Add a benign synthetic fixture proving producer provenance and coverage can be associated with a FUSE evidence graph.
- [x] Add the federation ADR with responsibilities, fallback roles, license boundary, sandbox boundary, routing, tradeoffs, and extension process.
- [x] Update current architecture and support claims without changing historical evidence.

### Task 5: Security and quality validation

**Files:** changed production files, tests, and audit artifacts in the plan workspace.

- [x] Run focused and full tests, Ruff, formatting, strict mypy, schema and documentation checks. At the preceding verified source state, the suite reported 1,324 passed, 18 skipped, 1 clean-tree-only test deselected, 322 subtests passed, and 78% coverage. Analyzer diagnostic details were sanitized and capped at 512 characters in text and JSON, with a matching schema limit. Run normalization omits registry-disallowed execution modes without dropping legacy analyzer coverage, incompatible analyzer statuses do not claim execution, and the policy-input schema accepts `blocked`. The wheel and sdist were rebuilt with isolated `setuptools==84.2.1`; Twine, clean offline virtualenv install, and `pip check` passed. Installed CLI, doctor (11 producer capabilities), sample scan, and route-only `standard --plan` checks passed. The installed self-scan scanned 1,036 files and returned exit code 2 with 17 findings and incomplete coverage. Those checks predate the final duplicate-coverage and diagnostic-path hardening below; its new regression tests have not run.
- [x] Perform the Cloudflare quick-profile hunter, verifier, and critic pass. The initial quick run remains incomplete and pre-fix. Later source-only follow-ups resolved its coverage, diagnostic-path, and route-consistency leads. The audit remains open because the required OS-enforced sandbox is unavailable.
- [x] Run Codex Security against the pre-fix diff. It reported three medium findings, now fixed with regression tests; a preliminary scan of digest `507edc2f7d509499ead502c55cdef01073702fe56a6f7a28c2cfa437cdbee5f3` recorded no reportable findings. Later source edits canceled one scan. A fresh final-diff scan has since completed with 65/65 inventory entries reviewed and zero reportable findings; the generated report contains its exact snapshot digest and source-only limitations. Defense Factory access was denied and no scan ran there.
- [x] Keep hosted checks and live producer validation pending because none were observed green or safely executed.

### Task 6: Independent final review and campaign report

- [x] Review the whole branch using a fresh reviewer context and resolve the three initial important findings with regression tests. Subsequent source-only reviews identified duplicate coverage rows that could collapse into one graph node, exception strings that could expose local paths, imported routes with unsupported producer/capability/mode combinations, and false fallback or non-plan-only route claims. The code rejects duplicate coverage capabilities, limits exception details to the type, and validates route capability, mode, fallback, and run consistency. Regression tests are written but remain unrun because the required sandbox is unavailable.
- [x] Recheck the final diff, worktree boundaries, current status, and the explicit no publication hold after the final-source security scan. Remote `origin/main` remains at base `4afc396d8e7becb881806641083e2898efe6c24a`; GitHub reports no open pull requests and lists `v0.6.0` as the latest release. The feature branch remains uncommitted; no commit, push, merge, or PR was created. Unrelated worktrees were not modified.
- [x] Report implementation, validation evidence, unavailable checks, and the merge decision without overstating maturity.

## 2026-12-06 merged-source continuation

The branch now includes local merge commit `bf0f83361e8dc6e06093dc7d4ab55b94962454af`, which incorporates `origin/main` at `f1c50868859edd676f420a7570de1e03cda1034d`. The Linux/Python 3.12.10 full suite passed on that exact source snapshot in a bounded, no-network Docker sandbox: 1,365 passed, 29 skipped, 326 subtests passed, and 78% statement coverage. Controlled synthetic federation runs completed for Semgrep, Trivy IaC and secrets, Gitleaks history, and Syft inventory; their inputs, image digests, normalized artifact hashes, statuses, and limits are recorded in `docs/evidence-producer-federation.md`.

- [x] Record merged-source controlled producer evidence and full-suite result.
- [x] Complete the documentation-only Codex Security working-tree review; it reported zero findings for `docs/evidence-producer-federation.md` only.
- [x] Complete the fresh Cloudflare quick-profile coverage critic, candidate verification, validators, and final report. Run `vigil-fuse-federation-followup-bf0f833` is finalized with status `incomplete`: 2 covered units, 2 `needs_validation` candidates, 1 deferred Syft provenance unit, and 4 out-of-scope units. Semantic validators passed for 2 findings and 9 coverage units. Both safe-open CLI validators also passed in a bounded no-network Linux Docker container; direct Windows Node invocation failed closed because `O_NOFOLLOW` and `O_NONBLOCK` are unavailable there.
- [x] Complete a separate Codex Security review of the committed feature range from `f1c50868859edd676f420a7570de1e03cda1034d` through `bf0f83361e8dc6e06093dc7d4ab55b94962454af`. It reported zero confirmed findings, but is a partial review with 38 of 98 changed-file inventory entries reviewed and two environment-dependent leads deferred.
- [x] Review the deferred Syft provenance surface. The normal adapter path has no current cross-producer artifact collision, but untrusted report import could label an arbitrary artifact as Syft output. Evidence-graph import now marks that relationship as `ASSERTED`, retains the report identity, and documents that neither the report nor the referenced artifact is authenticated. A regression test covers the mislabel case.
- [x] Re-run the full suite on the implementation and regression-test snapshot in a bounded, no-network Linux Docker sandbox: 1,366 passed, 29 skipped, and 326 subtests passed. The snapshot used synthetic local Git metadata and did not expose the Windows worktree's common `.git` directory; later edits to the documentation recorded this result.
- [x] Remove relative and empty `PATH` entries from analyzer child environments so helper commands cannot resolve from the scanned repository. The regression test checks the actual child environment. An isolated, no-network Docker probe against cached Gitleaks `v8.30.1` completed the history adapter with a repository-local `git` sentinel present and did not execute it. The cached image digest and limitation to local supplemental evidence are recorded in `docs/evidence-producer-federation.md`; host Gitleaks `8.30.0` and managed-tool directory trust remain unverified.
- [x] Re-run the complete suite and coverage gate after PATH hardening in bounded, no-network Linux Docker: 1,367 passed, 29 skipped, 326 subtests, and 78% total coverage. The `git archive` snapshot at `bf0f833` was overlaid with the seven modified tracked files and used synthetic local Git metadata. Pytest completed in 73.14 seconds and the 75% coverage threshold passed. The same source snapshot passed the security coverage check (76 cases, 58 passed, 1 explicitly unsupported), full Ruff check, Ruff format check (328 files), and mypy (164 source files).
- [ ] Verify hosted checks and a representative routing evaluation. Hosted checks for this source state have not yet run and should be reviewed after the user-authorized branch push. A real-target FUSE profile run also needs an analyzer sandbox context; the cached package image has no analyzer binaries, and no nested Docker daemon or host socket is exposed to FUSE. No unsandboxed host FUSE run was attempted.

The user has authorized publishing this feature branch to GitHub for the next merge step. This continuation does not merge to `main` or delete branches.
