# FUSE Stabilization, Validation, and Active Federation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stabilize VIGIL-FUSE, preserve its hardware-native core, and add a separate target-scoped workflow for bounded, explicitly authorized active validation.

**Architecture:** Keep passive scanning, external producer federation, AI review, and active validation as separate evidence stages. Extend `scanner_contracts`, `producer_federation`, `evidence_graph`, and the existing analyzer sandbox; keep canonical findings unchanged and write active results to a separate versioned artifact. Active network producers are invoked only by a dedicated `validate` command with an explicit target and target-bound authorization.

**Tech Stack:** Python, pytest, Ruff, mypy, JSON Schema, existing scanner contracts and Docker sandbox, Node site build.

**Spec:** User-provided VIGIL-FUSE task brief attached to the Codex chat.

## Global Constraints

- `vigil-fuse scan` stays passive/static by default and never contacts endpoints discovered in scanned content.
- Never auto-install tools, pull Docker images, download vulnerability databases, or update rules/templates during scan or validation.
- No network interaction without explicit authorization bound to the exact canonical target and operation set; no wildcard scope by default.
- Tier 0–2 validation is non-destructive; do not implement exploit execution, credential attacks, target writes, privileged containers, host networking, Docker socket mounts, or unconfined seccomp.
- Preserve the canonical report `findings` field and existing `Finding` identity; store active validation in a separate versioned artifact unless integration proves a schema bump necessary.
- Missing, failed, blocked, timed-out, cancelled, partial, or malformed analyzer results never mean zero findings or complete coverage.
- External output is untrusted, size-bounded, schema-checked, sanitized, redacted, and count/string bounded before normalization.
- CI and automated tests contact only local controlled fixtures; never scan public hosts.
- Preserve current `origin/main` changes and the original local federation branch refs; never rewrite published history, force-push, bypass protections, or discard unrelated work.
- Use the configured Shantanu Git identity; commit coherent validated units and push the working branch normally before opening/updating a PR.

## Review Focus

- URL/host canonicalization with userinfo, IDNs, IPv6, ports, path/query/fragment, and trailing-dot variants must bind authorization to one exact scope.
- Expired, wrong-target, wrong-operation, or wildcard/range authorization must be blocked before producer execution.
- URLs, IPs, scanner arguments, and configuration found in repository/report content cannot authorize or alter a target.
- Malformed, oversized, secret-bearing, or path-bearing external output must fail closed without leaking secrets or becoming a clean result.
- Timeout, cancellation, and partial execution must retain incomplete status and honest history/coverage scope.
- Active Docker execution must require a locally present immutable image and must not gain privileged, host-network, device, or socket access.

---

## Task 1: Reconcile the federation work with current `main`

**Files:** `src/vigil_fuse/analyzer_contract.py`, `src/vigil_fuse/analyzer_runtime.py`, `src/vigil_fuse/attribution.py`, `src/vigil_fuse/cli.py`, `src/vigil_fuse/producer_federation.py`, `src/vigil_fuse/report_pdf.py`, `src/vigil_fuse/reporting.py`, and their conflicted tests.

**Interfaces:** Keep the current `origin/main` scanner registry, process lifecycle metadata, cancellation/resource limits, branding, CLI options, and report semantics. Preserve the local branch’s unique federation evidence-boundary changes and producer-profile behavior where it is not already present on `main`.

- [x] Compare both conflict stages and resolve each conflict semantically; do not select a whole side without checking unique behavior.
- [x] Add/retain regression coverage for relative `PATH` filtering and imported producer-artifact claims when these behaviors are absent from `origin/main`.
- [x] Run the focused runtime, producer-federation, evidence-graph, report, and CLI tests.
- [x] Inspect the complete merge diff and commit the conflict-free integration as one coherent merge commit.

## Task 2: Restore the CI baseline before architecture changes

**Files:** Current violations in `src/`, `tests/`, `scripts/`, site config/tests, and generated language-composition assets.

**Interfaces:** Use commands and setup from `.github/workflows/ci.yml` and `.github/workflows/language-composition.yml`; preserve the intended conservative report wording and minimal Vercel configuration.

- [x] Record the exact result for local Ruff, mypy, pytest, docs, and site gates, and record why generated-asset checks cannot run locally.
- [x] Correct stale report and Vercel regressions without reverting conservative wording or restoring the removed `ignoreCommand`.
- [x] Fix current Ruff findings; align zero-finding wording with incomplete-coverage caveats; bound producer-report presentation without truncating structured data.
- [ ] Regenerate language-composition assets only through the repository generator; the pinned-image check remains blocked by unavailable local Docker.
- [x] Run `python -m ruff check src tests scripts`, `python -m mypy`, `python -m pytest -q`, and `python scripts/validate_docs.py`.
- [x] Run the site workflow checks and inspect `vercel.json`; the language-composition and Mermaid container checks remain unavailable.
- [ ] Commit the restored baseline separately; do not start active-validation work while any required baseline gate is red.

Observed local results on 2026-12-10:

```text
Ruff: PASS
Ruff format: PASS
Mypy: PASS, 171 source files
Pytest: PASS, 1494 passed, 19 skipped, 328 subtests
Docs: PASS, 203 Markdown files
Site: PASS, CSP check unchanged, build passed, 8 site tests passed
Language-composition unit tests: PASS, 6 passed, 2 Docker-backed tests skipped
Language-composition generated-asset check: NOT RUN, local Docker daemon unavailable; pinned image not pulled
Mermaid rendering: NOT RUN, local Docker daemon unavailable; pinned renderer not pulled
```

## Task 3: Align reporting, doctor readiness, and selection semantics

**Files:** `src/vigil_fuse/reporting.py`, `src/vigil_fuse/report_pdf.py`, `src/vigil_fuse/cliui/`, `src/vigil_fuse/cli.py`, `src/vigil_fuse/model.py`, related tests and docs.

**Interfaces:** Reuse `AnalyzerStatus.status_explanation`, current coverage/report models, and existing producer summaries. Keep profile omission distinct from failure and distinguish executable, compatible version, runnable adapter, daemon, image, and live-validation stages.

- [x] Add focused tests for zero findings versus skipped, failed, unavailable, blocked, timeout, and partial coverage across text/PDF/CLI.
- [x] Add focused tests for bounded analyzer detail, long paths/titles, page wrapping, and stable finding identity.
- [x] Add focused tests for Docker CLI presence versus bounded daemon readiness and image presence; doctor does not start containers and skips remote contexts.
- [x] Add tests and wording for `not selected by active source profile`, path-filtered, unsupported by all lanes, recognized hardware artifacts, and firmware candidates.
- [x] Implement shared status semantics and deterministic display bounds; retain fuller structured detail in JSON.
- [x] Audit docs, examples, schema references, support matrix, and changelog; run docs validation and relevant report tests.

## Task 4: Repair OpenTitan-exposed passive-adapter behavior

**Files:** Existing OSV, Trivy, Syft, Gitleaks adapters; `src/vigil_fuse/analyzer_sandbox.py`; runtime/resource-limit plumbing; progress/event/reporting paths; focused adapter tests and fixtures.

**Interfaces:** Reuse `ResourceLimits`, adapter manifests, cancellation, event/timeline, redaction, and existing Docker invocation policy. Do not alter native detection rules to make OpenTitan output look cleaner.

- [x] Reproduce the OSV entrypoint/SBOM mount issue in a controlled fixture; test read-only SBOM mounting, expected filename/extension, no host fallback, bounded output, explicit network policy, and image-digest provenance.
- [x] Add Trivy fixtures for valid empty reports and malformed reports; only the structurally valid empty case may complete with zero findings.
- [x] Add per-adapter Syft and Gitleaks limits within global bounds, explicit timeout/partial status, honest scope/history metadata, and bounded progress/remediation.
- [x] Test output sanitization, redaction, timeout, cancellation, and resource-limit reporting.
- [x] Make `full` target-aware and ensure its plan explains selected, unsupported, unavailable, blocked, and skipped capabilities.
- [x] Verify interactive `/scan` PDF prompting and advisory `NOT RUN` versus completed zero across JSON/text/PDF.
- [x] Test RTL parse/version failures as partial or unsupported, never clean; preserve native RTL analysis.

Observed Task 4 verification on 2026-12-10:

```text
Focused adapter/reporting/bridge suite: PASS, 298 passed, 51 subtests, 1 upstream AnyIO warning
Full suite: PASS, 1512 passed, 19 skipped, 331 subtests, 1 upstream AnyIO warning
Ruff: PASS
Ruff format: PASS, 345 files
Mypy: PASS, 171 source files
Docs: PASS, 203 Markdown files
Docker live integration: unavailable; Docker Desktop daemon pipe is absent
```

Task 4 Docker invocations and SBOM mounts are fixture-tested only. No image was pulled and no live analyzer container was started.

## Task 5: Document detection versus security validation

**Files:** `README.md`, `docs/architecture.md`, finding/report explanations, OpenTitan fixtures/docs, support matrix, and changelog.

**Interfaces:** Keep raw `Finding` and canonical fingerprints stable. Reuse existing applicability/validation fields and the existing AI review protocol; AI remains non-authoritative and cannot mutate findings, severity, confidence, coverage, or provenance.

- [x] Add tests that distinguish detection confidence from applicability/validation state and prove AI review cannot mutate canonical findings.
- [x] Add an OpenTitan semantic fixture demonstrating that a correctly detected fake test key or `shell=True` observation is not automatically a confirmed vulnerability.
- [x] Document native FUSE, passive external producers, AI-assisted assessment, and authorized active validation as separate stages.
- [x] Keep detection precision, validation coverage/precision, and active-validation metrics separate.

Observed Task 5 verification on 2026-12-10:

```text
Focused reasoning and security-coverage tests: PASS, 18 passed, 1 upstream AnyIO warning
Docs: PASS, 203 Markdown files
Ruff: PASS
Ruff format: PASS, 345 files
```

The OpenTitan-style key fixture is synthetic, explicitly not OpenTitan source, and contains only an invalid marker with no usable key material. The regression asserts that a raw FUSE002 detection remains high-confidence while applicability stays unknown and validation stays not-validated; a separate mocked AI assessment cannot change the canonical finding hashes. No canonical report schema change was made.

## Task 6: Add a separate active-validation artifact

**Files:** New `src/vigil_fuse/active_validation.py`, new `src/vigil_fuse/schemas/active-validation-1.0.schema.json`, tests, and schema documentation.

**Interfaces:** Consume canonical report/finding hashes, target scope, authorization identity/operations/expiry, producer/run provenance, bounded observations, correlation, and assessment. Emit an artifact with `canonical_finding_modified: false`.

- [ ] Write tests for deterministic report/finding hashes, strict artifact schema, bounded observations, secret/path/URL sanitization, and version handling.
- [ ] Implement a separate versioned artifact without changing the canonical FUSE report schema.
- [ ] Validate imported/serialized artifacts strictly; malformed artifacts fail rather than becoming empty evidence.
- [ ] Add conservative evidence-graph links that preserve contradictory evidence and mark unverified imported claims as asserted.

## Task 7: Generalize authorization to exact target scopes

**Files:** `src/vigil_fuse/scanner_contracts.py`, target canonicalization helper, tests in `tests/test_scanner_contracts.py` and new focused target-scope tests.

**Interfaces:** Keep existing filesystem `target_path_sha256` authorization valid; add a backward-compatible canonical scope for filesystem paths, URL origins, host/port, and explicit service endpoints. Bind digest, allowed operations, and optional expiry to the exact scope; do not wildcard or expand ranges implicitly.

- [ ] Write failing tests for canonical equivalent URLs, IDNs, IPv4/IPv6, ports, userinfo, unsafe schemes, wildcard/CIDR rejection, target mismatch, operation mismatch, and expiry.
- [ ] Implement deterministic target-scope identity/digest without network resolution or side effects.
- [ ] Thread target scope through `ExecutionAuthorization`, `ExecutionPolicy`, and adapter invocation/compatibility checks without changing filesystem callers.
- [ ] Verify active operations remain blocked by default and existing path-authorization tests still pass.

## Task 8: Add an explicit `validate` command with a non-executing plan

**Files:** `src/vigil_fuse/cli.py`, active-validation orchestration, tests in a new `tests/test_cli_active_validation.py`, and command docs.

**Interfaces:** Require a canonical report, finding ID, operator-supplied target, producer/profile, and explicit target-bound authorization for execution. `--plan` never executes a producer. The command never infers a target from report/source content.

- [ ] Add tests proving plan output makes no network or subprocess call and normal `scan` stays passive.
- [ ] Add tests proving missing authorization, wrong target, expired authorization, wrong operation, and target-content URLs are blocked before execution.
- [ ] Implement clear risk-tier, target, capability, producer, image/mode, network, write, credential, and exploit disclosure in plan output.
- [ ] Implement explicit authorization-file/flag handling for noninteractive execution and fail closed on invalid input.
- [ ] Persist results only in the active-validation artifact; leave canonical findings unchanged.

## Task 9: Add a small safe producer wave

**Files:** Existing scanner registry/federation and sandbox; focused modules for active producers; new producer/parser/authorization tests; support matrix.

**Interfaces:** Select tools only after checking official interfaces, licenses, container support, and locally available pinned images. Initial scope is TLS endpoint validation and conservative unprivileged network discovery; optional web baseline/local-template producers remain deferred unless their policy and local fixtures can be verified safely.

- [ ] Document the selected tools, versions, licenses, command allowlists, output schemas, and local-image policy before implementation.
- [ ] Add parser/contract tests before producer code; enforce fixed commands/options, local immutable image digests, no pulls, bounded streams/time, and explicit network policy.
- [ ] Implement TLS observations without automatically classifying every observed property as a vulnerability.
- [ ] Implement conservative connect/service discovery without raw sockets, privileged mode, host namespaces, arbitrary scripts, brute force, evasion, or user-supplied raw arguments.
- [ ] Add local loopback HTTP/TLS fixtures where tools are available; otherwise record parser/contract fixture coverage and leave live integration pending.
- [ ] Verify unavailable Docker/images/tools produce explicit unavailable status and never host-fallback or report clean.

## Task 10: Integrate reporting, support matrix, and architecture documentation

**Files:** CLI/text/PDF/JSON report surfaces, `src/vigil_fuse/support-matrix.json`, `site/data/support-matrix.json`, `docs/roadmap.md`, `README.md`, architecture ADR, changelog.

**Interfaces:** Mark producer states separately as native, passive external, AI-assisted, active validation, planned, unsupported, fixture-tested, and live-validated. A parser/version probe alone is not live validation.

- [ ] Add tests distinguishing NOT REQUESTED, BLOCKED, PARTIAL, COMPLETED, and valid zero observations.
- [ ] Display target, producer/version, authorization identity, network mode, evidence, status, and limitations without secrets or unnecessary response bodies.
- [ ] Update support matrices and architecture docs to preserve hardware-native FUSE as the core.
- [ ] Run link, schema, site, and support-matrix consistency checks.

## Task 11: Final verification and remote handoff

**Files:** Complete working branch and final implementation report.

**Interfaces:** Report exact starting/current base, final SHA, commits, test results, live versus fixture-only evidence, deferred items, and remaining limitations.

- [ ] Run the exact repository gates: Ruff, mypy, pytest, docs, site build/tests, generated language assets, schema, formatting, security self-scan, coverage, and package smoke checks when dependencies are available.
- [ ] Run optional Docker tests only with locally available pinned images; never pull an image for this task.
- [ ] Review full diff for unintended changes, secrets, stale wording, schema drift, or generated artifacts.
- [ ] Push the working branch normally and open/update a PR to `main`; inspect all checks and do not merge if any required check is red.
- [ ] Produce exactly one final verdict from the supplied spec, based only on observed gates and validation evidence.
