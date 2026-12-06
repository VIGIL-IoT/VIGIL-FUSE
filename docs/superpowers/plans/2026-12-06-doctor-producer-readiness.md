# Producer-Aware Doctor Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `vigil-fuse doctor` report producer readiness stages independently and derive one conservative summary status.

**Architecture:** Preserve the existing `availability` and `integration` fields for compatibility. Add structured stage statuses, per-capability sandbox requirements, and a summary that never infers live validation from an executable or version probe. Doctor remains diagnostic and does not launch analyzers.

**Tech Stack:** Python 3.11+, argparse, existing producer registry, pytest.

**Spec:** Evidence Producer Federation follow-up task brief, Phase 14, and the user's choice to report independent stages plus one derived summary status.

## Global Constraints

- Producer federation remains opt-in and does not pull tools or images.
- Existing `availability` and `integration` JSON fields remain available.
- Binary presence, version probing, adapter availability, adapter validation, and live validation remain distinct.
- Missing or unverified stages never imply clean or live-validated results.
- Do not change the separate Vercel worktree or frontend process.

## Review Focus

- Missing executable: report `NOT_FOUND`, preserve adapter facts, and derive `BLOCKED` when runtime prerequisites are absent; cover in the missing-tool test.
- Present executable with a failed version probe: report `BINARY_PRESENT` and do not advance the summary; cover in the probe-failure test.
- Confirmed version on an active adapter: report `VERSION_PROBED`, `ADAPTER_AVAILABLE`, and `ADAPTER_VALIDATED`; cover in the version-probed test.
- Import-only and planned producers: do not treat import support as live execution or a planned runner as available; cover Joern and EMBA in the doctor test.
- Live validation: never infer `LIVE_VALIDATED` from PATH or version; report pending absent explicit run evidence and prove it in the doctor test.
- Sandbox constraints: expose supported modes per capability, including Trivy's Docker-only static checks and Ghidra's host-only adapter; cover in the doctor test.

---

### Task 1: Report independent producer readiness stages

**Files:**
- Modify: `src/vigil_fuse/cli.py` in `_producer_readiness` and `_doctor`
- Modify: `tests/test_cli_producer_profiles.py`
- Modify: `docs/evidence-producer-federation.md`
- Create: `docs/superpowers/plans/2026-12-06-doctor-producer-readiness.md`

**Interfaces:**
- `_producer_readiness(checks, ghidra)` keeps its current return type and adds `readiness_stages`, `summary_status`, and `sandbox_requirements` to each producer row.
- The text doctor prints the same stage data as JSON without removing current diagnostics.
- Live validation stays pending because doctor does not consume a persisted live-run record.

- [x] **Step 1: Write failing tests**
  - Extend `test_doctor_reports_producer_availability_separately_from_fuse_integration` to assert missing, import-only, planned, live-pending, and sandbox stage data.
  - Add `test_doctor_reports_binary_present_when_version_probe_fails`.
  - Add `test_doctor_reports_version_probe_and_validated_adapter_without_claiming_live_validation`.
- [x] **Step 2: Run the doctor tests and confirm they fail on the missing fields**
  - Run: `python -m pytest tests/test_cli_producer_profiles.py -k doctor -q`
  - Expected: failures identify the missing stage fields.
- [x] **Step 3: Implement stage derivation and text output**
  - Keep stage facts independent.
  - Use `BLOCKED` for a producer with no executable adapter path or with planned integration.
  - Use `ADAPTER_VALIDATED` only for active or import-only FUSE adapters covered by repository contract tests.
  - Keep live validation at `LIVE_VALIDATION_PENDING`; `doctor` performs no analyzer run.
  - Derive the summary from executable compatibility, adapter support, and adapter validation.
  - Derive sandbox requirements from each producer capability's registered execution modes.
- [x] **Step 4: Update documentation**
  - Explain the stage fields, summary derivation, sandbox requirements, and why version probing does not establish live validation.
- [x] **Step 5: Run focused and full tests**
  - Run: `python -m pytest tests/test_cli_producer_profiles.py -k doctor -q`
  - Then run the repository's full pytest suite and relevant Ruff, format, and strict mypy checks.
- [x] **Step 6: Review and commit the coherent change**
  - Inspect `git diff --check`, the full diff, and selective staged changes.
  - Commit with: `feat: expose staged producer readiness in doctor`

Implementation and verification completed in commit `585e19f55d9905f4e43baef8a6a5fe1355a28ee9`. The merged-source Linux/Python 3.12.10 suite passed with the doctor stage cases included: 1,365 passed, 29 skipped, 326 subtests passed, and 78% statement coverage. Doctor reports binary/package presence, adapter availability, and live validation independently, then derives `summary_status`.
