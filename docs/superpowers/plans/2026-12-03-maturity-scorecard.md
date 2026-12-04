# VIGIL-FUSE Maturity Scorecard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Maintain an evidence-linked maturity scorecard for all 15 dimensions requested by the VIGIL-FUSE 9.5 campaign, refreshed after integrating PRs #56, #58, and #59.

**Architecture:** The scorecard is a documentation artifact anchored to canonical `main` at `eac3c0763886efa2b7eeba87b3292989adcd8602`, the parent baseline before this scorecard change. Each dimension records its current score, evidence, gaps, 9.5 criteria, external validation, and status. PRs #56, #58, and #59 are included as merged baseline evidence; none alone raises accuracy or field-reliability scores.

**Tech Stack:** Markdown, Git, GitHub CLI read-only metadata, and the pinned Docker Linguist image for the generated language inventory.

**Spec:** The VIGIL-FUSE 9.5 maturity campaign brief supplied in this conversation, especially its scorecard, score-update, and 9.5 definition sections. Supporting repository evidence is linked from `docs/research/real-world-evaluation-program-2026.md`, `docs/evaluation-program-dashboard.md`, and the cited reports.

## Global Constraints

- Never report a category as 10/10.
- Preserve published release `v0.6.0`; do not publish or rewrite release artifacts.
- Base scores only on canonical `main` at `eac3c0763886efa2b7eeba87b3292989adcd8602`.
- Count PRs #56, #58, and #59 as merged evidence, while keeping unadjudicated output and unvalidated native analysis distinct.
- Do not execute compile database commands, compiler/build actions, or target scripts.
- Do not modify or remove unrelated worktrees.
- Keep authored controls, unadjudicated signals, unsupported cases, and external validation distinct.

## Review Focus

- Authored synthetic outcomes must not be described as field accuracy.
- PR #58 review tooling must not be counted as human labels or detector accuracy.
- PR #59's static `gets` candidate must not be counted as end-to-end C/C++ validation.
- Main CI success must not be presented as release signing, provenance, or field validation.
- The five open CodeQL alerts must remain visible as unresolved security evidence.
- External users, reviewers, adoption, and reproduction must remain unknown unless directly verified.

---

### Task 1: Publish the baseline scorecard

**Files:**
- Update: `docs/maturity/scorecard.md`
- Update: `docs/superpowers/plans/2026-12-03-maturity-scorecard.md`
- Regenerate: `assets/generated/language-composition.svg` and `assets/generated/language-composition.json`

**Interfaces:**
- Consumes: canonical repository and live GitHub evidence recorded at the baseline SHA.
- Produces: a refreshed 15-dimension scorecard and generated language assets, with the required evidence, gap, target, external-validation, and status fields.

- [x] Verify every score against a cited repository artifact or live canonical state.
- [x] Update `docs/maturity/scorecard.md` with the 15 required dimensions, explicit scoring calibration, and refreshed baseline evidence.
- [x] Check that all dimensions have each required field, no score is 10/10, repository links resolve, and the selected next area follows the evidence.
- [x] Run the repository documentation validator, generated language-composition check, and `git diff --check`.
- [x] Commit the scorecard, this plan, and the two generated language-composition assets with an imperative message.

**Expected:** A scoped diff containing the plan, scorecard, and regenerated SVG/JSON assets, with all 15 dimensions present and claims tied to the canonical baseline. No target build, compile-database command, or target application is run.
