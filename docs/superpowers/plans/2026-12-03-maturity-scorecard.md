# VIGIL-FUSE Maturity Scorecard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an evidence-linked maturity scorecard for all 15 dimensions requested by the VIGIL-FUSE 9.5 campaign.

**Architecture:** The scorecard is a documentation artifact anchored to canonical `main` at `12ae1bc3e2e7d8244e259ff409291c3795ceed8a`. Each dimension records its current score, evidence, gaps, 9.5 criteria, external validation, and status. Pending PR #56 is identified separately and does not affect the baseline scores.

**Tech Stack:** Markdown, Git, GitHub CLI read-only metadata.

**Spec:** The VIGIL-FUSE 9.5 maturity campaign brief supplied in this conversation, especially its scorecard, score-update, and 9.5 definition sections. Supporting repository evidence is linked from `docs/research/real-world-evaluation-program-2026.md`, `docs/evaluation-program-dashboard.md`, and the cited reports.

## Global Constraints

- Never report a category as 10/10.
- Preserve published release `v0.6.0`; do not publish or rewrite release artifacts.
- Base scores only on canonical `main` at `12ae1bc3e2e7d8244e259ff409291c3795ceed8a`.
- Keep PR #56 as pending evidence, not merged-main capability.
- Do not execute compile database commands, compiler/build actions, or target scripts.
- Do not modify or remove unrelated worktrees.
- Keep authored controls, unadjudicated signals, unsupported cases, and external validation distinct.

## Review Focus

- Authored synthetic outcomes must not be described as field accuracy.
- PR #56 must not be counted as merged build-applicability capability.
- Main CI success must not be presented as release signing, provenance, or field validation.
- The five open CodeQL alerts must remain visible as unresolved security evidence.
- External users, reviewers, adoption, and reproduction must remain unknown unless directly verified.

---

### Task 1: Publish the baseline scorecard

**Files:**
- Create: `docs/maturity/scorecard.md`
- Create: `docs/superpowers/plans/2026-12-03-maturity-scorecard.md`

**Interfaces:**
- Consumes: canonical repository and GitHub evidence recorded at the baseline SHA.
- Produces: a 15-dimension scorecard with the required evidence, gap, target, external-validation, and status fields.

- [ ] Verify every score against a cited repository artifact or live canonical state.
- [ ] Create `docs/maturity/scorecard.md` with the 15 required dimensions and an explicit scoring calibration.
- [ ] Check that all dimensions have each required field, no score is 10/10, all links resolve within the repository, and the selected next area follows the evidence.
- [ ] Run the repository's documentation validation command if present and `git diff --check`.
- [ ] Commit only the plan and scorecard files with an imperative docs commit message.

**Expected:** A clean diff containing only the plan and scorecard, with all 15 dimensions present and all claims tied to the canonical baseline. No test, compiler, build, or target-analysis command is run.
