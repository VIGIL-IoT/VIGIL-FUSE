# VIGIL-FUSE maturity scorecard

- **Assessment date:** 2026-12-04
- **Canonical baseline:** [`main` at `eac3c0763886efa2b7eeba87b3292989adcd8602`](https://github.com/VIGIL-IoT/VIGIL-FUSE/commit/eac3c0763886efa2b7eeba87b3292989adcd8602)
- **Published release:** [`v0.6.0`](https://github.com/VIGIL-IoT/VIGIL-FUSE/releases/tag/v0.6.0), published 2026-12-01

This is an internal, evidence-based assessment of the repository at the stated commit. It is not a security certification, product rating, or measured accuracy score. Scores are not averaged. No category is rated 10/10.

## Scoring calibration

| Score | Interpretation |
| ---: | --- |
| 0-2 | Foundational capability or evidence is absent, unverified, or not yet operational. |
| 3-4 | Early capability exists, but substantial behavioral, coverage, or validation gaps remain. |
| 5-6 | Useful internally tested capability exists; important operational or independent validation gaps remain. |
| 7-8 | Strong internal engineering and reproducibility; meaningful external or field evidence is still missing. |
| 9-9.5 | Mature architecture, adversarial and compatibility evidence, reproducible field use, and independent validation where applicable. |

Scores are coarse judgments against the campaign's 9.5 criteria. A changed score requires new evidence that closes a stated gap. Synthetic fixtures, hosted CI, and unadjudicated scanner output do not stand in for external validation.

## Baseline state

- `main` is `eac3c0763886efa2b7eeba87b3292989adcd8602`; PRs #55, #56, #58, and #59 are merged. PR [#57](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/57) is the scorecard proposal and remained open when this baseline was recorded; the scorecard does not include its own changes in the baseline.
- The latest stable release is `v0.6.0`. This scorecard does not change or republish that release.
- At this baseline, FUSE CI, CodeQL, and Ghidra integration passed. The FUSE language-composition workflow failed because the tracked SVG and JSON were stale; PR #57 refreshes those generated files. This asset mismatch is not evidence of a source-code test failure.
- `main` protection requires five status contexts. The GitHub API reports no required pull-request review rule and administrator enforcement is disabled.
- Five open CodeQL alerts were returned by the GitHub API, all with `high` security severity. There are no open Dependabot security alerts. Five dependency update PRs, #31 through #35, are open.
- The GitHub contributors API listed one public contributor account at assessment time. This does not measure users, installations, or private contributions.

## Summary

| Dimension | Score | Status |
| --- | ---: | --- |
| Core software engineering | 7.0 | STRONG |
| CI and release discipline | 6.5 | DEVELOPING |
| Security architecture | 5.5 | DEVELOPING |
| Evidence and reproducibility | 6.0 | DEVELOPING |
| Embedded and IoT specialization | 6.0 | DEVELOPING |
| Rule platform | 7.0 | STRONG |
| General semantic SAST | 5.0 | DEVELOPING |
| C/C++ security analysis | 3.5 | FOUNDATIONAL |
| Firmware binary analysis | 5.5 | DEVELOPING |
| Real-world detector accuracy | 2.0 | FOUNDATIONAL |
| Enterprise workflow | 4.5 | DEVELOPING |
| Community and ecosystem | 2.5 | FOUNDATIONAL |
| Commercial readiness | 2.0 | FOUNDATIONAL |
| Research quality | 5.5 | DEVELOPING |
| Publication readiness | 3.5 | FOUNDATIONAL |

## 1. Core software engineering

**CURRENT_SCORE:** 7.0 / 10

**CURRENT_EVIDENCE:** Versioned report schemas are retained through 1.18, with applicability schema 1.1. The 0.6 readiness audit records compatibility checks for schemas 1.13 through 1.15 across baseline, GUI, applicability, and finding-query readers. Main CI covers Linux, Windows, and macOS. PR #56's build-applicability changes passed hosted tests and are now merged. See [0.6 readiness](../releases/0.6-readiness.md) and [PR #56](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/56).

**KNOWN_GAPS:** Compatibility evidence does not cover every historical schema in every consumer. A complete public API stability and deprecation policy, broader property-based testing, and measured performance budgets are not established by the cited evidence.

**TARGET_9_5_CRITERIA:** Publish and test compatibility and deprecation guarantees for every serialized and public interface; add property, fuzz, and determinism tests; retain cross-platform migration fixtures and performance regression budgets.

**EXTERNAL_VALIDATION:** GitHub-hosted operating-system CI is verified. Independent downstream compatibility testing is not recorded.

**STATUS:** STRONG

## 2. CI and release discipline

**CURRENT_SCORE:** 6.5 / 10

**CURRENT_EVIDENCE:** At the baseline SHA, FUSE CI, CodeQL, and Ghidra integration succeeded; language composition failed because generated assets were stale and are refreshed by this scorecard PR. Stable release `v0.6.0` remains published and unchanged. Main has five required status contexts.

**KNOWN_GAPS:** Required pull-request review is not configured and administrator enforcement is disabled. The release materials do not establish a complete reproducible-build, signed provenance, SBOM, and post-publication verification chain. Main workflow success is not evidence of release reproducibility or field fitness.

**TARGET_9_5_CRITERIA:** Require independent review and protected required checks; produce reproducible artifacts with SBOM and signed provenance; verify fresh install, upgrade, rollback, hashes, and post-publication state from an independent environment.

**EXTERNAL_VALIDATION:** GitHub-hosted CI and the published package release are externally visible. An independent rebuild and downstream upgrade report are not recorded.

**STATUS:** DEVELOPING

## 3. Security architecture

**CURRENT_SCORE:** 5.5 / 10

**CURRENT_EVIDENCE:** The repository documents bounded parsing, path containment, untrusted input handling, restricted analyzer environments, and separate static, binary, runtime, and physical evidence. CodeQL ran successfully on `main`. The live CodeQL API returned five open high-severity alerts: clear-text logging, clear-text storage, bad tag filtering, and two incomplete URL-substring sanitization alerts. See [architecture](../architecture.md), [security coverage](../security-coverage.md), and [open CodeQL alerts](https://github.com/VIGIL-IoT/VIGIL-FUSE/security/code-scanning).

**KNOWN_GAPS:** Five high-severity alerts remain open. Optional analyzer isolation is not equivalent to a universal operating-system sandbox. Security response, vulnerability disclosure, revocation, and third-party rule trust operations are not demonstrated end to end.

**TARGET_9_5_CRITERIA:** Triage and resolve or document every alert; maintain adversarial parser and process-boundary tests; exercise hostile inputs under enforced resource isolation; publish and rehearse security response and rule revocation processes.

**EXTERNAL_VALIDATION:** CodeQL provides an independent automated check, but its current findings remain unresolved. No independent penetration test or external security review is recorded.

**STATUS:** DEVELOPING

## 4. Evidence and reproducibility

**CURRENT_SCORE:** 6.0 / 10

**CURRENT_EVIDENCE:** The RC1 continuation preserves pinned repository identities, source hashes, run order, complete and partial coverage, bundle validation, and same-SHA comparisons for 119 unique public repository and commit pairs. PR #58 adds bounded independent-review comparison and a disagreement-only adjudication queue. The continuation report still records 1,317 pending review occurrences and zero human adjudications. Reports distinguish scanner signals from vulnerability labels. See [PR #58](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/58), the [continuation dashboard](../../reports/evaluation-program/rc1-real-repositories/continuation-dashboard.md), and the [final 10-hour report](../../reports/evaluation-program/rc1-real-repositories/final-10-hour-report.md).

**KNOWN_GAPS:** No external team has reproduced the study. Much of the cohort is purposive, not a representative sample of industry. Timing and host effects remain bounded to recorded environments. Pending human review is not reproducibility or truth evidence.

**TARGET_9_5_CRITERIA:** Freeze all inputs and tool identities; make the complete workflow independently executable; obtain an external reproduction and reviewer report; retain deviations, negative results, resource details, and licensing limitations.

**EXTERNAL_VALIDATION:** Public repository SHAs and hosted CI are independently inspectable. Independent reproduction of the campaign is not recorded.

**STATUS:** DEVELOPING

## 5. Embedded and IoT specialization

**CURRENT_SCORE:** 6.0 / 10

**CURRENT_EVIDENCE:** FUSE has ESP-IDF and Zephyr profiles, configuration analysis, hardware inventory, firmware evidence, generated ESP-IDF build-context checks, and the merged passive build-applicability evidence from PR #56. The separate [embedded applicability guidance](../embedded-applicability.md) distinguishes source presence, build inclusion, runtime, and physical exposure.

**KNOWN_GAPS:** A selected build configuration does not establish runtime behavior or deployment. ESP-IDF, Zephyr, U-Boot, and embedded Linux coverage is uneven. No physical board, firmware deployment, or independent embedded-product validation is recorded.

**TARGET_9_5_CRITERIA:** Validate version-specific configuration semantics against authoritative vendor sources; model multiple build configurations; establish source-to-binary correlation; report hardware and runtime uncertainty separately; obtain independent project and device validation.

**EXTERNAL_VALIDATION:** GitHub-hosted generated-build-context checks are verified. External firmware and hardware validation is not recorded.

**STATUS:** DEVELOPING

## 6. Rule platform

**CURRENT_SCORE:** 7.0 / 10

**CURRENT_EVIDENCE:** PR #55 merged a declarative rule-pack platform on `main`. Packs have a versioned schema and documented validation. The platform is data-only and is tested through the repository's quality gates. See [rule packs](../rule-packs.md), [rule development](../rule-development.md), and [ADR-0007](../decisions/ADR-0007-declarative-rule-packs.md).

**KNOWN_GAPS:** The repository has not established an external publisher identity system, signed packs, trust-store lifecycle, revocation, or a community validation corpus. Internal pack validation does not establish field validity.

**TARGET_9_5_CRITERIA:** Add compatibility guarantees, independently verified publisher signatures, trust and revocation lifecycle, organization-level policy controls, and a frozen external validation corpus with explicit maturity labels.

**EXTERNAL_VALIDATION:** Merged code and GitHub checks are public. Independent rule authors and externally validated packs are not recorded.

**STATUS:** STRONG

## 7. General semantic SAST

**CURRENT_SCORE:** 5.0 / 10

**CURRENT_EVIDENCE:** FUSE has selected Python AST checks, MATLAB analysis, normalized external SARIF flow evidence, and an optional Clang observation path. The coverage registry marks supported, partial, experimental, external-tool, and unsupported areas separately. See [software security analysis](../software-security-analysis.md), [MATLAB analysis](../matlab-security-analysis.md), and [security coverage](../security-coverage-dashboard.md).

**KNOWN_GAPS:** General taint tracking, path-sensitive reasoning, sanitizers and guards across languages, and consistent source-to-sink semantics are not implemented across the supported language set. External analyzer output remains distinct from FUSE-native analysis.

**TARGET_9_5_CRITERIA:** Deepen a small set of language frontends with explicit sources, sinks, propagators, guards, and abstentions; validate with locked historical and independent cases; preserve analyzer provenance and limitations.

**EXTERNAL_VALIDATION:** Optional CodeQL and other analyzer integrations are available as evidence producers. Independent comparative accuracy results are not recorded.

**STATUS:** DEVELOPING

## 8. C/C++ security analysis

**CURRENT_SCORE:** 3.5 / 10

**CURRENT_EVIDENCE:** Optional Clang LibTooling emits AST observations for selected calls. A controlled fixture run recorded 79 AST observations and 30 selected API call sites across 12 translation units. PR #59 adds one CWE-242 candidate for an exact direct call named `gets`; its unit-level evidence does not establish standard-library declaration identity, attacker-controlled input, execution, or reachability. The end-to-end native analyzer path and historical validation remain pending. See [C/C++ semantic evidence](../cpp-semantic-analysis.md), [PR #59](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/59), and the [Clang benchmark artifacts](../experiments/clang-semantic-benchmark-combined.json).

**KNOWN_GAPS:** The current path has one narrow direct-name candidate, not source-to-sink security analysis. There is no general buffer-copy, allocation-size, truncation, or bounds analysis, and the `gets` candidate lacks end-to-end and historical validation. The checked-in corpus uses stand-in API declarations, not installed embedded SDKs.

**TARGET_9_5_CRITERIA:** Implement a small set of AST-backed detectors with explicit threat models, CWE mappings, positive, negative, contextual and malformed fixtures, then validate against frozen real vulnerable/fixed pairs and independent source review.

**EXTERNAL_VALIDATION:** Clang is an external parser and the controlled benchmark is reproducible from recorded artifacts. No external C/C++ vulnerability validation is recorded.

**STATUS:** FOUNDATIONAL

## 9. Firmware binary analysis

**CURRENT_SCORE:** 5.5 / 10

**CURRENT_EVIDENCE:** FUSE has bounded firmware inventory, ELF metadata, optional Binwalk and Ghidra evidence, and retained binary-analysis reports. Hosted Ghidra integration checks passed on `main`. These components distinguish static binary evidence from source, runtime, and physical measurements. See [firmware analysis](../firmware-analysis.md) and [Ghidra analysis](../ghidra-analysis.md).

**KNOWN_GAPS:** Binary observations are not a complete firmware inventory or proof of runtime reachability. Source-to-binary component correlation, package provenance, broad architecture coverage, and independent firmware corpus validation remain incomplete.

**TARGET_9_5_CRITERIA:** Reproduce extraction and inventory in a restricted environment; pin tool and firmware identities; validate multiple formats and architectures; correlate source, build, package, and binary evidence with preserved uncertainty; obtain independent firmware reviews.

**EXTERNAL_VALIDATION:** Ghidra and Binwalk are independent tools, and CI checks integration. An external reproduction on representative firmware is not recorded.

**STATUS:** DEVELOPING

## 10. Real-world detector accuracy

**CURRENT_SCORE:** 2.0 / 10

**CURRENT_EVIDENCE:** On 29 authored controlled cases, 20 supported signal outcomes scored TP=10, FP=0, TN=10, FN=0; nine cases were partial and unscored. These are synthetic signal controls, not vulnerability accuracy. The retained historical dataset has two pairs and zero scored pairs. PR #58 adds review-comparison and disagreement-queue tooling, but the 119-repository public cohort still has 1,317 pending review occurrences and zero adjudications. The dashboard states that field precision and recall are unknown. See [PR #58](https://github.com/VIGIL-IoT/VIGIL-FUSE/pull/58), the [evaluation dashboard](../evaluation-program-dashboard.md), the [ground-truth program](../../reports/evaluation-program/0.7-ground-truth/README.md), and the [continuation report](../../reports/evaluation-program/rc1-real-repositories/final-10-hour-report.md).

**KNOWN_GAPS:** No public field finding has an adjudicated label in the cited cohort. The emitted-candidate sample is risk-stratified and non-probabilistic. The existing sample includes rule, severity, and confidence fields, so it cannot by itself be described as blind. There is no eligible independently labeled no-finding population for recall.

**TARGET_9_5_CRITERIA:** Freeze development, validation, and locked test populations; obtain independent blind review where feasible and adjudicate disagreements; include applicable no-finding samples; report per-rule denominators, unknowns, review coverage, and uncertainty intervals; do not tune on locked cases.

**EXTERNAL_VALIDATION:** No external adjudication or independent reproduction is recorded. The review protocol exists, but its status is not started.

**STATUS:** FOUNDATIONAL

## 11. Enterprise workflow

**CURRENT_SCORE:** 4.5 / 10

**CURRENT_EVIDENCE:** The GitHub Action supports canonical JSON, text, SARIF, baseline comparison, policy gates, incomplete-state handling, and optional reporting. The action documentation covers token permissions and untrusted pull-request boundaries. See [GitHub Action usage](../github-action.md) and [policy as code](../policy-as-code.md).

**KNOWN_GAPS:** No central scan history, multi-organization policy administration, triage audit service, RBAC, SSO, or externally validated deployment is demonstrated. Action availability does not establish adoption.

**TARGET_9_5_CRITERIA:** Validate stable APIs, baseline and suppression lifecycle, audit history, ownership, and structured gates with independent teams; document upgrades and migration; add enterprise controls only after developer workflows are stable.

**EXTERNAL_VALIDATION:** A public GitHub Action interface is documented. External production use and organization-scale workflows are not recorded.

**STATUS:** DEVELOPING

## 12. Community and ecosystem

**CURRENT_SCORE:** 2.5 / 10

**CURRENT_EVIDENCE:** The repository, package, release history, contribution surface, and issues are public. The GitHub contributors API listed one public contributor account at assessment time.

**KNOWN_GAPS:** No verified external users, recurring external contributors, independent integrations, or community governance evidence is recorded. The API result is not a user count.

**TARGET_9_5_CRITERIA:** Demonstrate sustained external use, independently maintained integrations, contributor review and release participation, clear contribution and security-disclosure processes, and transparent community feedback.

**EXTERNAL_VALIDATION:** External use and contribution evidence is not established by current repository records.

**STATUS:** FOUNDATIONAL

## 13. Commercial readiness

**CURRENT_SCORE:** 2.0 / 10

**CURRENT_EVIDENCE:** The documented product is a local CLI and GitHub Action. No hosted service is required. The canonical repository contains no verified customer, service-level, support, or commercial deployment evidence.

**KNOWN_GAPS:** There is no evidence of customer discovery, support operations, licensing and procurement readiness, service commitments, or operational ownership.

**TARGET_9_5_CRITERIA:** Validate demand with real users; establish support and security response operations, licensing review, upgrade commitments, privacy controls, and service terms before making commercial claims.

**EXTERNAL_VALIDATION:** No paying customer or production deployment is recorded.

**STATUS:** FOUNDATIONAL

## 14. Research quality

**CURRENT_SCORE:** 5.5 / 10

**CURRENT_EVIDENCE:** Reports preserve hypotheses, pinned inputs, manifests, hashes, execution conditions, partial results, and limitations. The evaluation program separates controlled, historical, live repository, and internal-regression evidence. The 10-hour continuation records failures, incomplete scopes, scan-order limits, and unadjudicated outputs instead of presenting them as accuracy.

**KNOWN_GAPS:** Independent labeling and reproduction are absent. Some populations are purposive. The controlled results do not establish external validity, and performance evidence remains host- and run-order-sensitive.

**TARGET_9_5_CRITERIA:** Preregister sampling and splits; preserve complete provenance and analysis scripts; use independent labels and adjudication; report negative results and uncertainty; secure independent reproduction of primary findings.

**EXTERNAL_VALIDATION:** Artifacts are publicly inspectable. Independent reproduction or peer-reviewed confirmation is not recorded.

**STATUS:** DEVELOPING

## 15. Publication readiness

**CURRENT_SCORE:** 3.5 / 10

**CURRENT_EVIDENCE:** The repository has a growing evaluation protocol, frozen datasets, benchmark reports, and technical documentation. A generated [multi-repository evaluation report](../../reports/repository-scans/multi-repository-2026-11-14/publication/report.pdf) is explicitly a purposive regression replay, not an accuracy study or peer-reviewed paper.

**KNOWN_GAPS:** No venue submission, peer review, DOI-backed artifact, or external artifact evaluation is present in canonical `main`. The generated scan report is not a scholarly manuscript. License, related-work, AI-disclosure, and claim-scope reviews remain to be completed for a specific venue.

**TARGET_9_5_CRITERIA:** Prepare a venue-appropriate manuscript with claims backed by locked evidence; complete related-work, license, and disclosure reviews; package scripts and artifacts with a DOI; obtain independent artifact evaluation and peer review.

**EXTERNAL_VALIDATION:** No publication or external artifact review is recorded.

**STATUS:** FOUNDATIONAL

## Next weakest high-impact area

**Selected category:** Real-world detector accuracy, 2.0 / 10, FOUNDATIONAL.

The strongest evidence is currently authored signal control and repeatable discovery. All 20 supported authored signal controls matched their expected outcomes, but this is not an accuracy estimate. The gap is independent truth: zero historical pairs are scored, and none of the 1,317 pending field-review occurrences has a recorded adjudication in the continuation report. This is the most consequential current blocker to claims about FUSE's field reliability. Commercial readiness also scores 2.0, but accuracy is selected first because independent truth labels are required to assess the scanner's core security claims.

**Next bounded milestone:** use the merged comparison and disagreement-queue tooling on an eligible frozen sample with outcome-redacted dual reviews, preserve reviewer forms independently, and obtain adjudication for disagreements. The existing public risk-stratified sample cannot be called blind or representative. Do not raise the accuracy score until independent labels and eligible denominators exist.

## Version readiness

| Version line | Readiness |
| --- | --- |
| 0.7 platform foundation | In progress. PRs #55, #56, #58, and #59 are merged at the stated baseline. The 0.7 release has not been created. |
| 0.8 detector depth | Not ready. C/C++ semantic findings and real-world accuracy evidence are insufficient. |
| 0.9 field reliability | Not ready. Independent adjudication, locked field evaluation, and external reproduction are absent. |
| 1.0 stable industry contract | Not ready. Stable compatibility, security response, support, provenance, and external adoption are not established. |

Do not infer release readiness from feature count, test count, or a merged PR alone. Reassess this scorecard only when new evidence closes a stated gap.
