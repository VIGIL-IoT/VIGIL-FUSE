# Real-world evaluation and dynamic evidence program

Research reviewed on 2026-11-29. Baseline: `98c932cb94c244a36f27e70f8bf84731c57a6b4b`.
This program informs a future release; it does not change the release version.

## Research register

Versions below identify the publication or documented suite. Source manifests freeze
repository revisions and content hashes separately. Upstream claims are not FUSE results.
All external acquisition is manual and opt-in. No test, install, scan or doctor downloads data.

| Source and version reviewed | Measurement, languages and ground truth | Limitations, acquisition and placement |
| --- | --- | --- |
| [NIST SARD](https://samate.nist.gov/SARD/), catalog reviewed 2026-11-29; Juliet 1.3 | NIST lists 64,099 C/C++ 1.3.1 cases and 28,881 Java 1.3 cases; SARD also hosts other languages and repository-scale suites | The official Juliet 1.1 guide describes that suite as public domain and warns of limited case review. Confirm terms and labels for the exact 1.3 archive at acquisition. Synthetic cases measure controlled behavior, not field prevalence. |
| [OWASP Benchmark](https://owasp.org/projects/benchmark), Java 1.2 | 2,740 Java servlet cases with official expected-results labels across 11 CWE areas | The cases are one-CWE controlled web tests. Java labels do not imply native FUSE Java taint support. GPL-2.0 corpus stays external. Reuse `independent_benchmark.prepare_owasp`; pin the source revision and expected-results checksum. |
| [PrimeVul](https://github.com/DLVulDet/PrimeVul), [2024 paper](https://arxiv.org/abs/2403.18624) | Paper reports 235,768 C/C++ functions, with 6,968 vulnerable; uses chronological splits, deduplication, metadata and paired vulnerable/fixed samples | Paper population and later metadata-filtered releases differ. Function transfer is not repository recall. The paper documents weak label quality and duplicates in prior datasets; residual label noise and pretraining contamination remain possible. Explicit external acquisition only. |
| [DiverseVul](https://github.com/wagner-group/diversevul), [RAID 2023 paper](https://people.eecs.berkeley.edu/~daw/papers/diversevul-raid23.pdf) | About 330,492 C/C++ function records in the paper release, mined from security-fixing commits | Commit-derived labels can include unrelated changes; the authors report label noise. Do not treat every changed function as a confirmed bug. The repository has no asserted redistribution license; original source licenses apply. |
| [Big-Vul](https://github.com/ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset), MSR 2020 | Paper reports 188,636 C/C++ functions, about 10,900 labeled vulnerable, linked to CVEs and fixes | Fix association is not function-level proof. Severe class imbalance, duplicates, unrelated edits and incomplete fixes need review. Data terms are not asserted in the source manifest; the roughly 10 GB source is deferred. |
| [CVEfixes](https://github.com/secureIT-project/CVEfixes), [v1.0.8 Zenodo record](https://zenodo.org/records/13118970) | v1.0.8 reports 11,873 CVEs, 12,107 fixing commits, 4,249 projects, 51,342 files and 138,974 functions; the 2021 paper describes an earlier, smaller release. | Automated CVE-to-fix association does not certify each changed function. Collector code and dataset data have separate terms; origin project licenses still apply. Pin the dataset record and checksum before acquisition. |
| [JitVul](https://aclanthology.org/2025.acl-long.1490/), ACL 2025 | 879 CVEs across 91 vulnerability types, represented by vulnerable/fixed target functions with introducing/fixing commit context | Bounded repository context is not autonomous whole-repository recall. The paper reports model inconsistency and over-analysis of security guards. Artifact license and exact SHAs must be checked before acquisition. |
| [CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java), [IRIS paper](https://arxiv.org/abs/2405.17238) | 120 manually vetted CVEs, 4 CWE classes, project revisions and source locations; the separate [Extended v1 dataset](https://zenodo.org/records/18691625) lists 130 vulnerabilities across 12 CWEs and 103 projects in a 1.1 GB archive | Keep benchmark populations separate. JDK/build dependencies and CodeQL licensing apply. The pilot uses one public advisory-backed pair; FUSE Java semantic analysis remains unsupported. Extended data is not downloaded. |
| [ARVO](https://github.com/n132/ARVO) and separate [ARVO-Meta](https://github.com/n132/ARVO-Meta), EuroS&P 2026 | Rebuildable historical OSS-Fuzz failures, vulnerable/fixed images and triggering inputs, predominantly native targets. Population is metadata-revision specific; no single corpus count is frozen here. | Patch identity and reproducibility are not infallible; image tags are mutable and can be large. Pin the code and metadata repositories, image digests and input hashes, and inspect target licenses. Never run upstream privileged quickstarts on host. Manual pilot only. |
| [Magma](https://hexhive.epfl.ch/magma/), PAMACS 2020 and current documented targets | Real bugs front-ported into native libraries with reached/triggered counters; bug/target populations differ by release. | Front-porting and instrumentation affect behavior. Reached, triggered, detected and reproduced differ. Preserve benchmark and target licenses. Manual pilot, no full corpus download. |
| [OSS-Fuzz](https://google.github.io/oss-fuzz/), documentation reviewed 2026-11-29 | Continuous fuzzing integration and regression artifacts for supported open projects | Service findings are not exhaustive truth and building projects can require network. Apache infrastructure and target licenses differ. Consume pinned artifacts, no service installation in CI. |
| [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/), documentation reviewed 2026-11-29 | Existing build/fuzz target integration in project CI | Requires explicit harness/build integration; does not establish absence of vulnerabilities. Apache infrastructure; optional external producer, not bundled. |
| [FuzzBench](https://google.github.io/fuzzbench/), documentation reviewed 2026-11-29 | Repeated fuzzer experiments with distributions, coverage and statistical comparisons | One laptop trial is not a comparable performance study. Pin engines, targets, corpora and seeds; report resources. Apache infrastructure plus target licenses. Manual research only. |
| [libFuzzer](https://llvm.org/docs/LibFuzzer.html), LLVM documentation; local image tool version recorded at run | In-process coverage-guided native fuzzing with explicit existing harness, seed, runs, RSS and time bounds | Coverage and crash counts are not vulnerability counts. No generated harness claims. LLVM Apache-2.0 with LLVM exceptions. Small authored smoke target opt-in; real targets manual. |
| [ASan](https://clang.llvm.org/docs/AddressSanitizer.html), LLVM docs | Instrumented memory error observations | Instrumentation, symbolization and executed inputs bound coverage; an unobserved error is unknown. Compiler runtime licensing applies. Small sandbox controls, optional CI. |
| [UBSan](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html), LLVM docs | Selected undefined-behavior checks | Recovering diagnostics and exit status differ; undefined behavior is not automatically a security flaw. Explicit flags and tool version required. |
| [MSan](https://clang.llvm.org/docs/MemorySanitizer.html), LLVM docs | Uninitialized-memory use | Requires suitably instrumented dependencies; incomplete instrumentation limits interpretation. Platform/ASLR constraints can prevent reproduction. Manual compatible targets. |
| [TSan](https://clang.llvm.org/docs/ThreadSanitizer.html), LLVM docs | Observed data races under executed schedules | Large overhead, platform limitations, incompatible sanitizer combinations and incomplete schedule exploration. Manual compatible targets. |
| [LSan](https://clang.llvm.org/docs/LeakSanitizer.html), LLVM docs | Leak observations at runtime, including ASan integration | Leak detection is not proof of security impact; explicit supported platform required. Small compatible controls, manual larger targets. |
| [Current CWE Top 25](https://cwe.mitre.org/top25/), 2025 edition shown at review | Prioritization from CVE-associated weakness prevalence and impact | A ranking is neither a benchmark nor FUSE support. Use the coverage registry's explicit supported/partial/external/runtime states, not Top-25 membership as evidence. |
| [S2E](https://s2e.systems/docs/), selective symbolic execution research/platform | Concrete execution and symbolic path exploration demonstrate complementary evidence sources | Path explosion, environment modeling and state correspondence limit conclusions. Research context, not a dependency or universal execution adapter. |
| [IRIS](https://arxiv.org/abs/2405.17238), ICLR 2025 | Repository-level LLM-assisted taint specifications and contextual alert filtering | Java-specific results and model-dependent filtering do not establish Dolphin performance. Evaluate false dismissals explicitly; keep model advice separate from truth. |
| [PrimeVul reassessment](https://arxiv.org/abs/2611.06373), 2026 preprint | Audits PrimeVul data quality and evaluates several training strategies | Preprint evidence, not a new ground-truth source. It reinforces that labels, duplicates and split discipline must be checked rather than inherited from benchmark names. |
| [Sifting the Noise](https://arxiv.org/abs/2601.22952), 2026 preprint | Agent investigation for SAST false-positive filtering | Preprint and task-specific evidence; filtering success must include retained true alerts, tool budgets and abstentions. Methodology reference, not imported performance. |

## Existing architecture and decisions

Reuse `security_coverage.py`, its registry, benchmark/FP/FN corpora, matrix/dashboard
and `adjudication_to_case`. Reuse `independent_benchmark.py` for external corpus
labels and unknown-preserving evaluation, the repository cohort preparation/runner,
and `compare_repository_scan_snapshots.py`. Reuse `EvidenceGraph`, semantic flow,
dependency reachability, binary/rootfs, runtime import, cross-layer and attack-path
modules. Reuse `reasoning.review`, provider abstraction, investigation budgets,
redaction and prompt-injection boundaries. CLI, GUI and Action remain callers of
canonical scanning; no ordinary entry point gains target execution.

Extend the shared `AnalyzerRequest` / `SandboxPolicy` contract for explicitly
authorized executable scratch. Passive analyzers retain non-executable scratch.
Dynamic execution has no host fallback and never pulls images. Runtime plans are
operator data with exact source content and image identities, never model output.
Captured logs are bounded, parsed by the existing sanitizer importer and discarded;
only structural observations, hashes and non-sensitive numeric telemetry are saved.
Existing reviewer correspondence remains an asserted edge, not automatic truth.

## Experiment protocol

1. Freeze source manifests and splits before observation. Development, validation
   and locked cases are distinct. Never tune a detector using every locked label.
2. Tier 1 measures controlled signal discrimination. Tier 2 measures historical
   pairs. Tier 3 is a purposive public cohort with unknown vulnerability truth.
   Tier 4 records controlled execution; it is not an exploitation test.
3. Count only supported, completed, explicitly ground-truthed binary outcomes in
   confusion matrices. Preserve unsupported, not analyzed, partial, failed and
   unknown separately. Undefined ratios are null. Always include denominators.
4. Pair by explicit case identity, not finding count. Report vulnerable detection,
   fixed cleanliness, persistence and evidence changes. Do not average tiers.
5. Model review truth comes from authored fixtures, upstream benchmark labels or
   documented human adjudication. Record actual provider artifacts, latency,
   budgets and repeated-run disagreement; never majority-vote canonical findings.
6. Use existing fuzz targets only. Fix seeds, record corpus identity, and use small
   repeated trials. Separate artifacts, signatures, observations and labeled bugs.
7. Runtime support requires exact build/binary identity and explicit binding,
   source location or reviewed function correspondence. One observed transition
   does not validate an entire attack path. A crash is not confirmed exploitation.
8. Record baseline results before any detector improvement. Classify each miss or
   misleading signal, identify missing evidence and draft a generalized regression
   through the existing adjudication workflow. Require positive, negative and
   contextual controls before any production detector change. Reevaluate locked
   cases only after implementation; version any promoted case explicitly.

## Label, duplicate, and leakage controls

No external corpus was downloaded for this run, so no corpus-level deduplication,
overlap audit, or benchmark score is claimed. If an external corpus is acquired,
retain publisher IDs and source revisions, checksum the files, and hash exact and
normalized functions before using labels. Keep each vulnerable/fixed pair in one
split; group by CVE, repository, and fixing commit where the publisher permits it.
Cross-source duplicate or opposite-label matches are quarantined for review rather
than silently removed or counted as independent cases. A versioned split file must
be frozen before any detector tuning.

For a candidate field result, reviewers should independently inspect the advisory,
affected and fixed revisions, source location, patch scope, and relevant build or
reachability evidence. Record the reviewer, time, sources, evidence, rationale, and
confidence in the existing adjudication schema. Resolve disagreements through a
second review; if evidence remains ambiguous, retain `INSUFFICIENT_EVIDENCE` or
`UNKNOWN`. Dolphin output is excluded from this ground-truth decision. No human
adjudication was completed for the public cohort in this run.

## Acquisition and pilot selection

Source manifests carry publication/version identifiers, exact upstream revisions
where available, metadata checksums, license constraints, category, language,
ground-truth source and confidence, acquisition state and limitations. The one
historical pilot is labeled from the Jenkins advisory and CWE-Bench-Java's paired
commit metadata. Unacquired corpora have no case scores.
PrimeVul/DiverseVul/Big-Vul are transfer resources, not repository accuracy evidence.
JitVul and CWE-Bench-Java are prioritized for contextual historical evaluation.
ARVO's documented 42487096 pair and Magma's libpng family are candidate external
pilots, pending pinned images, reviewed commands and input hashes. Mutable example
tags are never executable plans. Local authored vulnerable/fixed native fixtures
provide infrastructure validation without pretending to be ARVO/Magma results.

The public cohort is frozen before scanning. Native syntax/configuration support
justifies bounded Go/Rust/Java/JS configuration scopes, not unsupported semantic
vulnerability recall in those languages. Findings remain unadjudicated until an
independent rationale and evidence are recorded. No automated disclosure or contact.

## Research questions and interpretation

RQ1 is answered conditionally on the supported Tier-1 population. RQ2 requires
actual Tier-2 case execution and cannot be inferred from Tier 1. RQ3 uses registry
coverage states. RQ4 through RQ6 require a real installed Dolphin and independent
labels; mocks validate accounting only. RQ7/RQ8 use adjudicated root causes, not
model opinion. RQ9 uses runtime results with explicit bindings and unknowns.
RQ10 needs frozen before/after results and generalized development regressions.
RQ11 can justify infrastructure and measured narrow capabilities, never universal
accuracy or release readiness from these small pilots.

## Observed pilot results, 2026-11-29

The [generated dashboard](../evaluation-program-dashboard.md) and retained
[experiment manifest](../../reports/evaluation-program/2026-11-29/experiment-manifest.json)
and [research report](../../reports/evaluation-program/2026-11-29/research-report.json)
record this run. The manifest separates the clean baseline SHA from the dirty
candidate fingerprint. It records 39 development cases, no validation cases, two
locked historical rows, 15 unlabelled live repositories, and Docker client
version 28.5.1. No Docker-backed target execution was part of the live cohort.

On the 29 authored controlled cases, 20 supported and completed rows were
scored against expected detector signals: TP=10, FP=0, TN=10, FN=0, precision,
recall, specificity, F1, MCC, and Youden were each 1.0. Nine partial cases remain
unscored. These are authored signal controls, not an estimate of vulnerability
accuracy. On the same frozen development population, the baseline rule scored
TP=9, FP=0, TN=10, FN=1; the added positive was the explicit unsafe PyYAML
Loader case. The safe and rebound controls remained negative. This is not blind
validation, and the locked historical pair remained unsupported.

The Jenkins Docker Commons pair is advisory-backed but unscored: FUSE's Java
CWE-78 coverage is `NOT_SUPPORTED`. Passive discovery completed for 59 vulnerable
revision files and 61 fixed revision files, with two unrelated FUSE001 signals
on each side. Pair discrimination was not assessed; this is not a false negative.

All 15 pinned public repositories completed passive discovery. Baseline and
candidate scans recorded 118 and 70 signals respectively, with 0 added, 48
removed, and 1 changed signal in the snapshot comparison. The removed signals
were concentrated in Mongoose; no cohort findings were independently adjudicated.
These counts are signal deltas only, not false-positive or false-negative
changes. No target build, script, runtime, fuzzing, service, SBOM, advisory, or
firmware analysis was run on the cohort.

The installed Dolphin model was unavailable, with no digest and zero real model
cases; no model was downloaded or substituted. The deterministic mock exercised
12 review trials over six cases, including three false dismissals, one correct
dismissal, three correct supported reviews, and one false escalation. Its
repeated-disposition agreement was zero. These deliberately scripted results
validate the accounting path only and are not model performance. Tool calls were
zero and median latency was about 0.002 seconds in the local mock harness.

No runtime cases were executed in the final evaluation run. A separate bounded
authored-fixture UBSan pilot is retained: signed integer overflow was observed
in two of two repeated runs using clang-18 and the pinned image digest. No public
repository was built or executed. No fuzzing trials, crashes, or ground-truth bug
reproductions were recorded, and the ARVO and Magma adapters remain manifests or
candidate pilots pending a pinned, reviewed execution environment.

The registry contains 8 supported, 7 partial, 7 unsupported, 3 external-analyzer
dependent, 4 experimental, and 1 runtime-evidence-dependent coverage entries.
Accordingly, the evidence supports the evaluation infrastructure and the narrow
PyYAML AST improvement. It does not establish field accuracy, real-model benefit,
runtime transfer, or a 0.6.0 release scope.
