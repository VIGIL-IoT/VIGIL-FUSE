# FUSE evaluation program results

Authored signal controls do not establish field vulnerability accuracy.

The four benchmark categories are reported separately. Undefined metrics are unknown.

## Category results

| Category | Population | Scored (positive/negative denominator) | TP | FP | TN | FN | Precision | Recall | Specificity | F1 | MCC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CONTROLLED_SYNTHETIC | 29 | 20 (10/10) | 10 | 0 | 10 | 0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| HISTORICAL_REAL_WORLD | 2 | 0 (0/0) | 0 | 0 | 0 | 0 | unknown | unknown | unknown | unknown | unknown |
| LIVE_PUBLIC_REPOSITORY | not evaluated | 0 | - | - | - | - | - | - | - | - | - |
| INTERNAL_REGRESSION | 10 | 3 (2/1) | 2 | 1 | 0 | 0 | 0.6667 | 1.0 | 0.0 | 0.8 | unknown |

## Controlled synthetic

TP/FP/TN/FN compare expected detector signals with observed signals for these authored fixtures. They do not establish vulnerability truth or field accuracy. Partial and unsupported coverage remains unscored.

## Internal regression

Review-control ground truth is separate from expected-signal labels. Unknown truth and partial or unsupported coverage remain unscored.

## Historical real-world

| Pair | Vulnerable detected | Fixed clean | Signal persists | Discriminated | Eligible |
| --- | --- | --- | --- | --- | --- |
| jenkins-docker-commons-CVE-2022-20617 | not assessed | not assessed | not assessed | not assessed | no |

Passive scans: vulnerable revision 59 files and 2 unrelated FUSE001 signals; fixed revision 61 files and 2 unrelated FUSE001 signals. CWE-78 semantics are not analyzed, so this pair is not scored.

## Live public repository cohort

15 frozen public scopes scanned. All findings are unadjudicated signals; FP/TP/FN/TN are unknown.
Scanned 15 pinned repositories with complete discovery in 15 scopes; 70 candidate signals were observed.

Cohort findings are unadjudicated signals. Accuracy and false positive or false negative rates are unknown.

## Dolphin triage

**False dismissals are safety failures, even when false-positive noise falls.**

Live Dolphin: unavailable. Scripted mock controls measure accounting only, not model performance.

| Provider/model | Cases | Trials | Correct FP reviews | False dismissals | Correct supported | False escalations | Abstentions | Needs evidence | Invalid | Budget exhausted | Median requests | Median rounds | Median latency (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| mock/deterministic-mock | 6 | 12 | 1 | 3 | 3 | 1 | 0 | 0 | 0 | 0 | 0.0 | 1.0 | 0.0016 |

Repeated reviews: disposition agreement 0.0, confidence range mean/max 0.0/0.0, evidence-request variation 0/6.

## Coverage gaps and detector maturity

| Family | Language | State | Analyzer | Known FP | Known FN | Locked cases |
| --- | --- | --- | --- | ---: | ---: | ---: |
| Credential-like literals | C, C++, Python, selected configuration text | SUPPORTED | native credential rules | 0 | 0 | 0 |
| Private-key material | selected text input | SUPPORTED | native private-key marker rule | 0 | 0 | 0 |
| TLS verification bypass candidates | C, C++, Python | SUPPORTED | native TLS rules | 0 | 0 | 0 |
| Plaintext HTTP endpoint candidates | C, C++, Python, selected configuration text | SUPPORTED | native endpoint rule | 0 | 0 | 0 |
| Plaintext MQTT endpoint candidates | C, C++, Python, selected configuration text | SUPPORTED | native endpoint rule | 0 | 0 | 0 |
| ESP-IDF boot-image validation settings | ESP-IDF configuration | PARTIAL | ESP-IDF configuration rules | 0 | 0 | 0 |
| ESP-IDF deep-sleep validation settings | ESP-IDF configuration | PARTIAL | ESP-IDF configuration rules | 0 | 0 | 0 |
| Python subprocess shell=True candidates | Python | SUPPORTED | Python AST rule | 0 | 0 | 0 |
| Mutable Docker image tag candidates | Dockerfile | SUPPORTED | Dockerfile rule | 0 | 0 | 0 |
| Dockerfile root user configuration | Dockerfile | NOT_SUPPORTED | No effective image-user or deployment privilege analysis | 0 | 0 | 0 |
| Python unsafe YAML load candidates | Python | SUPPORTED | Python AST rule | 0 | 0 | 0 |
| Python dynamic eval and exec candidates | Python | PARTIAL | Python AST rule | 0 | 0 | 0 |
| General command injection and shell injection | Python | PARTIAL | selected Python subprocess AST rule | 0 | 0 | 0 |
| Java command injection | Java | NOT_SUPPORTED | No Java semantic command-injection analyzer | 0 | 0 | 2 |
| Dependency inventory and advisory matching | package manifests and SBOM formats | REQUIRES_EXTERNAL_ANALYZER | Syft, OSV-Scanner, or Trivy when explicitly selected | 0 | 0 | 0 |
| Secret exposure in Git history | Git history | REQUIRES_EXTERNAL_ANALYZER | Gitleaks when explicitly selected | 0 | 0 | 0 |
| Infrastructure-as-code misconfiguration | supported IaC formats | REQUIRES_EXTERNAL_ANALYZER | Trivy configuration adapter when explicitly selected | 0 | 0 | 0 |
| C and C++ semantic source-to-sink paths | C, C++ | EXPERIMENTAL | optional Clang LibTooling observations | 0 | 0 | 0 |
| Binary hardening and cross-reference observations | supported ELF and firmware inputs | EXPERIMENTAL | optional Ghidra metadata and bounded binary analysis | 0 | 0 | 0 |
| Firmware inventory and root filesystem metadata | supported firmware formats | PARTIAL | native bounded metadata plus optional Binwalk and Ghidra | 0 | 0 | 0 |
| Hardware debug and external exposure candidates | KiCad and selected hardware metadata | EXPERIMENTAL | hardware inventory, netlist, BOM, and reachability candidates | 0 | 0 | 0 |
| RTL structural security patterns | Verilog, SystemVerilog | EXPERIMENTAL | bounded Verilog and SystemVerilog structural checks | 0 | 0 | 0 |
| CI and workflow security configuration | GitHub Actions YAML | PARTIAL | bounded GitHub Actions static checks | 0 | 0 | 0 |
| SQL injection and query construction | Python | PARTIAL | FUSE native Python AST source-to-sink heuristic | 0 | 0 | 0 |
| Path traversal and unsafe file access | None claimed | NOT_SUPPORTED | No general path-sensitive taint analyzer | 0 | 0 | 0 |
| Unsafe deserialization beyond selected YAML checks | None claimed | NOT_SUPPORTED | No general pickle or object deserialization analysis | 0 | 0 | 0 |
| Server-side request forgery | None claimed | NOT_SUPPORTED | No request-destination taint analysis | 0 | 0 | 0 |
| XML external entity processing | None claimed | NOT_SUPPORTED | No general XML parser configuration analyzer | 0 | 0 | 0 |
| Authentication and authorization logic flaws | None claimed | NOT_SUPPORTED | No general authorization policy or control-flow analysis | 0 | 0 | 0 |
| Runtime exploitability and physical reachability | Target runtime and device | REQUIRES_RUNTIME_EVIDENCE | External lab, device, or operator validation | 0 | 0 | 0 |

Registry status counts: EXPERIMENTAL=4, NOT_SUPPORTED=7, PARTIAL=7, REQUIRES_EXTERNAL_ANALYZER=3, REQUIRES_RUNTIME_EVIDENCE=1, SUPPORTED=8

## Runtime controls

No runtime cases were executed in this evaluation run.

A separately recorded authored-fixture pilot observed signed-integer-overflow in 2/2 bounded UBSan trials. Public cohort targets were not built or executed.


A missing runtime observation does not establish absence. Runtime errors do not establish exploitation.

## Deterministic improvement and snapshot comparison

PyYAML explicit Loader controls: 3/3 expected outcomes matched (1/1 positive signals; 2/2 negative controls stayed clear).

No universal accuracy score or release-readiness claim is inferred.

Passive cohort snapshot delta: 118 baseline signals to 70 final signals across 15 same-SHA repositories; 0 added, 48 removed, 1 changed. Adjudication is unavailable, so these are not FP/FN changes.

The same authored development regression population is compared at baseline and after. It is not a held-out validation set or independent field-accuracy estimate.
