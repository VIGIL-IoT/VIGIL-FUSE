# FUSE 0.7 parser and MATLAB validation

Validation date: 2026-12-02. The public repository corpus was frozen at the SHAs in `corpus-manifest.json` on 2026-12-01. External repository source was scanned only; no target code, tests, builds, MEX, MATLAB, or Simulink workloads were executed.

## Corpus and scan profile

The convenience sample contains 16 public repositories and 23,053 tracked `.m` candidates. FUSE scanned 24,067 files and read 117,719,108 source bytes across all file types. All 16 JSON reports parsed successfully. One repository returned exit code 0; 15 returned exit code 2 with valid reports and incomplete analysis. These are not security findings.

The scanner inventories `.m` files under `MATLAB / Objective-C (ambiguous)`. The 23,053 candidates are not a confirmed MATLAB file count. Objective-C `.m` files were not separately identified. MATLAB rule analyzers selected 23,045 inputs per rule, eight fewer than the tracked candidate count. The aggregate does not attribute those eight exclusions to specific causes, so this report does not infer one.

## Parser coverage by rule

Counts are per rule. The two rows must not be added as unique file totals.

| Rule | Selected | FULL | PARTIAL | UNPARSEABLE | UNSUPPORTED | FAILED | Not processed | Findings |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| FUSE-MAT-001 | 23,045 | 20,185 | 1,221 | 242 | 1,397 | 0 | 0 | 0 |
| FUSE-MAT-002 | 23,045 | 20,053 | 1,353 | 242 | 1,397 | 0 | 0 | 0 |

The parse-state counts balance to selected inputs for each rule. A parser state is coverage evidence, not a vulnerability verdict. Unparseable and unsupported inputs were not manually ground-truthed as syntax defects. The Robotics Toolbox report included 17 diagnostics under an `Octave/` directory. This is a bounded parser-boundary observation, not a count of all Octave files or evidence of general Octave support.

## Findings and provisional review

The corpus produced eight generic-rule signals: six FUSE001 and two FUSE004, all medium severity. The MATLAB rules produced zero findings. The eight generic signals are unadjudicated field signals, not vulnerability claims.

| Provisional label | Count |
| --- | ---: |
| LIKELY_VALID_SIGNAL | 0 |
| LIKELY_CONTEXTUAL_SIGNAL | 2 |
| LIKELY_FALSE_POSITIVE | 1 |
| INSUFFICIENT_EVIDENCE | 0 |
| NEEDS_HUMAN_REVIEW | 5 |
| OUT_OF_SCOPE | 0 |

The review classified a regex-processing token and a test-path token-shaped literal as contextual noise candidates. Three credential-shaped configuration literals and two remote retrieval calls remain for human review because values, endpoint details, and security semantics are not established. One tracking-related derived token is likely contextual. No rule suppression or tuning was made from this sample. No maintainer was contacted and no public disclosure was made.

## Determinism and performance

Three pinned repositories were scanned twice. Parse counts, analyzer statuses, finding IDs and fingerprints in order, discovery coverage, project identity, language inventory, and observed file counts matched exactly in all three repeats. There were zero semantic mismatches. This result applies only to these three scans.

The full-scan median wall time was 6.176 seconds; the slowest repository was MRST at 63.803 seconds. Parser-only and semantic-only timings were not available. Repeat timings varied by host load and are recorded in `performance.json`; these measurements are not universal performance claims.

## Historical cases

No high-quality public vulnerable/fixed MATLAB revision pair was identified in a focused search for the supported command-execution rule. Vendor documentation confirms MATLAB `system` invokes an operating-system command, but it is not a repository ground-truth pair. A public issue about .NET ACL interoperability was excluded because it is not a substantiated security disclosure for the implemented rules. See `historical-pairs.json`.

## Reproducibility and limits

`corpus-manifest.json` freezes the repository names, SHAs, branches, retrieval dates, licenses, domains, `.m` counts, and selection reasons. `real-repository-results.json` and the other JSON artifacts contain aggregate metadata only. Raw reports and third-party code remain outside this repository. No source values, source snippets, local paths, or line numbers are included.

This convenience sample is not labeled ground truth, a prevalence study, or a precision/recall benchmark. Zero MATLAB findings does not establish that the sampled repositories are vulnerability-free. The `.m` ambiguity, eight-input selection gap, unsupported syntax, unadjudicated generic signals, and absent MATLAB runtime tests remain limitations.
