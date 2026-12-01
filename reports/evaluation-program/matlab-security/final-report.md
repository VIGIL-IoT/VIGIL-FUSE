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

## Cross-language regression

The published stable 0.6.0 wheel and the development source build were compared on seven pinned, source-only repositories covering Python, C++, embedded firmware, GitHub Actions, Dockerfiles, RTL, and a mixed MATLAB/C++/Python project. The development comparison used the parser-coverage fix in PR #49 at commit `a708d37`.

Across all seven targets, ordered generic finding sequences, project identity, common non-MAT rule statuses, discovery state, scanned-file counts, and source-byte counts matched. The six targets without MATLAB files had matching language inventories and exit code 0 on both builds. An initial development scan exposed a bookkeeping bug in `psf/requests`: four test-path files were counted as unprocessed even though FUSE003 intentionally skips test paths. PR #49 excludes these files from parser selection and adds an integration regression test. After the fix, FUSE003 is completed on both builds; the development report selects six Python inputs, fully parses all six, and reports zero unprocessed inputs.

On mixed CERN/TIGRE, the language inventory adds 190 ambiguous `.m` inputs, and the aggregate native status changes from completed to partial because MATLAB analysis is now active. FUSE-MAT-001 parsed 178 inputs fully, 7 partially, and marked 5 unsupported; FUSE-MAT-002 parsed 177 fully, 8 partially, and marked 5 unsupported. Both had zero findings and zero failed or unprocessed inputs. This expected status change is documented as partial coverage, not as a vulnerability or a regression. The development scan returned exit code 2 for this mixed repository while the stable scan returned 0.

The two builds used Python 3.14.0 and 3.14.7, respectively, so wall times are not compared. The exact pins and field-by-field comparisons are in `cross-language-regression.json`.

## Historical cases

No high-quality public vulnerable/fixed MATLAB revision pair was identified in a focused search for the supported command-execution rule. Vendor documentation confirms MATLAB `system` invokes an operating-system command, but it is not a repository ground-truth pair. A public issue about .NET ACL interoperability was excluded because it is not a substantiated security disclosure for the implemented rules. See `historical-pairs.json`.

## Self-scan

The local self-scan at the parser-fix commit returned exit code 0 with valid JSON and complete discovery: 873 files scanned and 13 findings (12 medium, 1 low, 0 high or critical). Rule counts were FUSE001: 6, FUSE-SW001: 1, and six RTL signals across four RTL rules. Intentional MATLAB fixtures were excluded; both MATLAB analyzers were skipped.

The RTL security analyzer remained partial because Verible was unavailable or sandboxed. It structurally analyzed 16 of 16 selected RTL inputs. The scan completed its report and discovery, while compilation-sensitive RTL conclusions remain incomplete. These signals are not vulnerability adjudications. Aggregate details are in `self-scan-results.json`.

## Release boundary

No version bump, package publication, release tag, or stable-artifact change was made during this campaign. The published `v0.6.0` wheel remains unchanged; no `0.6.1` or `0.7.0` release was created. PR #47 merged as `fb8996901ccf0e3be7cf62a6c82b56cdc14b6132`, and the parser-coverage follow-up in PR #49 merged as `8dc6b16bc0e3348115249c593fceab6d7008cec8` after their required checks passed.

## Reproducibility and limits

`corpus-manifest.json` freezes the repository names, SHAs, branches, retrieval dates, licenses, domains, `.m` counts, and selection reasons. `real-repository-results.json` and the other JSON artifacts contain aggregate metadata only. Raw reports and third-party code remain outside this repository. No source values, source snippets, local paths, or line numbers are included.

This convenience sample is not labeled ground truth, a prevalence study, or a precision/recall benchmark. Zero MATLAB findings does not establish that the sampled repositories are vulnerability-free. The `.m` ambiguity, eight-input selection gap, unsupported syntax, unadjudicated generic signals, and absent MATLAB runtime tests remain limitations.
