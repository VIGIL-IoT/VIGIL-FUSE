# Security coverage and gap evaluation

FUSE's coverage registry records what evidence its analyzers can produce and where analysis remains partial or unavailable. It is engineering telemetry, not a claim of complete detection or measured field accuracy.

## Machine-readable inputs

- [`registry.json`](../benchmarks/security-coverage/registry.json) tracks vulnerability classes, CWE mappings where useful, analyzer and rule versions, supported languages, required evidence, fixture links, known limitations, and detector maturity.
- [`cases.json`](../benchmarks/security-coverage/cases.json) records expected signals, applicability, vulnerability interpretation, evidence, build/test context, ground-truth provenance, confidence, and split.
- [`false-positives.json`](../benchmarks/security-coverage/false-positives.json) preserves cases where a real deterministic signal does not establish a vulnerability interpretation. The synthetic host-test credential case keeps the FUSE001 signal while using build and production-reference evidence to review its context.
- [`false-negatives.json`](../benchmarks/security-coverage/false-negatives.json) records known misses, the missing evidence, needed analysis method, and whether static analysis can address the gap. C SQL flow is listed as unsupported while the partial Python rule has narrower coverage.

Generated outputs are the [coverage matrix](vulnerability-coverage-matrix.md), [evaluation dashboard](security-coverage-dashboard.md), and [machine-readable evaluation](../reports/security-coverage/current.json). The matrix comes from the registry. The dashboard and JSON report come from the controlled fixture cases.

## Run the deterministic evaluation

```powershell
python scripts/evaluate_security_coverage.py
python scripts/evaluate_security_coverage.py --write
python scripts/evaluate_security_coverage.py --check
```

Normal tests use only the small checked-in fixtures. The evaluator does not fetch benchmark corpora, scan arbitrary repositories, call external analyzers, or run a reasoning model. Public suites and repository cohorts require explicit acquisition and pinned revisions. FUSE already has a [pinned repository cohort runner](../scripts/benchmark_repository_cohort.py) and a separate [repository scan snapshot comparator](../scripts/compare_repository_scan_snapshots.py); their scan provenance and analyzer coverage states remain intact.

Each case names a required method and context. The evaluator only runs the native deterministic rules listed for that coverage class. A language outside the class's supported-language list is `unsupported`; a required external or runtime analyzer that was not run is `not_analyzed`. Neither is reported as a clean result. Expected `unknown` remains an abstention. A supported positive case that fails is recorded as a false negative; an unexpected finding on a negative control is a false positive.

The current new Python SQL rule, FUSE-SW005, follows selected request/input sources through local assignments and dynamic query text into `execute` and `executemany` sinks. It does not resolve sanitizers, aliases, interprocedural flow, database semantics, or languages other than Python. It is marked `PARTIAL`, and the C source-to-sink case remains explicitly unsupported. Other rule and analyzer status is listed in the generated matrix.

Detector maturity uses levels 0 through 5 for no support, syntactic signal, context-aware signal, semantic evidence, build/reachability correlation, and validation across an independent corpus. A level is a description of evidence and validation depth, not a probability or accuracy guarantee.

## Human adjudication to regression data

Use a completed human record with schema `security_adjudication_v1`. The case object uses the benchmark case format, and the adjudication includes reviewer, timestamp, rationale, supporting evidence, disposition, and ground-truth confidence. Convert it to a reviewable draft:

```powershell
python scripts/evaluate_security_coverage.py --adjudication adjudication.json --adjudication-output regression-draft.json
```

The draft contains a normalized regression case plus the coverage-registry fields that need updating. Review it, add the case and registry references deliberately, then regenerate with `--write`. This workflow does not edit production rules. AI review output alone cannot create an adjudication or change detector behavior.

## External analyzers and evidence graphs

Optional analyzer integrations keep their tool identity, version, raw rule identity, status, evidence source, and limitations in the canonical report. Missing, failed, partial, or unrun tools do not become clean results. The existing evidence graph and attack-path code remains the source of graph relationships; the optional reasoning review can request a bounded neighborhood from a canonical graph without giving the model filesystem or shell access.
