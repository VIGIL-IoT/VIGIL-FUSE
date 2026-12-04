# MATLAB rule precision report

## Result

The active change improves uncertainty handling for `FUSE-MAT-001` and `FUSE-MAT-002`. Function and anonymous-function parameters, unresolved values, and sink-like member methods do not by themselves create findings. When those values reach a supported sink, affected coverage is partial. Statically named source and sink handles, plus zero-argument anonymous returns through direct local invocation or a statically known `feval`, are tracked. Caller-supplied callback parameters and unmodeled local or external helper returns remain contextual when they reach a supported sink. Direct calls through contextual callbacks with tainted or unresolved arguments also mark coverage partial, even when their return is unused. Tracked arguments retain source evidence, but callback identity is not inferred. Unrelated function handles do not downgrade coverage.

This is controlled behavior evidence, not a precision or recall estimate. The analyzer remains experimental and does not establish caller reachability, runtime execution, deployment, or exploitation.

## Controlled behavior

The machine-readable classifications are in [precision-matrix-v1.json](precision-matrix-v1.json). They cover modeled `input` and `getenv` flows, local assignments and aliases, concatenation, formatting and conversions, function and anonymous-function boundaries, static handles, unknown callback returns, member methods, constants, unrelated inputs, allowlist limits, malformed inputs, and unsupported return or control-flow propagation.

Nested function bodies are analyzed independently. A modeled input created and consumed inside one nested body is `SUPPORTED`. A tainted outer local captured by a nested body is not joined across scopes and remains `PARTIAL` with no finding. Anonymous functions retain their separate classifications: zero-argument local returns can be tracked, while caller-unknown parameters and unresolved dynamic dispatch remain partial.

Verification after the MATLAB flow fixes:

- Focused MATLAB rule and source-runner tests: 89 passed.
- Full repository suite: 1,116 passed, 14 skipped, 291 subtests passed.
- Branch coverage: 78%, above the unchanged 75% threshold.
- Ruff lint and formatting checks: passed; 297 files were already formatted.
- Strict mypy across `src` and the sample runner: passed for 154 source files.
- Documentation validation: 170 Markdown files passed.
- Focused parser-torture, ground-truth, privacy, and coverage tests: 34 passed across the focused runs.
- Security coverage benchmark: 76 cases, 58 passed, 17 abstentions, 1 explicitly unsupported, 0 failed, 0 false positives or false negatives, 0 not analyzed.
- Generated support matrix matched its registry-derived output.
- Windows wheel and sdist builds passed; Twine validation passed. Fresh base and `[matlab]` wheel installs passed `pip check`, CLI version/help smoke checks, and MATLAB parser import/parse smoke checks. The local artifacts retain the published `0.6.0` version metadata and were not published.
- FUSE self-scan: 899 files scanned, 13 findings, 0 high or critical findings, and discovery complete. Overall analysis coverage is incomplete because multiple hardware netlists were detected without an explicit selection and Verible was unavailable for full RTL analysis.

Unknown call returns become contextual at supported sinks. Only `sprintf`, `char`, and `string` are treated as value-preserving wrappers; boolean predicates are treated as clean only when they are not shadowed. The `validatestring` model only recognizes a constrained token pattern that excludes shell control syntax. It does not evaluate what an allowed command does. The `shutdown` and `reboot` fixture makes that limit explicit.

## Passive public-source sample

Five repositories were pinned to immutable commits from the existing parser-stress cohort and scanned twice with the MATLAB-only runner at commit `f35d96b05abd544df8686af21815697f0088b10b`. The runner reads tracked `.m` files with lexical sink candidates, limits file size, verifies clean checkouts, skips symlinks and unreadable inputs, disables Git fsmonitor for its subprocesses, and never executes repository source. Both passes matched with zero semantic mismatches and no unreadable or oversized files.

Only Chebfun had lexical candidates. MAT-001 had 20 candidate files, 15 full and 5 partial, with zero supported source-token candidates and zero findings per pass. Its 21 lexical `system(` matches were comments about equation systems. MAT-002 had 69 candidate files, 2 full and 67 partial, with 3 files containing lexical source tokens and zero findings per pass. Manual review of those three files found lexical comments or indexing, GUI or workspace context, and a caller-unknown function parameter. These remain unadjudicated, not confirmed safe or vulnerable.

Repository pins, repeat-run measurements, and candidate notes are in [source-corpus-v1.json](source-corpus-v1.json), [real-source-rescan-v8.json](real-source-rescan-v8.json), and [real-source-review-v4.json](real-source-review-v4.json). The sample is too small and unlabelled to support accuracy claims.

## Evidence limits and next work

- No accepted historical vulnerable/fixed MATLAB pair or adjudicated field label is available for an accuracy calculation.
- Interprocedural returns, nested-scope captured-value joins, branch and loop joins, general MATLAB string semantics, unresolved string-based dispatch, parameterized anonymous return specialization, and runtime handle behavior remain unsupported or unverified.
- The analyzer is not a MATLAB runtime and no MATLAB installation was used.
- A higher maturity claim requires representative adjudicated vulnerable and fixed examples, caller-context evidence, and independent review of field samples.

The official MathWorks references describe [`system`](https://www.mathworks.com/help/matlab/ref/system.html), [`validatestring`](https://www.mathworks.com/help/matlab/ref/validatestring.html), and [anonymous functions](https://www.mathworks.com/help/matlab/matlab_prog/anonymous-functions.html). The analyzer's documented behavior remains narrower than general MATLAB execution semantics.

## Privacy review

The branch-diff and untracked-file privacy audit checked 73 files for raw Windows/Linux profile paths, and also scanned decoded JSON values; it found zero matches. The repository-wide Git-object audit still finds 29 older path-bearing blobs outside protected `main`: 26 match the current machine profile, one matches another profile, and two use synthetic profiles. The current-profile blobs are reachable from existing 0.6.0 validation refs, including `origin/test/0.6-rc1-real-repository-campaign`; one synthetic blob is unreachable. These matches are in existing object history, not the staged precision files. I did not rewrite branch history or prune objects. The repository-wide history privacy gate remains open pending an authorized cleanup decision.

## Security review

The Codex Security diff scan of the pre-fix snapshot (scan `193ba2a3-5d25-4678-b4ef-66c56e06ad97`) reported one medium, high-confidence issue: anonymous-function return flow could be discarded, leaving an input-to-sink path at full coverage with no finding. Bounded zero-argument return propagation and MAT-001/MAT-002 regressions now cover direct and captured returns. A separate read-only source review found that an unknown helper could incorrectly inherit a passed `@system` handle identity; that path now remains partial and produces no finding. A later review found that caller-supplied callback parameters and unmodeled helper returns could become clean; those sink-reachable returns now remain contextual. Controls verify unrelated callbacks and known value-preserving wrappers retain their supported behavior.

The runner resolves and confines manifest checkouts, rejects symlinked MATLAB files, reads at most 2 MiB plus one byte, and disables `core.fsmonitor` for its Git subprocesses. A disposable local Git probe confirmed that checkout-configured fsmonitor can run during status; it was not applicable to the recorded attacker model because no untrusted path to local Git configuration was established. The runner integration test verifies fsmonitor is disabled. A fresh Codex Security diff review is tracked separately in the security workbench; the in-progress scan covers a superseded snapshot and is not used as final evidence. No repository-wide security baseline is claimed.

## Release recommendation

No 0.6.1 release is justified by this precision work. Keep MAT-001 and MAT-002 experimental, continue the 0.7 evidence program, and do not publish a new release from these results alone.
