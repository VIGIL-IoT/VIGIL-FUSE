# MATLAB rule precision report

## Result

The active change improves uncertainty handling for `FUSE-MAT-001` and `FUSE-MAT-002`. Function and anonymous-function parameters, unresolved values, and sink-like member methods do not by themselves create findings. When those values reach a supported sink, affected coverage is partial. Statically named source and sink handles, plus zero-argument anonymous returns through direct local invocation or a statically known `feval`, are tracked. Caller-supplied callback parameters and unmodeled local or external helper returns remain contextual when they reach a supported sink. Tracked arguments retain source evidence, but callback identity is not inferred. Unrelated function handles do not downgrade coverage.

This is controlled behavior evidence, not a precision or recall estimate. The analyzer remains experimental and does not establish caller reachability, runtime execution, deployment, or exploitation.

## Controlled behavior

The machine-readable classifications are in [precision-matrix-v1.json](precision-matrix-v1.json). They cover modeled `input` and `getenv` flows, local assignments and aliases, concatenation, formatting and conversions, function and anonymous-function boundaries, static handles, unknown callback returns, member methods, constants, unrelated inputs, allowlist limits, malformed inputs, and unsupported return or control-flow propagation.

Focused verification at this checkpoint:

- Focused MATLAB rule and source-runner tests: 84 passed.
- Ruff lint and formatting checks: passed.
- Strict mypy across `src` and the sample runner: passed for 134 source files.
- Security coverage benchmark: 71 cases, 58 passed, 12 abstentions, 1 explicitly unsupported, 0 failed, 0 false positives or false negatives, 0 not analyzed.

Unknown call returns become contextual at supported sinks. Only `sprintf`, `char`, and `string` are treated as value-preserving wrappers; boolean predicates are treated as clean only when they are not shadowed. The `validatestring` model only recognizes a constrained token pattern that excludes shell control syntax. It does not evaluate what an allowed command does. The `shutdown` and `reboot` fixture makes that limit explicit.

## Passive public-source sample

Five repositories were pinned to immutable commits from the existing parser-stress cohort and scanned twice with the MATLAB-only runner after the callback and unknown-return changes. The runner reads tracked `.m` files with lexical sink candidates, limits file size, verifies clean checkouts, skips symlinks and unreadable inputs, disables Git fsmonitor for its subprocesses, and never executes repository source. Both passes matched with zero semantic mismatches and no unreadable or oversized files.

Only Chebfun had lexical candidates. MAT-001 had 20 candidate files, 19 full and 1 partial, with zero supported source-token candidates and zero findings per pass. Its 21 lexical `system(` matches were comments about equation systems. MAT-002 had 69 candidate files, 3 full and 66 partial, with 3 files containing lexical source tokens and zero findings per pass. Manual review of those three files found lexical comments or indexing, GUI or workspace context, and a caller-unknown function parameter. These remain unadjudicated, not confirmed safe or vulnerable.

Repository pins, repeat-run measurements, and candidate notes are in [source-corpus-v1.json](source-corpus-v1.json), [real-source-rescan-v5.json](real-source-rescan-v5.json), and [real-source-review-v3.json](real-source-review-v3.json). The sample is too small and unlabelled to support accuracy claims.

## Evidence limits and next work

- No accepted historical vulnerable/fixed MATLAB pair or adjudicated field label is available for an accuracy calculation.
- Interprocedural returns, branch and loop joins, general MATLAB string semantics, unresolved string-based dispatch, parameterized anonymous return specialization, and runtime handle behavior remain unsupported or unverified.
- The analyzer is not a MATLAB runtime and no MATLAB installation was used.
- A higher maturity claim requires representative adjudicated vulnerable and fixed examples, caller-context evidence, and independent review of field samples.

The official MathWorks references describe [`system`](https://www.mathworks.com/help/matlab/ref/system.html), [`validatestring`](https://www.mathworks.com/help/matlab/ref/validatestring.html), and [anonymous functions](https://www.mathworks.com/help/matlab/matlab_prog/anonymous-functions.html). The analyzer's documented behavior remains narrower than general MATLAB execution semantics.

## Privacy review

The staged MATLAB precision files passed the current-file path audit, and all 13 changed JSON/SARIF/CFF files passed decoded-value checks. The repository-wide Git-object audit still finds 29 older path-bearing blobs outside protected `main`: 26 match the current machine profile, one matches another profile, and two use synthetic profiles. The current-profile blobs are reachable from existing 0.6.0 validation refs, including `origin/test/0.6-rc1-real-repository-campaign`; one synthetic blob is unreachable. These matches are in existing object history, not the staged precision files. I did not rewrite branch history or prune objects. The repository-wide history privacy gate remains open pending an authorized cleanup decision.

## Security review

The Codex Security diff scan of the pre-fix snapshot (scan `193ba2a3-5d25-4678-b4ef-66c56e06ad97`) reported one medium, high-confidence issue: anonymous-function return flow could be discarded, leaving an input-to-sink path at full coverage with no finding. Bounded zero-argument return propagation and MAT-001/MAT-002 regressions now cover direct and captured returns. A separate read-only source review found that an unknown helper could incorrectly inherit a passed `@system` handle identity; that path now remains partial and produces no finding. A later review found that caller-supplied callback parameters and unmodeled helper returns could become clean; those sink-reachable returns now remain contextual. Controls verify unrelated callbacks and known value-preserving wrappers retain their supported behavior.

The runner resolves and confines manifest checkouts, rejects symlinked MATLAB files, reads at most 2 MiB plus one byte, and disables `core.fsmonitor` for its Git subprocesses. A disposable local Git probe confirmed that checkout-configured fsmonitor can run during status; it was not applicable to the recorded attacker model because no untrusted path to local Git configuration was established. The runner integration test verifies fsmonitor is disabled. A fresh Codex Security diff review is tracked separately in the security workbench; the in-progress scan covers a superseded snapshot and is not used as final evidence. No repository-wide security baseline is claimed.

## Release recommendation

No 0.6.1 release is justified by this precision work. Keep MAT-001 and MAT-002 experimental, continue the 0.7 evidence program, and do not publish a new release from these results alone.
