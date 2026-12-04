# MATLAB security analysis

FUSE performs source-only, syntax-aware analysis of selected MATLAB `.m` files. It does not launch MATLAB, execute target code, build MEX, run Simulink, or claim whole-program coverage. The current rules are experimental and deliberately limited to two local data-flow patterns.

## Parser and dependency decision

From the repository checkout, install FUSE with `python -m pip install ".[matlab]"` to enable MATLAB parsing. This development feature is not included in the immutable published PyPI `0.6.0` package. FUSE uses [`tree-sitter-matlab`](https://pypi.org/project/tree-sitter-matlab/) 1.3.4 with the Python [`tree-sitter`](https://pypi.org/project/tree-sitter/) runtime. The grammar package is MIT licensed, supports Python 3.10 or newer, and the 1.3.4 release has PyPI provenance for its published files. PyPI lists Windows x86-64 and ARM64, Linux glibc x86-64 and ARM64, Linux musl x86-64 and ARM64, and macOS ARM64 wheels for the grammar. No macOS x86-64 grammar wheel is listed, so that platform may build from the source distribution and needs a working native compiler. FUSE itself requires Python 3.11 or newer.

The grammar emits Tree-sitter language ABI 15. Its published `core` extra requests Tree-sitter 0.24, which failed the ABI compatibility check during evaluation. FUSE declares the compatible direct runtime bounds `tree-sitter>=0.25,<0.28` and `tree-sitter-matlab>=1.3.4,<1.4` in its optional `matlab` extra, and does not install the grammar's `core` extra. Campaign validation exercises both Tree-sitter 0.25 and 0.27. The parser repository documents a grammar ambiguity: `A(1)` may be a function call or matrix indexing, and the grammar represents both with the same node type. It also documents a parse conflict for element-wise operators without whitespace, such as `1./a`. Findings therefore describe static flow evidence, not confirmed call semantics.

At dependency review on 2026-12-01, PyPI listed 1.3.4 as the latest grammar release and one package maintainer. This is a community parser dependency with a single-release maintainer listed by PyPI, so upgrades should recheck release provenance, grammar behavior, and platform artifacts.

The parser libraries are supplied by the optional `matlab` extra, keeping the base installation dependency-free. Without this extra, MATLAB semantic rules report `unsupported` with a `dependency-unavailable` diagnostic, while other applicable rules continue. MATLAB and MathWorks components are not package dependencies.

## MATLAB and Objective-C classification

FUSE only considers `.m` files for these rules. It looks for bounded MATLAB signals such as MATLAB keywords, standalone `end`, MATLAB command syntax, selected MATLAB-specific calls, package/class directory conventions, and `startup.m`. Obvious Objective-C declarations (`@interface`, `@implementation`, or `@protocol`) and Foundation, UIKit, AppKit, Cocoa, or Objective-C imports followed by `@end` are unsupported. GNU Octave-only block endings and `%!` test directives are also unsupported.

These markers do not make language identification complete. A small `.m` file without a strong signal remains unsupported and appears as MATLAB / Objective-C ambiguous in project inventory. The scanner does not classify a whole repository as MATLAB because it contains one `.m` file. MATLAB-compatible syntax shared with Octave can still be parsed, but FUSE does not claim GNU Octave support.

## Rules and flow model

| Rule | Supported sources | Sinks | Status |
| --- | --- | --- | --- |
| `FUSE-MAT-001` | `input(...)`, `getenv(...)` | `system(...)`, `unix(...)`, `dos(...)` | Experimental, partial |
| `FUSE-MAT-002` | `input(...)`, `getenv(...)` | expression argument to `eval(...)` or `evalin(...)` | Experimental, partial |

The flow is intraprocedural. It tracks local assignments and aliases, string `+` concatenation, and values returned by wrappers such as `sprintf`, `char`, and `string`. Function and anonymous-function parameters have unknown caller trust. If a parameter reaches a supported sink, the analyzer emits no finding and marks the file partial; it does not treat that path as clean or assume it is attacker-controlled. An unresolved value at a sink also marks coverage partial. Calls and captured values across nested function boundaries are not joined; unresolved captured values that reach a supported sink mark coverage partial. Captured local values in anonymous functions retain their tracked flow. Statically named handles to modeled sources and sinks are tracked when invoked locally. Zero-argument anonymous-function return values are tracked through direct local invocation or `feval` with a statically known handle. Parameterized anonymous returns are not specialized with call arguments and remain contextual. Known value-preserving wrappers (`sprintf`, `char`, and `string`) preserve tracked input. Other unmodeled call returns, including caller-supplied callable parameters and local or external helper calls, remain contextual when they reach a supported sink. Direct calls through a caller-supplied contextual callback with tainted or unresolved arguments also mark coverage partial, even when the callback return is unused. Tracked arguments retain source evidence, and no passed function handle identity is inferred. Known boolean predicates drop taint only when they are not shadowed. `validatestring(value, {literal choices})` suppresses MAT-001 only when all choices match a constrained command-token pattern. This excludes shell control syntax from the validated value; it does not assess whether an allowed command is operationally safe, and it is not a general sanitizer model.

The rules do not analyze interprocedural calls, string-based or otherwise unresolved dispatch through `str2func` or `feval`, control-flow joins, loops, command-form source/sink semantics, or general MATLAB string semantics. Direct calls through statically named handles and zero-argument anonymous handles are bounded local cases; they do not imply general dynamic-dispatch support. Named handles shadowed by a parameter or project function, direct calls through contextual callback parameters with tainted or unresolved inputs, returns from project functions that shadow modeled sink names, and values returned by unmodeled calls remain partial. Member methods named `system`, `unix`, `dos`, `eval`, or `evalin` are not treated as the corresponding built-in sinks; tracked values reaching such a method mark coverage partial without a finding. Parameter-to-sink flow and other unsupported constructs also mark the affected file partial; uncertain flow is not promoted to a finding. If an error interrupts the file, flow state is reset at that boundary. Recoverable security-relevant statements before an error can still produce a finding while file coverage remains partial.

MATLAB discovery does not disable existing generic rules. The controlled `.m` fixture verifies that credential-shaped assignments, a private-key marker, and an insecure HTTP endpoint can still be reported by their existing rules. These remain generic findings and are not duplicated as MATLAB-specific IDs.

Findings use high rule severity, medium confidence, unknown applicability, and static validation status. Evidence names the source, local propagation trace, and sink. A finding does not prove that an input is attacker-controlled, that the file is included in a build, or that a call is executed or reachable.

## Resource and parser boundaries

Files over 2 MiB and trees over 200,000 nodes are unsupported for MATLAB analysis. The flow evaluator stops at expression depth 128 and marks coverage partial. Invalid source encoding, Objective-C, Octave-only syntax, low-confidence `.m` classification, malformed syntax, and unexpected parser failures retain distinct coverage outcomes. Unexpected FUSE or parser-adapter exceptions remain failures.

The selected Tree-sitter grammar is community maintained. Its MIT license and release provenance were checked, along with the Python and platform artifact metadata, but this review is not a security audit of the grammar. Grammar errors and parser limits remain possible. FUSE bounds source size, node traversal, diagnostics, flow depth, and rule execution time, and records parser state in scan coverage.

## MATLAB Code Analyzer

MathWorks currently recommends [`codeIssues`](https://www.mathworks.com/help/matlab/ref/codeissues.html), introduced in R2022b, over [`checkcode`](https://www.mathworks.com/help/matlab/ref/checkcode.html) for collecting Code Analyzer issues. These diagnostics cover coding problems and improvement suggestions, not the core security rules described here. FUSE does not require MATLAB, the MATLAB Engine, a license, or a MathWorks account. A native Code Analyzer adapter is deferred; if added later, it must be opt-in and its output must remain separate from canonical security findings.

## Validation evidence

Controlled fixtures test positive and negative command/evaluation flows, aliases, concatenation, string conversions, formatting, caller-unknown and unresolved values, literal token allowlists, unrelated inputs, shadowed names, command syntax, unsupported control flow, malformed recovery, nested functions and classes, multiline expressions, large matrices, Objective-C ambiguity, Octave boundaries, invalid encodings, resource limits, stable finding fingerprints, and JSON coverage. Those fixtures demonstrate behavior only; they are not labeled field precision or recall. Earlier passive scans are recorded under `reports/evaluation-program/matlab-security/`; the MATLAB precision subset and manual candidate review are recorded under `reports/evaluation-program/0.7-matlab-rule-precision/`.

See the [support matrix](vulnerability-coverage-matrix.md), [security coverage dashboard](security-coverage-dashboard.md), and [parser resilience contract](parser-resilience.md) for the current capability summary.
