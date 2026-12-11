# ADR-0011: Experimental ANTLR SystemVerilog Backend

## Status

Accepted for implementation on `codex/antlr-rtl-parser`. The backend remains experimental until differential and real-world evaluation justify a stronger status.

## Context

FUSE currently discovers `.v`, `.vh`, `.sv`, and `.svh` files in `rtl_analysis.py`. It prefers Verible token output when the executable is available outside the analyzer sandbox. Otherwise it uses a bounded FUSE tokenizer. Both paths feed the same FUSE structural extraction functions. The analyzer emits normal findings and per-file parse coverage. A parser failure is reported as incomplete coverage, not as a clean result.

The current extraction is useful for bounded security candidates, but it is not a complete language parser. FUSE needs a real grammar-backed syntax path that can be evaluated against the existing behavior without changing finding identity or making grammar coverage claims unsupported by evidence.

## Approaches considered

1. Replace the current parser with ANTLR. This would make the new grammar a runtime dependency and immediately change the default analysis behavior. Its preprocessing boundary and corpus coverage are not established.
2. Add ANTLR as an optional, parallel parser and normalize its output into a FUSE-owned RTL representation. This preserves the current default and enables per-file comparison. This is selected.
3. Keep Verible as the only optional parser. This retains the current token pipeline but does not evaluate the requested ANTLR grammar-backed capability.

The supplied campaign spec selects the parallel, optional design. The scan default stays on the current Verible plus FUSE structural path. `rtl_parser = "antlr"` selects the experimental parser explicitly. `rtl_parser = "auto"` selects ANTLR only when the generated parser and matching Python runtime are available; otherwise it uses the current path and reports the backend actually used. An explicit ANTLR request never silently becomes a successful native parse.

## Toolchain and grammar provenance

- ANTLR generator: official 4.13.2 release.
- Python runtime: `antlr4-python3-runtime==4.13.2` as an optional FUSE extra.
- The official ANTLR download page identifies 4.13.2 as the latest stable release, includes a Python 3 target, and describes the Java tool and target runtime as separate components.
- Generator artifact: `https://www.antlr.org/download/antlr-4.13.2-complete.jar`, SHA-256 `eae2dfa119a64327444672aff63e9ec35a20180dc5b8090b7a6ab85125df4d76`.
- Grammar source: `antlr/grammars-v4`, commit `ed7602ed3793c0d64db51c3eec804d0803a0d87a`, directory `verilog/systemverilog`.
- The pinned grammar README states IEEE 1800-2017. The lexer, parser, and pre-parser each contain an MIT license header. The grammar files have no changes after the repository's November 2023 grammar-format commit, so FUSE treats them as a pinned experimental dependency and maintains a synthetic plus real-corpus test set.
- The selected implementation generates and commits the lexer and parser. Java and the ANTLR generator are developer-only. Normal FUSE scans do not download tools or invoke Java.

## Architecture

```text
RTL source
  -> selected backend: current Verible/native path or ANTLR
  -> FUSE-owned tokens and unit/semantic IR
  -> existing bounded security evidence extraction
  -> existing findings, parse coverage, report, and evidence graph
```

ANTLR parse-tree classes stay inside the adapter. FUSE's internal representation carries source locations, modules and related units, ports/signals, parameters, assignments, procedural blocks, conditions, instances, case/state candidates, directives, and bounded diagnostics. Security rules consume FUSE-owned data, not ANTLR context objects.

## Coverage and security boundary

- Existing behavior remains the default and its findings, severity, applicability, fingerprints, and validation status remain stable.
- ANTLR syntax errors and recovery are represented as partial or unparseable parse coverage with bounded file-relative line/column diagnostics.
- File bytes, token count, unit count, evidence count, diagnostics, and the existing scan deadline remain bounded. Deep parser recursion is classified as incomplete input, not a clean result.
- The adapter does not execute preprocessors, include files, build scripts, or target code. `include`, macro, and conditional-compilation syntax remains inventoried and makes coverage partial because the selected configuration is unknown.
- Structural facts and relationships are observations. They do not confirm a vulnerability or prove elaborated, synthesized, programmed, reachable, or physically exposed logic.
- The evidence graph adds only bounded module/signal/assignment relationships justified by parsed syntax. It does not create one node per token or infer that an observed condition is a security guard without direct evidence.

## Acceptance evidence

The backend can be considered for broader use only after generated-source freshness checks, package installation with and without the optional extra, synthetic secure/insecure and malformed fixtures, native-versus-ANTLR comparisons, bounded pinned real RTL evaluation, and the repository quality suite. Performance and package-size impact are recorded. VHDL remains a separate feasibility decision; Device Tree and unrelated detectors are out of scope.

The pinned repository sample results and their limits are recorded in [RTL security analysis](../rtl-security-analysis.md#pinned-repository-sample). With an 8-second per-file limit, ANTLR achieved full coverage for 2/20 PicoRV32 files, 8/50 Ibex files, and 18/50 OpenTitan files; none of the selected PULP AXI files parsed fully. Every incomplete file remains partial, and the native tokenizer remains partial for all files. This evidence is insufficient to change the default, so the backend remains experimental.

A Windows clean-install smoke check used a wheel from this branch with and without the optional extra and removed Java from `PATH`. The no-extra environment completed native and `auto` scans, while an explicit ANTLR scan reported `unsupported` with `dependency-unavailable`. With `vigil-fuse[antlr]`, the same RTL fixture produced one full parse and no failed files without Java. The 996,220-byte wheel contains generated parser Python files and no generator JAR. The main baseline wheel at `a7630e3c71f5cd99d5b6d44b0310e360cf33a828` was 715,363 bytes, a 280,857-byte (39.3%) increase.
