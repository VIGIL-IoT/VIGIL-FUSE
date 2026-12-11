# ANTLR RTL Parser Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an optional, bounded ANTLR SystemVerilog parser that yields parser-neutral FUSE RTL facts and improves syntax coverage without changing the existing scan default or finding semantics.

**Architecture:** The current parser remains the default. ANTLR is loaded only when selected, emits bounded tokens and unit spans through an adapter, and feeds a FUSE-owned RTL IR and the existing conservative evidence extractor. Parse coverage, file statuses, and graph relationships identify the actual backend and retain incomplete states for syntax errors and preprocessor constructs.

**Tech Stack:** Python 3.11+, ANTLR generator 4.13.2, optional `antlr4-python3-runtime==4.13.2`, pinned grammars-v4 SystemVerilog grammar, pytest, existing FUSE parse resilience and evidence graph.

**Spec:** User-provided ANTLR RTL backend campaign attachment; architecture decision in `docs/decisions/ADR-0011-antlr-systemverilog-backend.md`.

## Global Constraints

- Preserve existing native/Verible behavior as the default.
- Do not make Java or the ANTLR generator runtime dependencies.
- Use grammar repository commit `ed7602ed3793c0d64db51c3eec804d0803a0d87a` and ANTLR 4.13.2.
- Keep parser, file, token, unit, evidence, diagnostic, and wall-clock work bounded.
- Syntax observations do not change canonical finding identity, severity, applicability, or validation state.
- Do not preprocess includes/macros or execute target-controlled code.
- Generated parser code must be committed, reproducible, annotated, and freshness-checkable.
- Formal SMT/SPIN work begins only after the ANTLR phase is in a safe tested state.

## Review Focus

- A file with parser errors must retain partial coverage and never be reported as a clean parse.
- Macro/include files must remain partial because configuration and expansion are unknown.
- Missing or mismatched ANTLR runtime must not break ordinary scans or silently satisfy an explicit ANTLR request.
- Generated parser imports must work from an installed wheel on Windows without Java.
- Large or deeply nested files must stop at explicit resource limits and keep diagnostics bounded.

---

### Task 1: Pin grammar and reproducible generation

**Files:**
- Create: `grammars/antlr/systemverilog/SystemVerilogLexer.g4`
- Create: `grammars/antlr/systemverilog/SystemVerilogParser.g4`
- Create: `grammars/antlr/systemverilog/UPSTREAM.md`
- Create: `scripts/generate_antlr_parsers.py`
- Create: `tests/test_antlr_codegen.py`
- Create: `src/vigil_fuse/parsers/antlr/systemverilog/generated/SystemVerilogLexer.py`
- Create: `src/vigil_fuse/parsers/antlr/systemverilog/generated/SystemVerilogParser.py`
- Modify: `.gitignore`, `pyproject.toml`

**Interfaces:**
- `python scripts/generate_antlr_parsers.py` verifies or downloads the pinned official generator, checks its SHA-256 and version, generates Python 3 output deterministically, applies only documented package-import/header transformations, and writes generated files.
- `python scripts/generate_antlr_parsers.py --check` generates into a temporary directory and exits nonzero when committed output differs. It does not download the generator.

- [ ] Write tests for checksum/version rejection, generated output freshness, and check mode's no-write behavior.
- [ ] Run `python -m pytest tests/test_antlr_codegen.py -q`; confirm failures describe the absent tool.
- [ ] Implement the pinned grammar lock and generator script, keeping the JAR in an ignored cache.
- [ ] Generate only the used lexer/parser artifacts. Verify imports work as a package and add a generated header naming source, commit, generator, and command.
- [ ] Rerun `python -m pytest tests/test_antlr_codegen.py -q` and `python scripts/generate_antlr_parsers.py --check`.

### Task 2: Define FUSE-owned RTL IR

**Files:**
- Create: `src/vigil_fuse/rtl_ir.py`
- Test: `tests/test_rtl_ir.py`
- Modify: `src/vigil_fuse/rtl_analysis.py`, `src/vigil_fuse/model.py`

**Interfaces:**
- `RTLSourceLocation(path: str, line: int, column: int)` stores a root-relative location.
- `RTLToken(text: str, kind: str, location: RTLSourceLocation, conditional: bool = False)` is independent of ANTLR and Verible classes.
- `RTLUnitSyntax(kind: str, name: str, location: RTLSourceLocation, header: tuple[RTLToken, ...], body: tuple[RTLToken, ...])` is emitted by either parser adapter.
- `RTLUnitIR` stores normalized ports, signals, parameters, assignments and source references, processes, conditions, instances, cases/state candidates, and evidence. `to_report_dict()` is the only JSON-shaped boundary.

- [ ] Test deterministic serialization and bounded source-relative locations for representative modules and facts.
- [ ] Verify tests fail because the IR types do not exist.
- [ ] Implement the minimal typed IR and make existing native extraction emit equivalent IR.
- [ ] Verify existing RTL report output remains schema-valid and current findings are unchanged.

### Task 3: Add bounded ANTLR parsing and coverage

**Files:**
- Create: `src/vigil_fuse/parsers/__init__.py`
- Create: `src/vigil_fuse/parsers/antlr/__init__.py`
- Create: `src/vigil_fuse/parsers/antlr/systemverilog/__init__.py`
- Create: `src/vigil_fuse/parsers/antlr/systemverilog/adapter.py`
- Test: `tests/test_antlr_rtl_parser.py`
- Modify: `src/vigil_fuse/parse_resilience.py`, `src/vigil_fuse/schemas/fuse-report-1.19.schema.json`

**Interfaces:**
- `parse_systemverilog(source: str, path: str, *, deadline: float) -> ParseResult[RTLFileIR]` lazily loads ANTLR, enforces FUSE limits, captures at most eight sanitized diagnostics per file, and returns partial/full/unsupported/failed coverage.
- `inspect_antlr_runtime() -> dict[str, str]` reports runtime, generated parser, Java, and generator as independent stages; missing developer tooling does not block runtime availability.

- [ ] Test the acceptance module for ports, assignments, process kind, conditions, reset location, and evidence without vulnerability promotion.
- [ ] Test syntax errors, macros/includes, invalid tokens, oversized input, token cap, recursive nesting, missing runtime, and wrong runtime version.
- [ ] Run `python -m pytest tests/test_antlr_rtl_parser.py -q` and confirm behavior failures precede implementation.
- [ ] Implement lazy imports, an ANTLR-owned bounded error listener, token-channel handling for directives, parse-tree unit boundaries, and mapping into FUSE token/unit IR.
- [ ] Preserve partial coverage for all syntax errors, recovered regions, preprocessing directives, unsupported units, and resource limits.
- [ ] Rerun focused tests and verify no default scan imports ANTLR.

### Task 4: Extract facts and integrate reporting/graph

**Files:**
- Modify: `src/vigil_fuse/rtl_analysis.py`
- Modify: `src/vigil_fuse/evidence_graph.py`
- Modify: `src/vigil_fuse/schemas/fuse-report-1.19.schema.json`
- Test: `tests/test_rtl_analysis.py`, `tests/test_evidence_graph.py`

**Interfaces:**
- Both the existing backend and ANTLR path feed `RTLUnitIR` and then the same FUSE evidence/finding functions.
- Graph integration creates bounded `RTLModule` and declared `RTLSignal` nodes, source-file edges, and syntax-supported assignment edges with inferred assertions where appropriate.

- [ ] Test normalized signal/condition/assignment facts and source locations for secure and insecure synthetic modules.
- [ ] Test graph node/edge determinism and validate the graph against its existing schema.
- [ ] Verify the tests fail because new IR/report/graph facts are missing.
- [ ] Implement typed extraction, redacted expression rendering, and minimal graph relationships. Do not alter `FUSE-RTL-001` through `FUSE-RTL-004` semantics.
- [ ] Rerun RTL, schema, and graph tests.

### Task 5: Expose the optional backend and diagnostics

**Files:**
- Modify: `src/vigil_fuse/config.py`, `src/vigil_fuse/scanner.py`, `src/vigil_fuse/cli.py`, `pyproject.toml`
- Modify: `tests/test_scanner_config.py`, `tests/test_rtl_analysis.py`, `tests/test_setup_manager.py`

**Interfaces:**
- `scan(..., rtl_parser: Literal["native", "antlr", "auto"] = "native")` keeps native as the default.
- `[scan].rtl_parser` and `vigil-fuse scan --rtl-parser {native,antlr,auto}` follow existing config-overridden-by-CLI conventions.
- `antlr` is an optional dependency extra pinned to the generated parser's runtime version.
- `doctor` reports independent ANTLR runtime, generated parser, Java, and generator stages with Java/generator clearly marked developer-only.

- [ ] Test default, explicit ANTLR, auto availability selection, runtime absence, config parsing, CLI override, and invalid selection.
- [ ] Verify tests fail on missing config, CLI, and backend selection.
- [ ] Implement routing and `doctor` output without invoking Java or downloading during scans.
- [ ] Rerun CLI, scanner config, doctor, and default RTL tests.

### Task 6: Differential corpus, packaging, and docs

**Files:**
- Create: `scripts/compare_rtl_parsers.py`
- Create: `tests/fixtures/rtl/antlr/`
- Modify: `docs/rtl-security-analysis.md`, `docs/dependency-model.md`, `docs/architecture/polyglot-platform.md`, CI workflow if needed.
- Modify: `tests/test_rtl_analysis.py`, `tests/test_antlr_rtl_parser.py`

**Interfaces:**
- The comparison script accepts a pinned/local corpus path and emits deterministic JSON counts for attempted, full, partial, unsupported, and failed files, units, ports, signals, assignments, conditions, instances, parser errors, and elapsed time.
- Tests use synthetic fixtures by default. Real repository evaluation is an explicit bounded developer command.

- [ ] Add secure, insecure, macro, malformed, nested, large, interface, package, and instance fixtures.
- [ ] Test deterministic comparison output and bounded runtime on the fixture corpus.
- [ ] Build a wheel, install it into clean environments with and without the optional extra, verify native scan without the runtime, and verify ANTLR scan without Java.
- [ ] Run the pinned grammar example subset and a pinned bounded OpenTitan RTL subset. Record full/partial/failed counts and parser limitations.
- [ ] Document parser choices, exact provenance, regeneration, preprocessor boundary, hostile-input limits, package-size impact, and the security interpretation boundary.
- [ ] Run the repository's actual Ruff, Mypy, full pytest, documentation, generation-freshness, wheel, and clean-install checks. Record each observed result.

## Plan self-review

- Spec coverage is assigned across generator, IR, parser/coverage, evidence graph, CLI/config/doctor, synthetic and real corpus evaluation, packaging, docs, and final checks.
- The IR signatures are shared by the adapter and analysis path; parse outcomes use existing `ParseResult` and `ParseCoverage`.
- Review focus covers partial parse semantics, preprocessing, optional runtime compatibility, package imports, and resource bounds.
- The scope is split into six testable tasks; formal SMT/SPIN is deferred until this parser phase is in a safe tested state.
