# Parser resilience and partial analysis

FUSE separates a target syntax problem from an analyzer defect. A malformed file is an input-level result: the affected analyzer records incomplete coverage and continues with other selected files. An unexpected parser-adapter or rule exception remains `failed`. Syntax errors are coverage diagnostics, not security findings.

The common file result in `parse_resilience.py` supports `full`, `partial`, `unparseable`, `unsupported`, and `failed`. A `partial` result can carry a useful in-memory value for analysis of recovered regions. A parser adapter must explicitly return that result; reports serialize only state and bounded diagnostics, never the value, source text, or parser tree. The current strict Python adapter returns `full` or `unparseable`; it does not claim recovery.

```mermaid
flowchart LR
    A[Selected file] --> B{Analyzer parser}
    B -->|usable structure| C[Analyze supported regions]
    B -->|input parse issue| D[Record file state and diagnostic]
    C --> E[Aggregate per analyzer]
    D --> E
    E -->|all selected inputs complete| F[Completed]
    E -->|some incomplete or unprocessed| G[Partial]
    E -->|unexpected FUSE defect| H[Failed]
```

## Coverage semantics

Schema 1.16 adds optional `coverage.analyzers[].parse_coverage`. The counts partition `selected_files` into fully parsed, partially parsed, unparseable, unsupported, failed, and not processed inputs. A selected analyzer with incomplete parser coverage is reported `partial`; an unexpected internal error remains `failed`. `not_processed_files` covers selected parser inputs that did not produce an outcome, including timeouts or a rule disabled after an earlier internal error.

Each analyzer retains at most 20 sorted diagnostics, and each file-level result at most 8. Paths are scan-root-relative and sanitized; absolute drive paths are reduced to a placeholder and basename. Diagnostics contain a bounded parser name, state, reason category, error count, and optional location/recovery count. No arbitrary exception message or target source content is included. Text, JSON, SARIF, provenance, and GUI coverage views expose the aggregate. Parse coverage is kept outside the provenance configuration hash because it describes scan results, not configuration.

Schema 1.18 and earlier remain available. Baseline, reasoning, GUI, and applicability readers accept the canonical 1.19 lineage while continuing to reject the ambiguous noncanonical 1.14 lineage. Earlier schemas remain unchanged.

## Current parser boundaries

| Input and analyzer | Parsing behavior | Malformed or unsupported input | Shared parse coverage |
| --- | --- | --- | --- |
| Python AST rules `FUSE-SW001`, `FUSE-SW003`, `FUSE-SW004`, `FUSE-SW005`, and Python supplement to `FUSE003` | Strict `ast.parse`; isolated per-rule processing | A rejected file is unparseable for that rule; other files continue. AST findings are not inferred from rejected Python. | Yes, per rule. |
| ESP-IDF `dependencies.lock` | Bounded PyYAML safe parse, duplicate keys and aliases rejected | Target parse errors produce partial analyzer status and an unparseable diagnostic. A parser defect remains failed. Missing PyYAML is unavailable. | Yes. |
| Verilog/SystemVerilog RTL | Verible syntax tokens when available; otherwise FUSE's bounded structural parser. Token, file, time, and unit limits remain active. | Syntax errors, fallback parsing, unsupported constructs, and limits preserve partial status. Reliable structural evidence may still be retained. | Yes, per RTL analyzer, alongside per-file `rtl_analysis.files[].parse_status`. |
| Explicit KiCad XML netlist | Expat safety preflight followed by ElementTree | Malformed XML, rejected DTD/entity declarations, resource limits, or unsupported roots make the selected analysis partial; parser errors are not vulnerability findings. | Yes, for selected files. |
| Optional C/C++ Clang semantic observations | Separate LibTooling process and validated evidence contract | Existing analyzer status and evidence validation remain authoritative; this adapter does not yet populate the shared per-file parse counts. | No. |
| Dockerfile checks | Bounded line-oriented `FROM` instruction check | This is not a full Dockerfile grammar or semantic analyzer. | No parser is claimed. |
| GitHub Actions checks | Bounded line-oriented recognition of selected workflow patterns; no general YAML parse | Recognized forms are checked without claiming general YAML validity or workflow semantics. File and finding limits are reported by the existing inventory. | No parser is claimed. |
| Other JSON, TOML, XML, and YAML metadata | Existing format-specific bounded parsers and inventory contracts | Each caller handles invalid data within its own metadata scope; not every metadata parser is a security analyzer. | Not yet generalized. |

This matrix describes the implementation, not a claim that every language or configuration format has a semantic parser. In particular, a `completed` Dockerfile or workflow line check means its documented patterns were checked; it does not mean the file was validated against the complete format grammar.

## Independent checks and recovery

Strict Python AST rules do not guess at syntax after a parse failure. The `FUSE003` Python TLS rule separately applies its existing line-based bypass check when its AST filter cannot parse the file. Other existing generic rules continue under their own file-type and marker scopes. Parser failures do not disable unrelated rules.

The common result allows a future recovery parser to return reliable syntax with `partial` state and diagnostics. RTL also retains bounded structural observations when its fallback or a syntax-error result allows that evidence. No current Python AST rule claims recovered-region analysis. Generic text matching is not used to fabricate semantic AST findings.

## Resource limits and claim boundaries

The scanner bounds source files (2 MiB by default, configurable up to 100 MiB), total source bytes, scan time, and isolated native-rule time (2 seconds per rule and input by default). The Python adapter caps walked ASTs at 200,000 nodes and treats larger trees as resource-limited, unparseable for the semantic rule. The ESP-IDF lock parser caps input at 4 MiB, YAML events at 200,000, and nesting at 100. RTL applies its existing per-file, token, file-count, unit-count, and scan-deadline limits. KiCad XML has a 10 MiB cap and bounded Expat element/depth/text checks.

Compilation database metadata is inert JSON, capped at 20 MiB, 100,000 entries, 2,000,000 structural tokens, and nesting depth 128. Command, argument, path, and emitted source-list sizes are separately bounded. Paths are normalized lexically without opening listed sources or resolving symlinks. Foreign and drive-relative paths are rejected; case-only project-root aliases leave membership incomplete while filesystem case behavior is unknown.

No target source, build script, workflow, test, package-manager hook, or shell command is executed by these parser paths. A syntax error is not itself a security vulnerability. A finding-free scan over partially parsed or unprocessed inputs is not equivalent to complete security analysis. Findings remain static evidence and do not establish build inclusion, execution, reachability, or exploitability.
