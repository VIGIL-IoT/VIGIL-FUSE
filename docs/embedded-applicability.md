# Embedded applicability

**Status:** experimental and partial. It is present in current source and was not part of published 0.4.0.

## Initial repository audit

The audit found these existing extension points on `main` at `2e9453a`:

| Capability | Status | Current boundary |
| --- | --- | --- |
| SBOM and advisory findings | IMPLEMENTED | Optional Syft and OSV-Scanner adapters report package identities and advisory matches. |
| Build and configuration context | PARTIALLY IMPLEMENTED | ESP-IDF, Zephyr, PlatformIO, and compilation database metadata are inspected without running build commands. This does not prove what was compiled. |
| Hardware and firmware evidence | PARTIALLY IMPLEMENTED | BOM, selected netlist, firmware candidates, and optional binary analysis provide bounded observations, not physical exposure or runtime proof. |
| CycloneDX VEX review import | IMPLEMENTED | Review metadata is attached only to exact product, advisory, and component matches. Signatures are not verified. |
| Cross-layer applicability assessment | PROPOSED | Findings remain independent of configured target, artifact, reachability, and physical exposure. |
| Evidence bundles, security delta, trust continuity, and physical reachability | PROPOSED | These tracks are not implemented in the inspected `main` commit. |

The implementation below composes current report evidence without changing `scan`, its report schema, or finding severity. It does not add a generic graph database or infer missing evidence.

## Analyze an existing scan

For an ESP-IDF project, write a FUSE JSON report with the build directory selected and dependency analysis enabled:

```sh
vigil-fuse scan . --profile esp-idf --build-dir build --vulnerabilities --output-dir .fuse-results
vigil-fuse applicability analyze --report .fuse-results/findings.json --output .fuse-results/applicability.json
```

For other projects, use the matching scan profile and selected metadata options.

The analyzer reads a bounded FUSE JSON report and emits stable JSON, including source discovery completeness and dependency-analyzer status. It does not rerun a scan or invoke external tools. Without `--output`, JSON is written to stdout.

Each dependency finding has separate states for dependency presence, upstream version match, ESP-IDF component resolution against the configured target, build inclusion, feature and device enablement, binary presence, runtime reachability, and physical exposure. The first three can contain evidence when the input report supports them. The later states remain `UNKNOWN` until directly linked evidence exists.

For a native source finding, applicability 1.1 also compares its safe target-relative source path with the selected compilation database's bounded translation-unit list:

| State | Meaning |
| --- | --- |
| `CONFIRMED_INCLUDED` | A complete selected database records at least one compile recipe for the exact source path. The database may aggregate configurations and does not identify a selected target configuration, prove that the command ran, or prove that an object was linked. |
| `NOT_OBSERVED_IN_COMPILE_DATABASE` | The path is absent from a complete, nonempty, in-target translation-unit list in the selected database. The result is scoped to that database and does not exclude other databases, configurations, targets, or generated sources. |
| `UNKNOWN` | The database is absent, invalid or incomplete; the path is unsafe or ambiguous; the finding refers to a header that is not itself a translation unit; or a case-only or possible Windows short-name alias prevents a reliable path match. |
| `LIKELY_INCLUDED` | Reserved for a future evidence source with defined semantics. |

Source paths are resolved lexically and compared with exact path components. If a compilation database path matches the project root only after case folding, the database is marked partial and source membership remains incomplete because filesystem case behavior is unknown. Possible Windows short-name aliases are checked within a 10,000-comparison budget per report; when the budget is exhausted, unresolved source paths remain `UNKNOWN`. Reports do not carry path-flavor metadata, so a path beginning with a backslash is rejected as ambiguous even though it can be a valid POSIX filename. Internal backslashes remain literal path characters.

The applicability artifact keeps these observations in `source_build_assessments`. Each record includes `configuration_selection`: `ambiguous` when PlatformIO has multiple plausible environments and `unresolved` otherwise. A compile database is not joined to a PlatformIO environment, so neither value identifies which target configuration produced a row. Incomplete databases yield `UNKNOWN`, even when a matching row is present. These observations do not modify finding applicability, severity, dependency assessments, or policy results. A dependency finding still has `BUILD_INCLUDED=UNKNOWN`: a lock resolution or a compile database source list is not a component-to-source mapping. Compilation databases can be stale, and FUSE does not execute their commands.

PlatformIO environments remain individually listed. When multiple environments exist without a declared default or explicit `--platformio-env` selection, FUSE reports `selection_source: "ambiguous"` and selects none. Source filters are not evaluated.

`COMPONENT_RESOLVED_FOR_CONFIGURED_TARGET` requires an exact ESP-IDF component name and version match and a lock target that matches the generated configuration target. This is lock resolution only. It does not establish compiled, released, or deployed contents. A same-name version disagreement remains `CONTRADICTORY`.

The overall assessment remains `UNDER_INVESTIGATION` for an OSV advisory match unless an exact imported VEX review records `exploitable` or `not_affected`. `NOT_AFFECTED` requires a supported VEX justification. These are imported reviewer assertions, not conclusions independently verified by FUSE. An unsupported advisory provider yields `UNKNOWN` unless an exact VEX review supplies a state.

## Evidence contract, version 1.0

An evidence claim preserves one observation without promoting it into later product states:

| Field | Meaning |
| --- | --- |
| `claim_id` | Stable SHA-256 identity for this claim in the source report. |
| `subject` | Component PURL, or the component name and version when no PURL exists. |
| `predicate`, `value` | One claim and its explicit state. |
| `source`, `source_version` | FUSE finding, analyzer, lock file, or VEX review that supplied it. |
| `artifact_digest`, `location` | Digest and report-relative evidence reference. Local source paths are omitted. |
| `target_identity` | Available framework, target, board, and version metadata. |
| `extraction_method`, `confidence`, `coverage`, `observation_context` | How the claim was obtained and its evidence boundary. |
| `limitations` | What the observation does not establish. |
| `justification`, `detail` | Optional VEX reviewer explanation. |

Claims retain independent provenance. The current output uses `STATIC` for scan metadata and `REVIEWED` for imported VEX. It omits timestamps so identical input bytes produce identical output. Missing evidence is `UNKNOWN`; conflicting lock evidence remains visible. No claim is inferred from a preceding layer.

The current output is defined by [applicability-1.1.schema.json](../src/vigil_fuse/schemas/applicability-1.1.schema.json). The earlier [applicability-1.0.schema.json](../src/vigil_fuse/schemas/applicability-1.0.schema.json) remains available for existing artifacts.

## Known limits

- Current input is an existing FUSE scan report. A clean scan with no dependency finding produces no applicability record for that package.
- The dependency-to-compiled-object relation is not available in current report metadata. Source translation-unit membership does not map a component to compiled code.
- One compilation database is selected or conventionally discovered per scan. Nested build directories are not searched for additional databases, and a database may contain multiple unlabeled configurations.
- There is no advisory-to-feature, peripheral, binary, runtime, or physical-exposure mapping.
- The engine does not export VEX, resolve arbitrary dependency ecosystems against target locks, or claim `AFFECTED` or `NOT_AFFECTED` from static and lock metadata alone.
- Imported VEX is not authenticated. Review authority, provenance freshness, and correctness remain unverified.

The next useful increment is a precise component-to-source or build-system mapping with fixtures that distinguish package resolution from compiled objects. Dynamic, lab, and field observations need separate explicit providers and must remain separate evidence contexts.
