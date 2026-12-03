# ADR-0007: Declarative rule packs and evidence facts

## Status

Accepted for the 0.7 development campaign.

## Context

FUSE native rules are trusted Python callables registered in `rules.registry`. The isolated worker accepts only IDs from that registry. This keeps ordinary scans deterministic, but adding simple ecosystem checks currently requires an engine change. FUSE report schema 1.16 is closed to unknown fields. Its existing top-level `provenance` describes build attestations, so it cannot safely carry rule-pack provenance.

ESP-IDF source configuration is evidence of build intent. It does not prove eFuse state, the configuration used for a release build, the deployed image, or runtime exposure. Existing native rules FUSE006 and FUSE007 already cover boot image validation settings and must not be duplicated.

## Decisions

1. **Use TOML for rule-pack schema 1.0.** Python 3.11 and later provide the parse-only `tomllib` module. JSON is not needed for the first format, and YAML would add a parser dependency. The parsed document is still validated with a strict, versioned schema. Unsupported schema versions, unknown keys, invalid types, invalid IDs, duplicate IDs, and invalid references are rejected.
2. **Keep packs as data.** A pack cannot name Python callables, shell commands, scripts, regular expressions, or filesystem paths to read. V1 fact extractors inspect explicit Kconfig key/value records from FUSE-selected files. File selectors use bounded, relative path globs and are matched against normalized report paths; they never open files.
3. **Make facts separate from findings.** A fact is a bounded observation with a stable ID, typed fact name, three-valued state, source path and line, analyzer, and pack/rule provenance. An absent fact is UNKNOWN. A fact becomes FALSE only when the selected input explicitly records a negative setting; ambiguous or unsupported input produces an explicit UNKNOWN fact. Facts are sorted deterministically and contain no raw configuration value.
4. **Use a small three-valued composite language.** V1 supports nested `all_of`, `any_of`, `none_of`, `not`, and `count_at_least` with maximum depth and node counts. It supports only `same_file` scope. Project scope waits until FUSE can separate multiple build variants and prove the relevant input inventory complete. Component/build scopes wait until FUSE can attach trustworthy component/build identity to each fact.
5. **Load packs only when explicitly requested.** `scan --rule-pack` is repeatable. Normal scans without that option retain the same rule set and behavior. A bundled ESP-IDF pack is distributed as data and is selected explicitly. External packs are labeled `external-local`; their publisher category and maintainer are unverified claims and do not confer FUSE endorsement. Schema 1.0 has no registry, signature, or trusted publisher keys, so FUSE cannot authenticate an external pack's claimed category or determine whether a local file was authored locally or copied from a third party.
6. **Record provenance and facts structurally.** Report schema 1.17 adds `scan.rule_packs`, top-level `facts`, and optional per-finding `rule_provenance`. Pack records contain load source, claimed publisher category and its verification status, ID/version, and content SHA-256, but omit the local pack path. The bundled catalog source is distinguishable from an external local file; an external publisher category is always unverified. Fact records omit raw values. Historical 1.1 through 1.16 schemas remain packaged and unchanged.
7. **Bound input and evaluation.** V1 caps pack bytes, metadata strings, references, file selectors, rules per pack, loaded packs, expression depth/nodes, facts, composite evaluations, and findings. Kconfig lines and IDs are ASCII-constrained. Regex is intentionally deferred until a safe, cross-platform runtime budget is demonstrated. Facts are extracted once per selected file and reused by composites.
8. **Ship a narrow ESP-IDF pack.** The initial pack records configured intent for secure boot, flash encryption mode, JTAG allowance, and ESP-TLS certificate-verification defaults. Composites report only explicit risky combinations. Each report explains that source configuration does not establish deployed device state. It does not repeat FUSE006/FUSE007.
9. **Treat rule maturity as evidence metadata.** External pack maturity is self-asserted and never promotes the effective report maturity above `EXPERIMENTAL`. The bundled ESP-IDF rules use `VALIDATED_SYNTHETIC` with a recorded bundled-fixture basis after the positive, negative, contextual, and malformed-input suite passes. Synthetic validation does not mean historical or field validation.

## Consequences

Pack authors can add the first class of ecosystem checks without changing engine code. The initial language deliberately does not support arbitrary text matching, regular expressions, component/build correlation, or runtime claims. Report schema 1.17 is a deliberate additive change for the development branch; consumers that require strict schemas must add support before consuming reports that contain these fields.
