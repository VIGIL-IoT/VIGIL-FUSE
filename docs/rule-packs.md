# Declarative rule packs

FUSE schema 1.0 packs are TOML data. FUSE parses and strictly validates a pack before use. Packs cannot name Python functions, shell commands, regular expressions, scripts, or arbitrary filesystem reads. Python rule workers continue to accept only FUSE registered rule IDs.

## Commands

```text
vigil-fuse rules list
vigil-fuse rules list --format json
vigil-fuse rules validate builtin:esp-idf-core
vigil-fuse rules test builtin:esp-idf-core
vigil-fuse scan ./firmware --profile esp-idf --rule-pack builtin:esp-idf-core
```

`rules list` shows the bundled catalog. `rules validate` accepts a local TOML file or a `builtin:<catalog-id>` selector and checks the complete schema. `rules test` runs the bundled fixture suite for a bundled pack. An external pack must name a fixture directory:

```text
vigil-fuse rules validate ./team-pack.toml
vigil-fuse rules test ./team-pack.toml --fixtures ./team-pack-tests
vigil-fuse scan ./firmware --rule-pack ./team-pack.toml
```

`--rule-pack` is repeatable, and at most eight unique pack IDs can be selected per scan. Only explicitly selected packs run. A scan without `--rule-pack` does not run bundled or external packs. Use `--disable-rule <pack-id>/<rule-id>` to disable one selected pack rule.

The JSON output from `rules test` contains rule counts, tested and untested IDs, pass and failure counts for positive, negative, contextual, and malformed cases, fixture coverage, and per-case results. Facts count as tested when a fixture asserts their state or applicability. A composite counts as tested only when a positive fixture expects that finding. The command exits nonzero on any failed case or rule without fixture assertions. Running a fixture suite does not promote an external pack's maturity claim.

## Pack model

The versioned JSON Schema in `src/vigil_fuse/schemas/rule-pack-1.0.schema.json` describes the data shape used by the TOML loader. The loader independently enforces the same strict fields and bounds without adding a runtime JSON Schema dependency. Unknown fields and schema versions are rejected.

A pack declares `schema_version`, `pack_id`, `pack_version`, `name`, `description`, `domain`, `license`, `maintainer`, `publisher_category_claim`, HTTPS references, fact rules, and composite rules. The publisher category claim is one of `fuse-official`, `third-party`, or `local-user`. Every rule declares its own ID, version, description, references, and maturity claim. Fact types must be namespaced by the pack ID. Pack IDs and rule IDs are case-sensitive and validated before evaluation.

V1 has one detector primitive: a Kconfig key-state fact. Its relative path globs select among files already selected and decoded by FUSE. The pack cannot open the path itself. Values `y`, `n`, and `# CONFIG_KEY is not set` produce explicit states. Unsupported or duplicate entries produce `unknown`. An absent key produces no fact; a composite treats missing evidence as `unknown`.

## Facts and findings

A fact records an observation, not a vulnerability. The report contains its type, `true`/`false`/`unknown` state, relative file and line, source digest, parser, configuration source, applicability, and rule provenance. Raw configuration values are omitted.

A finding is an interpretation supported by facts. Every composite finding lists the required fact types, observed fact IDs, unknown fact types, same-file scope, and its three-valued evaluation explanation. A finding from `sdkconfig.defaults` or a generated selected build config is labeled `candidate`. Source configuration does not establish the configuration used by a release build, eFuse state, device deployment, JTAG physical access, runtime execution, or network reachability.

V1 supports nested `all_of`, `any_of`, `none_of`, `not`, and `count_at_least` expressions. Evaluation follows strong three-valued logic:

- `all_of` is false when any child is false, true when every child is true, and unknown otherwise.
- `any_of` is true when any child is true, false when every child is false, and unknown otherwise.
- `none_of` inverts `any_of`; unknown stays unknown.
- `not` inverts true and false; unknown stays unknown.
- `count_at_least` is true once known true children meet the threshold, false when even all unknown children cannot meet it, and unknown otherwise.

Only `same_file` scope is supported. Facts from two config files, build directories, or components never join. Project, component, and build scopes are deferred until FUSE can attach reliable identity and completeness evidence.

## Fixtures and maturity

Fixture directories contain a bounded `manifest.toml` and the input files named by it. Each case has a unique name, a kind (`positive`, `negative`, `contextual`, or `malformed`), an input path relative to the fixture directory, exact expected facts, and an exact expected finding list. Contextual cases can assert applicability. Malformed cases must assert at least one unknown fact and no finding. Paths must stay inside the fixture directory and cannot traverse symbolic links.

Fixture inputs are evaluated twice. The suite compares canonical fact and finding output to check determinism. It reports unexpected or missing facts, mismatched states, finding differences, and unsupported applicability as failures. Inputs have per-file and total byte bounds; the manifest and case count are bounded as well.

Pack maturity is self-asserted data. In reports, an external pack's effective maturity is `EXPERIMENTAL`, even when it claims `STABLE` or `VALIDATED_*`. Its `claimed_maturity` is preserved with `maturity_basis: unverified-pack-claim`. The bundled ESP-IDF rules declare `VALIDATED_SYNTHETIC` because their checked-in synthetic suite covers positive, negative, contextual, and malformed cases. FUSE does not infer historical validation, field review, or stability from age or from an external pack's own fixtures.

## Provenance and trust

Report schema 1.19 retains selected packs in `scan.rule_packs`, facts at the top level, and provenance on pack findings. Provenance carries pack and rule IDs/versions, content hashes, source kind, publisher category claim and status, detector, effective and claimed maturity, evidence scope, fact references, and a claimed maintainer. It never includes the local pack path. The source kind records how FUSE loaded the pack: `fuse-bundled` or `external-local`. The publisher category remains a pack claim. Its status is `bundled` for a catalog pack shipped in the FUSE distribution and `unverified` for an external local file.

FUSE has no online registry, signing key, or signature verification in schema 1.0. An external pack can claim `fuse-official`, `third-party`, or `local-user`, but FUSE cannot authenticate that claim or infer whether a local file was authored by its user or copied from a third party. Consumers must treat every external category as unverified. Built-in Python rules are separate native FUSE rules; a bundled declarative pack is reported as `fuse-bundled`.

The supported public Python byte and file loaders always mark caller-supplied content `external-local`. Only the fixed package catalog path marks a pack `fuse-bundled`; a matching pack ID or publisher claim is not enough to borrow bundled provenance or fixtures. This authenticity boundary covers the supported loaders. In-process Python code that imports internal helpers or manually constructs a `RulePack` is trusted caller code and can supply its own metadata.

The `fuse-rule-packs` analyzer records evaluation and finding counts plus a hash of the selected pack identities and contents. It is `partial` when pack evaluation or skipped-input path selection reaches its bounded work budget or deadline, or selected source discovery is incomplete. Path-selection checks have a scan-wide limit of 100,000; an incomplete path decision is treated as possibly selected so skipped evidence is not reported as fully covered. A pack budget contributes `rule-pack-budget` to report coverage without marking the separate `fuse-native` analyzer partial.

## Resource limits

| Input or evaluation | Limit |
| --- | ---: |
| Pack size | 256 KiB |
| Rules per pack | 64 total, up to 32 fact rules and 32 composite rules |
| Packs per scan | 8 |
| HTTPS references per pack or rule | 16 |
| Paths per fact rule | 32 |
| Expression depth / nodes | 8 / 64 |
| Config file read by the pack engine | 2 MiB |
| Config line length / lines per file | 4,096 characters / 100,000 |
| Rule/file path checks per scan | 1,000,000 |
| Facts / composite evaluations / findings per scan | 10,000 / 20,000 / 1,000 |
| Fixture manifest / cases | 128 KiB / 256 |
| Fixture input / total suite input | 2 MiB / 8 MiB |

Reaching a pack evaluation limit produces partial pack coverage. It never silently reports the skipped portion as clean. Regex, arbitrary literal search over source, API reference parsing, project-wide correlation, and runtime behavior remain outside schema 1.0.

## ESP-IDF pack

The bundled `vigil.esp-idf` pack records six Kconfig facts: Secure Boot enabled, flash encryption enabled, flash-encryption development mode, JTAG allowed, the ESP-TLS default that may skip server verification, and ESP-TLS insecure options. It emits two same-file findings: JTAG is allowed with Secure Boot or flash encryption, and flash encryption is enabled in development mode. TLS remains facts only because caller-supplied verification methods change the meaning of the ESP-TLS default.

The rules describe configuration intent and cite official Espressif references in the pack. They do not repeat the existing FUSE006/FUSE007 firmware boot-validation checks. No physical device was provisioned or tested for this pack.
