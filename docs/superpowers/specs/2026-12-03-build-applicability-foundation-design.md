# Build Applicability Foundation Design

## Status

Approved for implementation under the user's autonomous campaign instruction. This document describes the first bounded milestone after the declarative rule platform merge. It does not authorize a release, tag, package publication, or target build.

## Problem

FUSE already reads PlatformIO configuration and a selected `compile_commands.json` without running project build tools. The PlatformIO inventory does not explain how environments were selected and currently treats every declared environment as selected when no default exists. The compilation database inventory drops source paths after calculating aggregate counts. The applicability analyzer therefore cannot state whether a reported source file occurs in the recorded compilation database, while dependency findings correctly remain `UNKNOWN` for build inclusion because no component-to-source mapping exists.

The next increment should preserve direct build metadata as evidence without implying that a compiler command ran, an object linked, an image shipped, code executed, or a dependency was included.

## Chosen approach

### Compilation database context

Treat each selected compilation database as one evidence context identified by its content digest and target-relative database path. Record whether the path was explicitly supplied or conventionally discovered. Do not infer a board, target, component, environment, or a single build configuration from command-line arguments.

Preserve a bounded list of unique, in-target translation-unit paths and the number of valid command entries for each path. Keep outside-target paths out of reports. Retain aggregate counts and compiler-family summaries. Never serialize compiler arguments or raw command strings.

Paths are normalized lexically using the compilation database's documented bases: relative `directory` values use the database parent, and relative `file` values use that directory. Do not expand `~`, access the listed source paths, or resolve their symlinks. Clang documents that symlinks are not resolved and that multiple command objects may describe different configurations for one source. Repeated entries therefore remain counted and are not collapsed into a claim that only one configuration exists.

The source list has an explicit completeness state. Oversized input, malformed entries, entry limits, source-list limits, or ambiguous selection must never yield a negative inclusion result.

### PlatformIO selection

Record selection provenance as one of `explicit`, `declared-default`, `single-declared-environment`, `ambiguous`, or `none`. Explicit environment options and declared defaults remain selected. A sole declared environment may be inferred. If more than one environment is declared without an explicit selection or declared default, list the environments as available and leave `selected_environments` empty with `ambiguous` selection provenance. Do not evaluate `build_src_filter`, invoke PlatformIO, or bind an unrelated compilation database to an environment.

### Applicability output

Add a separate source build-inclusion section to the applicability artifact. Do not change `Finding.applicability`, finding severity, policy inputs, or dependency assessments.

For a finding whose relative source path exactly matches a translation unit in a compilation database, report `CONFIRMED_INCLUDED` in that database context. This means the database records a compile recipe for the path. It does not prove the recipe ran, compilation succeeded, linking occurred, or the code is in an image.

For a safe relative source path absent from a complete selected compilation database, report `NOT_OBSERVED_IN_COMPILE_DATABASE`. This means only that the path was absent from that database's complete translation-unit set. It is not proof that every project configuration excludes it. For partial or invalid metadata, ambiguous source identity, header-only locations, unknown filesystem case behavior with a case-only alias, or missing context, report `UNKNOWN`. Preserve backslashes as valid characters in POSIX relative filenames. Reserve `LIKELY_INCLUDED` for a future evidence provider with clearly stated semantics.

Dependency findings continue to report `BUILD_INCLUDED=UNKNOWN` unless an exact component-to-source/build mapping is added in a later milestone. ESP-IDF lock resolution remains a separate observation.

### Trust and resource limits

Keep existing database byte and entry limits. Add explicit limits for command strings, argument count and length, path fields, emitted source paths, JSON structural tokens, and nesting depth. Preflight the bounded byte stream before object materialization. Reject duplicate JSON object keys so conflicting metadata is not silently reinterpreted. Treat argument arrays and command strings as inert data. Add adversarial tests that prove no process-launch or shell evaluation occurs.

All reported source paths are target-relative. Preserve exact source-path spelling, leave filesystem case behavior unknown, and abstain when a case-only alias could refer to the same path. If a source directory matches the project root only after case folding, leave membership incomplete. Reject Windows drive-relative metadata that would depend on an implicit per-drive working directory. The database hash and target-relative selector form a deterministic context identity. Claims remain bound to the input report digest and the compilation database digest.

## Compatibility

Additive report fields require a new canonical FUSE report schema version, 1.18. Preserve historical schemas and compatibility behavior. Version the applicability output as 1.1 while continuing to read version 1.0 artifacts as supported by current compatibility rules. Do not change the package version or published `v0.6.0` artifacts.

## Out of scope

- Executing or replaying compiler commands, CMake, Make, Ninja, `idf.py`, PlatformIO, `west`, or target scripts.
- Reading source files referenced by the compilation database for inclusion classification.
- Inferring component membership from directory names, lock-file resolution, source filters, or compiler flags.
- A generic multi-build graph, CMake File API ingestion, Makefile parsing, or broad manifest support.
- Native C/C++ vulnerability detectors. Existing Clang observations are not sufficient proof of memory-safety defects. Detector work requires separate semantic design and vulnerable/fixed historical validation.
- ESP-IDF rule expansion, repository cohort benchmarks, releases, tags, or publication.

## Design evidence

- Clang's JSON Compilation Database specification defines the directory and file bases, states that symlinks are not resolved, and permits multiple command objects for one file: <https://clang.llvm.org/docs/JSONCompilationDatabase.html>.
- CMake's File API is generated during build-system generation and replies are only read through a referenced reply index. It remains a possible later passive adapter, not part of this milestone: <https://cmake.org/cmake/help/latest/manual/cmake-file-api.7.html>.
- Existing applicability limitations are documented in `docs/embedded-applicability.md`.

## Acceptance criteria

1. The compilation database report retains bounded target-relative translation-unit membership and exposes context identity, selection source, and completeness without leaking commands or external paths.
2. Multiple PlatformIO environments without explicit or declared default selection are reported as ambiguous, not selected together.
3. The applicability artifact distinguishes exact positive membership, absence from a complete selected database, and unknown evidence, while leaving finding and dependency applicability unchanged.
4. Component inclusion remains unknown without an exact component-to-source mapping.
5. Adversarial command metadata remains inert, malformed and oversized input is bounded, and path handling matches the documented compilation database semantics.
6. Focused and repository quality checks pass. No target build, release, tag, or package publication occurs.
