# Native Clang CLI integration evidence

Recorded: 2026-12-04 10:19:11 UTC

FUSE commit: b36f9c4fe236f08af33a1b2ad8cdcc9030fd0d73 on codex/native-semantic-report

## Build

Built the trusted analyzer from this commit's source using the repository's LLVM 18 Docker image and documented CMake/Ninja command. CTest passed 3 of 3 checks, including the real semantic C corpus and CLI doctor probe.

- Image: fuse-clang-build:llvm18, ID sha256:b706ff0928d5f7b10b5502065dd665a2a7c77bc918fbcc0558394ec6a02d8141
- Container runtime: 28.5.1 / 28.5.1 (Docker Desktop)
- Python: 3.12.3
- LLVM: 18.1.3
- Analyzer binary SHA-256: 9123a8bb71e999cf6c416f5c7c4bb4144a9f001f9f4419595cf4c5c25c077dae
- Analyzer source manifest SHA-256: ed12855d3c661232ebb5c8c3084eb48c9acec870e028629a9e992086d59c3bf8

## Input and execution

The controlled fixture contains 14 C/C++ source files. The real compile_commands.json selected 12 translation units; compile_context/absent.c and compile_context/toggle.c were present but not selected. The compilation database SHA-256 is dd1c5089888acdf39ca320600498a40b899e5201c572b3f01e21ccfb5dd240da. The selected-source manifest SHA-256 is 0773575a80672d43c14453e3f5fda0bcfe94d353b924cf0394a4f04319c6217e. The complete fixture-source manifest SHA-256 is c78991c8eeab9fdc34e83dc68a802e2de789fccc66ef23db2f9f25946ee1f7e0.

The runtime container had no network, a read-only root filesystem, read-only FUSE source, fixture, and analyzer mounts, UID 65532, a 4 GiB memory limit, a 2 CPU limit, all capabilities dropped, no-new-privileges, and a bounded 64 MiB noexec/nosuid /tmp. Reports were written to a separate writable output mount. No commands from the compilation database or target applications were executed.

## Results

The Clang stage completed. It selected 12 translation units and fully parsed all 12, with zero partial, unparseable, unsupported, failed, or unprocessed files. The FUSE JSON report validated against fuse-report-1.18.schema.json. The SARIF output was parsed as version 2.1.0 and contains one result.

FUSE emitted one FUSE-CXX-001 CWE-242 candidate at boundary/memory.c:11, with medium severity and confidence. Its status is not-validated; it asserts only that Clang observed a direct callee named gets. The candidate does not establish declaration identity, attacker-controlled input, runtime reachability, or exploitability.

The overall FUSE scan ended with incomplete coverage because the fixture has no GitHub Actions workflows and that separate stage was skipped. Native Clang coverage itself was complete for the 12 selected translation units.

- [Raw JSON report](artifacts/native-clang-cli-2026-12-04/findings.json), SHA-256 87e2482ccffbe350d4be306202489d4347eef92d995a728ba1c0772366c33a06
- [Raw SARIF report](artifacts/native-clang-cli-2026-12-04/findings.sarif), SHA-256 749b39492de76b9250ba297813d6d217525ceab5f0686410db42bda8936db5a5
- [Machine-readable run manifest](clang-semantic-cli-integration-2026-12-04.json), including per-source hashes and exact container settings

## Limitations

This synthetic fixture run is an end-to-end integration check, not a vulnerability accuracy study or real-repository cohort. It creates no TP, FP, TN, or FN labels and supports no accuracy metric. The analyzer's direct-name candidate semantics remain unchanged. This validation does not alter release v0.6.0 or any tag.
