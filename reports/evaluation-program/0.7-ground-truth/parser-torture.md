# Parser torture campaign

## Scope and method

FUSE 0.6.0 source was run with the generic profile against twenty public repositories frozen at exact Git SHAs. The scan runner verifies each checkout is clean and matches the manifest before scanning. Target source was not executed. Public builds were not run. Network access was disabled by the recorded campaign environment; the runner does not enforce outbound network restrictions for future runs. The per-repository scan limit was 120 seconds.

The cohort combines five parser-stress repositories, five MATLAB repositories, and ten additional Python, C/C++, Rust, Java, TypeScript, Docker, and workflow repositories. The manifest records every repository and SHA. Each received two initial scans. The ten-repository extension was then repeated twice more with matching semantic hashes.

## Results

- Repositories completed: 20 of 20, with 0 failed scans.
- Findings: 70 scanner signals, unadjudicated and not an accuracy metric.
- Files scanned: 21,533; source bytes read: 200,491,970.
- Parser analyzer input states: 6,361 full, 780 partial, 40 unparseable, 80 unsupported, 0 failed, 0 not processed.
- Retained parser diagnostic reasons: {'unsupported-syntax': 90, 'syntax-error': 20}.
- Repeat scans had zero mismatches in finding order and fingerprints, parser coverage and diagnostics, project identity, inventory, and SARIF semantics.
- Manifest SHA-256: `0e6b4eb6066ba3e92ab75d1e04952fc06499af9d72b2e6c87773698f8e07c76b`.
- Analyzer partial coverage was observed in Wasmtime because selected inputs were skipped or limited. This remained partial coverage and was not reported as a parser failure.

Parser state counts are summed across parser-capable analyzers. A file can contribute more than once when multiple analyzers process it. A zero finding count does not mean a repository is secure.

## Per-repository records

| Repository | Commit | Files | Source bytes | Findings | Run 1 s | Run 2 s |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| FastLED/FastLED | 73ccf91c85dd | 4,595 | 46,506,612 | 14 | 112.075 | 13.616 |
| MathWorks-Teaching-Resources/examples-in-heat-transfer | ec1999fb1787 | 9 | 40,736 | 0 | 0.482 | 0.407 |
| Textualize/rich | 3a109ccdffe5 | 410 | 3,292,956 | 3 | 1.430 | 1.448 |
| abseil/abseil-cpp | c0e4b6431144 | 918 | 11,310,900 | 0 | 18.920 | 2.676 |
| actions/setup-python | 5043d30437de | 105 | 944,261 | 5 | 0.685 | 0.637 |
| antlr/antlr4 | 45be27daf036 | 1,403 | 6,829,034 | 15 | 39.274 | 5.049 |
| apollographql/apollo-client | 0ff461cb235b | 912 | 12,652,581 | 0 | 28.728 | 3.581 |
| bytecodealliance/wasmtime | 0e3ddc621f89 | 2,568 | 32,500,564 | 0 | 92.109 | 15.470 |
| chebfun/chebfun | 7574c77680d7 | 3,437 | 7,254,165 | 0 | 78.575 | 19.964 |
| dask/dask | 62beea4a7024 | 396 | 6,231,177 | 7 | 8.748 | 2.832 |
| deviantony/docker-elk | ae21fbe976c1 | 47 | 68,068 | 0 | 1.522 | 0.452 |
| huggingface/trl | ca7d25d03a57 | 417 | 6,950,550 | 18 | 11.888 | 4.067 |
| joke2k/faker | b0f38add8d3d | 836 | 10,271,324 | 0 | 19.628 | 3.940 |
| libsdl-org/SDL | 28e0acbbdfbd | 1,807 | 38,576,731 | 5 | 30.131 | 8.429 |
| mathworks-robotics/getting-started-ros | fa6a46b5c731 | 26 | 25,751 | 0 | 0.829 | 0.490 |
| mathworks/arithmetic | 60c9135d42ae | 16 | 29,628 | 0 | 0.339 | 0.349 |
| mathworks/matlab-model-view-controller | 55ba0ce6e7d8 | 137 | 47,111 | 0 | 1.892 | 0.574 |
| microsoft/rnx-kit | bcaaf3489ee8 | 2,305 | 5,654,563 | 1 | 56.372 | 6.230 |
| openai/tiktoken | 79dc2c053368 | 23 | 108,225 | 1 | 0.752 | 0.364 |
| wasm-micro-runtime/wasm-micro-runtime | 198b8691ab6d | 1,166 | 11,197,033 | 1 | 28.584 | 4.467 |

## Local timing summary

| Initial pass | Median | p90 | p95 | Maximum |
| --- | ---: | ---: | ---: | ---: |
| Run 1 | 15.404 s | 79.928 s | 93.107 s | 112.075 s |
| Run 2 | 3.207 s | 13.801 s | 15.695 s | 19.964 s |

The first pass was not a controlled cold-cache run. These measurements describe one Windows host and this frozen sample only.

## Reproduce

Prepare clean local checkouts under one directory, using the exact SHAs in parser-stress-manifest-v1.json, with each checkout folder named after the repository component. Then run:

    python scripts/evaluation/run_parser_stress.py --checkout-root PATH_TO_CHECKOUTS --output parser-stress-run.json

The runner requires two passes by default, verifies Git SHA and clean working tree, bounds each Git metadata command to 30 seconds, uses the generic profile, and emits only counts, hashes, and sanitized diagnostic categories. Run it inside a network-restricted environment because the runner does not enforce outbound isolation.

## Limits

The four raw per-run JSON inputs used by the merger are not retained in this report directory. The report contains their derived counts and digests, but an independent reader cannot recompute run-to-run equality from the checked-in artifacts alone.

This twenty-repository sample reaches the lower end of the requested 20 to 30 range. It does not establish universal parser correctness or field accuracy. Partial and unsupported inputs remain explicit coverage limits. Additional language-specific repositories and repeated samples can increase breadth.
