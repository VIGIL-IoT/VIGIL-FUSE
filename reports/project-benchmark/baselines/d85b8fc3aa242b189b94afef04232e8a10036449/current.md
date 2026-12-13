# FUSE project benchmark

Generated: 2026-12-13T09:17:26+00:00
FUSE: `0.7.0rc1` at `d85b8fc3aa242b189b94afef04232e8a10036449`
Machine: Windows / AMD64 / Python 3.14.7
Pinned repositories: 4; measured scopes: 4
Total scanned: 8,269 files and 76,785,348 bytes (73.228 MiB)
Aggregate throughput: 60.925 files/s across summed per-scope median times

## Engine measurements

| Repository | Files | Bytes | Median | Files/s | Peak sampled process RSS (MiB) |
|---|---:|---:|---:|---:|---:|
| mynewt-core | 3,354 | 23,149,934 | 57.450 s | 58.382 | 74.50 |
| mbedtls | 121 | 3,062,060 | 9.353 s | 12.937 | 67.20 |
| openthread | 909 | 13,485,203 | 21.258 s | 42.76 | 68.84 |
| esp-iot-solution | 3,885 | 37,088,151 | 47.664 s | 81.508 | 80.54 |

The runner used one warmup and three measured repetitions by default. Process-tree RSS is sampled at the recorded interval and can miss shorter peaks. Finding totals describe scan observations, not detection accuracy.

## Controlled security coverage

Cases: 76. Supported: 20. Partial: 56. Expected abstentions: 17. Unsupported: 1.
Expected signal matches: 58 of 59 eligible controlled cases.

Controlled deterministic fixture outcomes describe exercised signals and abstentions; they are not vulnerability accuracy or field precision.

## RTL parser comparison

Corpus: `tests/fixtures/rtl@efecbb081fabf79330cc80217f925e4fd9db136bdcd563c458b67f46a2cbddf4`; files: 18.
Native parser: 48.555 ms. ANTLR parser: 14634.763 ms.
Statuses, diagnostics, and extracted module, port, signal, assignment, process, and instance counts are preserved in the canonical JSON.

## Other sections

- Formal: `NOT_MEASURED`. No tool-backed formal validation artifact was supplied to this benchmark run.
- Active validation: `NOT_RUN`. The repository benchmark used the existing no-network configuration and disabled optional external analyzers. Active validation behavior was not exercised.
- Determinism: `FAIL` across 4 scopes; manifest, finding IDs, coverage, and normalized reports are tracked independently.
- Report generation: JSON `PASS`, TXT `PASS`, SARIF `PASS`, PDF `PASS`.
- Packaging: `FAIL`; wheel 1,056,867 bytes, sdist 1,248,383 bytes.
- Cross-release comparison: `NOT_MEASURED`. No compatible 0.6.0 package run was included. Do not infer a cross-release result from measurements with different package or configuration states.

## Platform matrix

| Platform | Tests | Wheel install | Core scan | Doctor |
|---|---|---|---|---|
| windows | NOT_RUN | FAIL | FAIL | PASS |
| linux | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |
| macos | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |

No composite FUSE score is calculated.
