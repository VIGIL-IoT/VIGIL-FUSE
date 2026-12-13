# FUSE project benchmark

Generated: 2026-12-13T11:14:35+00:00
FUSE: `0.7.0rc2` at `fc7890eb297a7fa39d343c10c67659cbde544f97`
Machine: Windows / AMD64 / Python 3.14.7
Pinned repositories: 4; measured scopes: 4
Total scanned: 8,269 files and 76,785,348 bytes (73.228 MiB)
Aggregate throughput: 158.136 files/s across summed per-scope median times

## Engine measurements

| Repository | Files | Bytes | Median | Files/s | Peak sampled process RSS (MiB) |
|---|---:|---:|---:|---:|---:|
| mynewt-core | 3,354 | 23,149,934 | 21.833 s | 153.617 | 74.78 |
| mbedtls | 121 | 3,062,060 | 3.485 s | 34.718 | 65.30 |
| openthread | 909 | 13,485,203 | 8.091 s | 112.349 | 68.58 |
| esp-iot-solution | 3,885 | 37,088,151 | 18.881 s | 205.764 | 82.87 |

The runner used one warmup and three measured repetitions by default. Process-tree RSS is sampled at the recorded interval and can miss shorter peaks. Finding totals describe scan observations, not detection accuracy.

## Controlled security coverage

Cases: 76. Supported: 20. Partial: 56. Expected abstentions: 17. Unsupported: 1.
Expected signal matches: 58 of 59 eligible controlled cases.

Controlled deterministic fixture outcomes describe exercised signals and abstentions; they are not vulnerability accuracy or field precision.

## RTL parser comparison

Corpus: `tests/fixtures/rtl@efecbb081fabf79330cc80217f925e4fd9db136bdcd563c458b67f46a2cbddf4`; files: 18.
Native parser: 30.802 ms. ANTLR parser: 6278.853 ms.
Statuses, diagnostics, and extracted module, port, signal, assignment, process, and instance counts are preserved in the canonical JSON.

## Other sections

- Formal: `NOT_MEASURED`. No tool-backed formal validation artifact was supplied to this benchmark run.
- Active validation: `NOT_RUN`. The repository benchmark used the existing no-network configuration and disabled optional external analyzers. Active validation behavior was not exercised.
- Determinism: `PASS` across 4 scopes; manifest, finding IDs, coverage, and normalized reports are tracked independently.
- Report generation: JSON `PASS`, TXT `PASS`, SARIF `PASS`, PDF `PASS`.
- Packaging: `PASS`; wheel 1,056,935 bytes, sdist 1,249,271 bytes.
- Cross-release comparison: `NOT_MEASURED`. No compatible 0.6.0 package run was included. Do not infer a cross-release result from measurements with different package or configuration states.

## Platform matrix

| Platform | Tests | Wheel install | Core scan | Doctor |
|---|---|---|---|---|
| windows | NOT_RUN | PASS | PASS | PASS |
| linux | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |
| macos | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |

No composite FUSE score is calculated.
