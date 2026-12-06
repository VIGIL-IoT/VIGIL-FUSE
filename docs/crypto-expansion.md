# Cryptographic inventory and TLS observations

The opt-in `crypto` command family adds a bounded cryptographic inventory, a versioned classification catalog, and a narrowly scoped TLS handshake observation. It does not change normal scan defaults or the stable scan report schema. Its separate report schema is `1.0`. Install the feature branch in editable mode to use these commands; the published 0.6.0 package does not include this development feature.

## Local inventory

```powershell
vigil-fuse crypto inventory path\to\repository --format json --output crypto-report.json
vigil-fuse crypto inventory path\to\repository --format sarif --output crypto-findings.sarif
vigil-fuse crypto inventory path\to\repository --format cbom --output crypto-cbom.json
vigil-fuse crypto catalog
```

The local scanner uses bounded lexical inspection. Defaults are 20,000 selected files, 64 MiB total input, 1 MiB per file, and 30 seconds. Hard maxima are 100,000 selected files, 512 MiB total input, and 300 seconds. It skips common generated, vendor, and VCS directories, does not follow directory symlinks, and marks capped scans incomplete. Source lines and PEM key bodies are not copied into evidence. Key and certificate files contribute presence-only observations.

Recognized text includes common C-family, Rust, Go, Java, Kotlin, JavaScript/TypeScript, C#, Python, Ruby, PHP, Swift, shell, SQL, Terraform, XML, JSON, YAML, and common dependency-manifest files. The scanner recognizes common RSA, DH, ECDH, ECDSA, EdDSA, AES, DES/3DES, RC4, ChaCha20, MD5/SHA families, ML-KEM, ML-DSA, SLH-DSA, pre-standard Kyber names, three RFC 10024 hybrid group names, PEM key/certificate headers, and a small set of cryptographic library names. Recognition is lexical: an occurrence does not prove the code is active, security-sensitive, reachable, or correctly configured. A dependency name is not an advisory or a vulnerability result.

Four static rules emit review candidates for a private-key PEM header in a scanned file, a likely TLS certificate-verification bypass, a TLS 1.0/1.1 token, and an ECB-mode token. These are `not-validated` candidates with source location and no matched source text. They do not establish runtime reachability or exploitability. Other inventory records do not receive finding severity.

The JSON report contains `schema_version`, `policy_version`, `scope`, `summary`, `observations`, `findings`, and `limitations`. SARIF 2.1.0 represents the concrete static candidates. CycloneDX 1.7 CBOM output represents the observed algorithms, keys/certificates, libraries, or protocol as cryptographic assets. Inventory completeness is included as scope metadata.

## Optional OQS Scanner adapter

The adapter accepts a digest-pinned image supplied by the operator. FUSE does not download an image or run a host scanner executable:

```powershell
vigil-fuse crypto inventory path\to\repository `
  --authorize-external-scanner `
  --oqs-image registry.example/oqs-scanner@sha256:<64-hex-digest> `
  --format json
```

The command requires both `--authorize-external-scanner` and `--oqs-image`. It invokes the image with no network, a read-only target mount, bounded execution time and captured output, then validates relative finding paths and normalizes algorithm observations. External severity and remediation advice are not imported as FUSE vulnerabilities. The image and its scanner remain operator-selected software that must be reviewed and tested before use.

## One authorized TLS handshake

```powershell
vigil-fuse crypto tls example.org --authorized-target --format json
vigil-fuse crypto tls 192.0.2.10 --authorized-target --allow-private-network
```

The endpoint must be explicitly authorized. The command makes one TLS 1.2-or-newer handshake with certificate-chain and hostname verification enabled, a five-second socket timeout, and no protocol downgrade or group enumeration. It rejects URLs and, by default, blocks loopback, private, and link-local addresses after DNS resolution. `--allow-private-network` is an explicit opt-in for an authorized private test target. The report records the negotiated TLS protocol, cipher suite, certificate digest, and validation result. The Python `ssl` interface used here does not expose the negotiated group or certificate algorithms, so those capabilities and post-quantum readiness are reported as unknown. A single successful handshake does not assess the server's full configuration.

This is not a replacement for SSLyze or testssl.sh. The current implementation does not enumerate supported protocol versions or cipher suites, check expiry or redirect/HSTS behavior, determine forward secrecy, inspect negotiated key-exchange groups, or distinguish a CDN edge from its origin. It does not implement a vulnerability database for established TLS issues.

## Classification and mathematical limits

The policy vocabulary distinguishes classical public-key exposure, standardized PQC, pre-standard variants, hybrid groups, symmetric/hash families requiring context, and unknown names. It checks recognized NIST parameter suffixes for ML-KEM, ML-DSA, and SLH-DSA. NIST category labels are inventory metadata, not a guarantee of security or conformance. AES and hash strength are not simplified into an automatic universal quantum-security verdict. The three hybrid group names are tracked separately from X25519 or ECDH alone.

This release does not parse key bit lengths or public exponents, validate elliptic-curve points or DH groups, run known-answer tests, calculate lattice attack costs, score crypto-agility, infer harvest-now-decrypt-later impact, or prescribe a migration deadline. Those need richer contextual evidence and a separately reviewed policy.

## Formal subsystem and feature boundaries

The pinned Lean 4 project in [`../formal/crypto-policy/`](../formal/crypto-policy/) proves finite classification and parameter-table properties and emits a JSON catalog. A focused differential test compares every emitted entry with the Python classifier. It does not prove Python or the scanner correct, cryptographic constructions secure, or the theoretical lattice papers' theorems. See [the formal policy note](formal-crypto-policy.md) and [the research evaluation](research/crypto-project-evaluation.md).

The present branch does not add a GUI target selector or change the existing desktop workflow. It also does not yet provide AST/dataflow analysis, full HTTPS auditing, general public-key parameter validation, migration scoring, or a runtime research-advisory engine. These are deliberately described as deferred in the [qualification note](research/crypto-project-evaluation.md).

## Benchmarking

Run the reproducible local inventory resource benchmark with:

```powershell
$env:PYTHONPATH = 'src'
python scripts/benchmark_crypto_inventory.py src/vigil_fuse --repeat 3 --timeout 120
```

On the recorded Windows 11 / Python 3.14.7 run, the 187-file `src/vigil_fuse` target completed all three repetitions over 2,741,170 bytes. The first run took 25.41 seconds; warm runs took 8.92 and 8.78 seconds. Median was 8.92 seconds, with 1.75 MB of Python-tracked peak allocations on the separate memory pass. The [full JSON result](research/crypto-inventory-benchmark-2026-12-05.json) includes the observation and finding counts. A default-budget scan of the whole repository did not complete within 30 seconds, so that partial run is not presented as a benchmark result. The script reports uninstrumented elapsed time and a separate Python-tracked allocation probe. It does not claim OS-level peak RSS, precision, recall, or comparison with another scanner. A head-to-head result requires the same labelled fixture set, compatible backend settings, and ground truth. Optional external scanners and TLS backends were not run for this branch qualification.
