# Batch 01: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-070

- Finding: queue-fingerprint:1009b424882758c4ed5ad7e2a0a4e012fd94a96ca7a17efe8b7defb93ef9598c
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [fallow-rs/fallow / crates/cli/src/feedback/redact.rs:268](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/cli/src/feedback/redact.rs#L268)
- Source role: INLINE_RUST_UNIT_TEST
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-071

- Finding: queue-fingerprint:2d46ba266e9794ad60947682467b9542a5c4d2a35dae4bd882c65d2a5bcea646
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [fallow-rs/fallow / crates/cli/src/feedback/redact.rs:270](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/cli/src/feedback/redact.rs#L270)
- Source role: INLINE_RUST_UNIT_TEST
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-072

- Finding: queue-fingerprint:2b3edddddeca00d605ed1f3bf9735cdbc41ac69f04643f1208b963f7c698040c
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [fallow-rs/fallow / crates/core/src/analyze/security/hardcoded_secret.rs:718](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/core/src/analyze/security/hardcoded_secret.rs#L718)
- Source role: INLINE_RUST_UNIT_TEST
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-073

- Finding: queue-fingerprint:a97d6b79f6f067367ae7fb4cda384bca0919592187f84765a86b47817defcb91
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [fallow-rs/fallow / crates/core/src/analyze/security/hardcoded_secret.rs:1066](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/core/src/analyze/security/hardcoded_secret.rs#L1066)
- Source role: INLINE_RUST_UNIT_TEST
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM boundary is used in Rust inline #[test] coverage for redaction/secret detection; the test context is syntactic and not represented by a test directory name.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-087

- Finding: FUSE002:testutil/pki/cakey.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/cakey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/cakey.pem#L1)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-088

- Finding: FUSE002:testutil/pki/client.pem:19
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/client.pem:19](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/client.pem#L19)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-089

- Finding: FUSE002:testutil/pki/clientenc.pem:19
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/clientenc.pem:19](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientenc.pem#L19)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-090

- Finding: FUSE002:testutil/pki/clientenckey.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/clientenckey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientenckey.pem#L1)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-091

- Finding: FUSE002:testutil/pki/clientenckey.pkcs8.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/clientenckey.pkcs8.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientenckey.pkcs8.pem#L1)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-092

- Finding: FUSE002:testutil/pki/clientkey.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/clientkey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientkey.pem#L1)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-093

- Finding: FUSE002:testutil/pki/clientkey.pkcs8.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/clientkey.pkcs8.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientkey.pkcs8.pem#L1)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-094

- Finding: FUSE002:testutil/pki/server.pem:19
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/server.pem:19](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/server.pem#L19)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-095

- Finding: FUSE002:testutil/pki/serverkey.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / testutil/pki/serverkey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/serverkey.pem#L1)
- Source role: TEST_PKI_RESOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf testutil/pki certificate/key resources are test support material; the 0.6.0 test-path filter did not recognize testutil.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-044

- Finding: FUSE003:internal/cri/server/images/image_pull.go:627
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [containerd/containerd / internal/cri/server/images/image_pull.go:627](https://github.com/containerd/containerd/blob/9f3f084b43b203fe16cf7baeae01c0b63a87499c/internal/cri/server/images/image_pull.go#L627)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The pinned containerd branch enables the TLS skip option only for an HTTP URI, where no TLS handshake occurs; this makes the TLS-verification signal inapplicable on that branch. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The pinned containerd branch enables the TLS skip option only for an HTTP URI, where no TLS handshake occurs; this makes the TLS-verification signal inapplicable on that branch.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-079

- Finding: FUSE003:migrations/inputs_kube_inventory/testcases/mixed_tokens/expected.conf:3
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / migrations/inputs_kube_inventory/testcases/mixed_tokens/expected.conf:3](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kube_inventory/testcases/mixed_tokens/expected.conf#L3)
- Source role: MIGRATION_TESTCASE_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf migration expected/configuration inputs under a testcases directory; they are test data, and the 0.6.0 path-role filter did not recognize this directory name. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf migration expected/configuration inputs under a testcases directory; they are test data, and the 0.6.0 path-role filter did not recognize this directory name.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
