# P2-suspected detector-triage appendix

These are preliminary detector-review occurrences, not confirmed defects, vulnerabilities,
or severity reassessments. Human review should determine whether to fix, document, or retain
each conservative signal. The occurrence count is not an independent-defect count.

- P0 confirmed: 0
- P1 confirmed: 0
- P2-suspected packet occurrences: 21
- Grouped suspected root causes: 2

## PROTOCOL_CONDITIONAL_TLS_SKIP: 1 occurrence(s)

The source review notes a FUSE003 TLS-verification signal on an HTTP-only branch, where no TLS handshake occurs.
- Source report category: TLS verification bypass reported on an HTTP-only branch

| Packet | Rule | Pinned source |
|---|---|---|
| FUSE-REVIEW-044 | FUSE003 1.4.0 | [containerd/containerd / internal/cri/server/images/image_pull.go:627](https://github.com/containerd/containerd/blob/9f3f084b43b203fe16cf7baeae01c0b63a87499c/internal/cri/server/images/image_pull.go#L627) |

## TEST_ROLE_RECOGNITION_GAP: 20 occurrence(s)

The source review grouped test PKI resources, inline Rust unit-test blocks, and migration test-case configuration.
- Source report category: test path naming or inline test context missed by static path role checks

| Packet | Rule | Pinned source |
|---|---|---|
| FUSE-REVIEW-070 | FUSE002 1.1.0 | [fallow-rs/fallow / crates/cli/src/feedback/redact.rs:268](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/cli/src/feedback/redact.rs#L268) |
| FUSE-REVIEW-071 | FUSE002 1.1.0 | [fallow-rs/fallow / crates/cli/src/feedback/redact.rs:270](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/cli/src/feedback/redact.rs#L270) |
| FUSE-REVIEW-072 | FUSE002 1.1.0 | [fallow-rs/fallow / crates/core/src/analyze/security/hardcoded_secret.rs:718](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/core/src/analyze/security/hardcoded_secret.rs#L718) |
| FUSE-REVIEW-073 | FUSE002 1.1.0 | [fallow-rs/fallow / crates/core/src/analyze/security/hardcoded_secret.rs:1066](https://github.com/fallow-rs/fallow/blob/45a4d53822246d9eaeca41e87b77a1a3698364e5/crates/core/src/analyze/security/hardcoded_secret.rs#L1066) |
| FUSE-REVIEW-078 | FUSE004 1.2.0 | [influxdata/telegraf / migrations/inputs_http_listener_v2/testcases/deprecated_port_existing/expected.conf:2](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_http_listener_v2/testcases/deprecated_port_existing/expected.conf#L2) |
| FUSE-REVIEW-079 | FUSE003 1.4.0 | [influxdata/telegraf / migrations/inputs_kube_inventory/testcases/mixed_tokens/expected.conf:3](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kube_inventory/testcases/mixed_tokens/expected.conf#L3) |
| FUSE-REVIEW-080 | FUSE003 1.4.0 | [influxdata/telegraf / migrations/inputs_kube_inventory/testcases/mixed_tokens/telegraf.conf:30](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kube_inventory/testcases/mixed_tokens/telegraf.conf#L30) |
| FUSE-REVIEW-081 | FUSE003 1.4.0 | [influxdata/telegraf / migrations/inputs_kubernetes/testcases/mixed_tokens/expected.conf:21](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kubernetes/testcases/mixed_tokens/expected.conf#L21) |
| FUSE-REVIEW-082 | FUSE003 1.4.0 | [influxdata/telegraf / migrations/inputs_kubernetes/testcases/mixed_tokens/telegraf.conf:24](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kubernetes/testcases/mixed_tokens/telegraf.conf#L24) |
| FUSE-REVIEW-083 | FUSE003 1.4.0 | [influxdata/telegraf / migrations/inputs_openldap/testcases/mixed_config/expected.conf:10](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_openldap/testcases/mixed_config/expected.conf#L10) |
| FUSE-REVIEW-084 | FUSE003 1.4.0 | [influxdata/telegraf / migrations/inputs_openldap/testcases/mixed_config/telegraf.conf:12](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_openldap/testcases/mixed_config/telegraf.conf#L12) |
| FUSE-REVIEW-087 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/cakey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/cakey.pem#L1) |
| FUSE-REVIEW-088 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/client.pem:19](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/client.pem#L19) |
| FUSE-REVIEW-089 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/clientenc.pem:19](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientenc.pem#L19) |
| FUSE-REVIEW-090 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/clientenckey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientenckey.pem#L1) |
| FUSE-REVIEW-091 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/clientenckey.pkcs8.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientenckey.pkcs8.pem#L1) |
| FUSE-REVIEW-092 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/clientkey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientkey.pem#L1) |
| FUSE-REVIEW-093 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/clientkey.pkcs8.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/clientkey.pkcs8.pem#L1) |
| FUSE-REVIEW-094 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/server.pem:19](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/server.pem#L19) |
| FUSE-REVIEW-095 | FUSE002 1.1.0 | [influxdata/telegraf / testutil/pki/serverkey.pem:1](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/testutil/pki/serverkey.pem#L1) |

## Systemic interpretation

The test-role occurrences form one suspected pattern across source-role groups. The HTTP-only TLS skip is a separate suspected pattern. These groupings follow the preliminary report categories and remain triage hypotheses. They are not verified scanner defects.
