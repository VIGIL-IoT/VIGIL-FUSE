# Batch 02: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-080

- Finding: FUSE003:migrations/inputs_kube_inventory/testcases/mixed_tokens/telegraf.conf:30
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / migrations/inputs_kube_inventory/testcases/mixed_tokens/telegraf.conf:30](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kube_inventory/testcases/mixed_tokens/telegraf.conf#L30)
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

## FUSE-REVIEW-081

- Finding: FUSE003:migrations/inputs_kubernetes/testcases/mixed_tokens/expected.conf:21
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / migrations/inputs_kubernetes/testcases/mixed_tokens/expected.conf:21](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kubernetes/testcases/mixed_tokens/expected.conf#L21)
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

## FUSE-REVIEW-082

- Finding: FUSE003:migrations/inputs_kubernetes/testcases/mixed_tokens/telegraf.conf:24
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / migrations/inputs_kubernetes/testcases/mixed_tokens/telegraf.conf:24](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_kubernetes/testcases/mixed_tokens/telegraf.conf#L24)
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

## FUSE-REVIEW-083

- Finding: FUSE003:migrations/inputs_openldap/testcases/mixed_config/expected.conf:10
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / migrations/inputs_openldap/testcases/mixed_config/expected.conf:10](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_openldap/testcases/mixed_config/expected.conf#L10)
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

## FUSE-REVIEW-084

- Finding: FUSE003:migrations/inputs_openldap/testcases/mixed_config/telegraf.conf:12
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / migrations/inputs_openldap/testcases/mixed_config/telegraf.conf:12](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_openldap/testcases/mixed_config/telegraf.conf#L12)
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

## FUSE-REVIEW-078

- Finding: FUSE004:migrations/inputs_http_listener_v2/testcases/deprecated_port_existing/expected.conf:2
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [influxdata/telegraf / migrations/inputs_http_listener_v2/testcases/deprecated_port_existing/expected.conf:2](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/migrations/inputs_http_listener_v2/testcases/deprecated_port_existing/expected.conf#L2)
- Source role: MIGRATION_TESTCASE_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: Pinned Telegraf migration expected/configuration inputs under a testcases directory; they are test data, and the 0.6.0 path-role filter did not recognize this directory name. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: Pinned Telegraf migration expected/configuration inputs under a testcases directory; they are test data, and the 0.6.0 path-role filter did not recognize this directory name.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: P2_SUSPECTED. This is a suspected candidate-level lead, not a confirmed defect.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-069

- Finding: queue-fingerprint:c685e8d40fce0cc1d6b9cbae8c2fba00a2836f1e40ddd0b638c400d09abdeba1
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [dusty-nv/jetson-inference / tools/test-models.py:162](https://github.com/dusty-nv/jetson-inference/blob/45da40a8f3c180191b269f57f736caaa025b8a69/tools/test-models.py#L162)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-076

- Finding: queue-fingerprint:ff77ebe1ff355f8e1a77f6abc465181f1b56e84f60a512cd9ea3b72e6fb13eda
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [ggml-org/whisper.cpp / examples/python/whisper_processor.py:27](https://github.com/ggml-org/whisper.cpp/blob/197887742188b0ca0368e350b6815e57a80e1375/examples/python/whisper_processor.py#L27)
- Source role: TEST_EXAMPLE_OR_FIXTURE
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-077

- Finding: queue-fingerprint:dcc6148330cae3eb80a68642d655d73bc7afa55778bff781f4512ec72b39e66e
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [ggml-org/whisper.cpp / scripts/bench.py:153](https://github.com/ggml-org/whisper.cpp/blob/197887742188b0ca0368e350b6815e57a80e1375/scripts/bench.py#L153)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-096

- Finding: FUSE-SW001:benchmarks/bench/shell.py:12
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [josh-project/josh / benchmarks/bench/shell.py:12](https://github.com/josh-project/josh/blob/b34c792fa57d4f12df131c3a0937c78dd54244f8/benchmarks/bench/shell.py#L12)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-097

- Finding: queue-fingerprint:52e8e16bffc866099b64170bc5ca0381a53ff508313b4158d4bc2161ae71c46a
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [kvcache-ai/ktransformers / kt-kernel/bench/compare_moe_performance.py:1016](https://github.com/kvcache-ai/ktransformers/blob/45c914a8b6fbbe0a610c00579ebfee47800cc7fb/kt-kernel/bench/compare_moe_performance.py#L1016)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-138

- Finding: queue-fingerprint:1ab52b8d3b4fa1a7cb4479b2eac76b2829b9d54353e9e7c6995fac51517f2a72
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [xi-editor/xi-editor / rust/compile_size_compare.py:106](https://github.com/xi-editor/xi-editor/blob/a2dea3059312795c77caadc639df49bf8a7008eb/rust/compile_size_compare.py#L106)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The source calls a shell-enabled subprocess, but attacker control of command data and relevant runtime reachability are unresolved.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-068

- Finding: queue-fingerprint:0256d319d516596ceef3303e11bb1294a7768cacbd8b9060cd22ba360293b905
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / helm/values.yaml:6](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/helm/values.yaml#L6)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: A credential-like token/value pattern is present, but the inspected context does not establish a live credential, trust boundary, or production use. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: A credential-like token/value pattern is present, but the inspected context does not establish a live credential, trust boundary, or production use.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-041

- Finding: FUSE002:tlsconfig/hello_ca.go:13
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [cloudflare/cloudflared / tlsconfig/hello_ca.go:13](https://github.com/cloudflare/cloudflared/blob/b32699aad6a882b282aafc9d73a914f47f3232ec/tlsconfig/hello_ca.go#L13)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a PEM private-key boundary marker; FUSE002 checks marker presence, and the exact material/use cannot be established from this signal. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a PEM private-key boundary marker; FUSE002 checks marker presence, and the exact material/use cannot be established from this signal.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-048

- Finding: queue-fingerprint:acf6f7ee452d16c15a356bf70db4b242a254ba96e84950724a6410ba90cef348
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / database/factories/PrivateKeyFactory.php:29](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/database/factories/PrivateKeyFactory.php#L29)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a PEM private-key boundary marker; FUSE002 checks marker presence, and the exact material/use cannot be established from this signal. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a PEM private-key boundary marker; FUSE002 checks marker presence, and the exact material/use cannot be established from this signal.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
