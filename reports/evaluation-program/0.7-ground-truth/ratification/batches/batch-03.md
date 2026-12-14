# Batch 03: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-050

- Finding: queue-fingerprint:9ac7ffc955d0fdbb021326c3b5847fe5cdf00d325bbd524468f920afc397ebb7
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / database/seeders/PrivateKeySeeder.php:35](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/database/seeders/PrivateKeySeeder.php#L35)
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

## FUSE-REVIEW-052

- Finding: queue-fingerprint:3d592b1a4b51e7ad7f94499329591c85c910263f3400daf84e40f0442c073823
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / resources/views/livewire/boarding/index.blade.php:386](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/resources/views/livewire/boarding/index.blade.php#L386)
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

## FUSE-REVIEW-053

- Finding: queue-fingerprint:d5a97e6e4f5f363cc49a437458d3c04f0fa22917514fd2f6db14d1d3248f882d
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / resources/views/livewire/security/private-key/create.blade.php:8](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/resources/views/livewire/security/private-key/create.blade.php#L8)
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

## FUSE-REVIEW-054

- Finding: queue-fingerprint:dded9b1ae069336aa2b1554ac1d49323b944a2726f86a2c851702ac90d713669
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / resources/views/livewire/settings/advanced.blade.php:101](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/resources/views/livewire/settings/advanced.blade.php#L101)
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

## FUSE-REVIEW-057

- Finding: queue-fingerprint:438aeeb1d7b46736e48b4f13e655f45d9764d8fe57da1c12e6ea692e6fc2074e
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [dianping/cat / cat-home/src/main/resources/chrome/cat.pem:1](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/resources/chrome/cat.pem#L1)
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

## FUSE-REVIEW-058

- Finding: queue-fingerprint:fac05294515cf92bd6a04c81dcade8523f0bf306df80c9fe8f63d29a0c3fa4d0
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [dianping/cat / cat-home/src/main/resources/onelogin.saml.properties:50](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/resources/onelogin.saml.properties#L50)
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

## FUSE-REVIEW-107

- Finding: queue-fingerprint:e144aa377847cd6a976731a69e7df7ee724b4eb31aebc09883414b3053adc125
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / desktop/src/views/Pro/Credentials/AddGitSSHCredentials.tsx:79](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/desktop/src/views/Pro/Credentials/AddGitSSHCredentials.tsx#L79)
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

## FUSE-REVIEW-136

- Finding: FUSE002:misc/key.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [uNetworking/uWebSockets / misc/key.pem:1](https://github.com/uNetworking/uWebSockets/blob/05e6c8b55b4d28293cf23570f0f61318f8600560/misc/key.pem#L1)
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

## FUSE-REVIEW-137

- Finding: FUSE002:product-mini/platforms/linux-sgx/enclave-sample/Enclave/Enclave_private.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [wasm-micro-runtime/wasm-micro-runtime / product-mini/platforms/linux-sgx/enclave-sample/Enclave/Enclave_private.pem:1](https://github.com/wasm-micro-runtime/wasm-micro-runtime/blob/198b8691ab6de23f4875f4c90fdbe344c9d0b786/product-mini/platforms/linux-sgx/enclave-sample/Enclave/Enclave_private.pem#L1)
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

## FUSE-REVIEW-034

- Finding: queue-fingerprint:7526532cae2f299a02fc206c266967c92719581881b99503986faf87f32e0918
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [actions/actions-runner-controller / charts/actions-runner-controller/templates/actionsmetrics.servicemonitor.yaml.yml:21](https://github.com/actions/actions-runner-controller/blob/eca1a62a7fbe50bb1b21ba55fe923bde653c6f9e/charts/actions-runner-controller/templates/actionsmetrics.servicemonitor.yaml.yml#L21)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-035

- Finding: queue-fingerprint:dd04a6bed96568254824f03a498f772a782c5a4a21487d8fa6139eb48026bf52
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [actions/actions-runner-controller / charts/actions-runner-controller/templates/controller.metrics.serviceMonitor.yaml:20](https://github.com/actions/actions-runner-controller/blob/eca1a62a7fbe50bb1b21ba55fe923bde653c6f9e/charts/actions-runner-controller/templates/controller.metrics.serviceMonitor.yaml#L20)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-036

- Finding: queue-fingerprint:2b438d89c247458f3ac36887153f4deb06e262c5bf350e99974484e864f82396
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [actions/actions-runner-controller / charts/actions-runner-controller/templates/githubwebhook.serviceMonitor.yaml:21](https://github.com/actions/actions-runner-controller/blob/eca1a62a7fbe50bb1b21ba55fe923bde653c6f9e/charts/actions-runner-controller/templates/githubwebhook.serviceMonitor.yaml#L21)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-040

- Finding: FUSE003:cmd/cloudflared/access/carrier.go:109
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [cloudflare/cloudflared / cmd/cloudflared/access/carrier.go:109](https://github.com/cloudflare/cloudflared/blob/b32699aad6a882b282aafc9d73a914f47f3232ec/cmd/cloudflared/access/carrier.go#L109)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-045

- Finding: FUSE003:vendor/k8s.io/client-go/util/cert/server_inspection.go:33
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [containerd/containerd / vendor/k8s.io/client-go/util/cert/server_inspection.go:33](https://github.com/containerd/containerd/blob/9f3f084b43b203fe16cf7baeae01c0b63a87499c/vendor/k8s.io/client-go/util/cert/server_inspection.go#L33)
- Source role: VENDORED_OR_THIRD_PARTY_SOURCE
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-046

- Finding: FUSE003:vendor/k8s.io/client-go/util/cert/server_inspection.go:67
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [containerd/containerd / vendor/k8s.io/client-go/util/cert/server_inspection.go:67](https://github.com/containerd/containerd/blob/9f3f084b43b203fe16cf7baeae01c0b63a87499c/vendor/k8s.io/client-go/util/cert/server_inspection.go#L67)
- Source role: VENDORED_OR_THIRD_PARTY_SOURCE
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
