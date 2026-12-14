# Batch 04: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-047

- Finding: FUSE003:vendor/k8s.io/streaming/pkg/httpstream/spdy/roundtripper.go:508
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [containerd/containerd / vendor/k8s.io/streaming/pkg/httpstream/spdy/roundtripper.go:508](https://github.com/containerd/containerd/blob/9f3f084b43b203fe16cf7baeae01c0b63a87499c/vendor/k8s.io/streaming/pkg/httpstream/spdy/roundtripper.go#L508)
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

## FUSE-REVIEW-008

- Finding: FUSE003:pkg/skaffold/docker/remote.go:162
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [GoogleContainerTools/skaffold / pkg/skaffold/docker/remote.go:162](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/pkg/skaffold/docker/remote.go#L162)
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

## FUSE-REVIEW-010

- Finding: FUSE003:vendor/github.com/buildpacks/imgutil/options.go:202
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [GoogleContainerTools/skaffold / vendor/github.com/buildpacks/imgutil/options.go:202](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/github.com/buildpacks/imgutil/options.go#L202)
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

## FUSE-REVIEW-011

- Finding: FUSE003:vendor/github.com/google/go-containerregistry/pkg/crane/options.go:70
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [GoogleContainerTools/skaffold / vendor/github.com/google/go-containerregistry/pkg/crane/options.go:70](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/github.com/google/go-containerregistry/pkg/crane/options.go#L70)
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

## FUSE-REVIEW-012

- Finding: FUSE003:vendor/github.com/google/s2a-go/internal/v2/tlsconfigstore/tlsconfigstore.go:114
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [GoogleContainerTools/skaffold / vendor/github.com/google/s2a-go/internal/v2/tlsconfigstore/tlsconfigstore.go:114](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/github.com/google/s2a-go/internal/v2/tlsconfigstore/tlsconfigstore.go#L114)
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

## FUSE-REVIEW-013

- Finding: FUSE003:vendor/github.com/sigstore/rekor/pkg/client/rekor_client.go:79
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [GoogleContainerTools/skaffold / vendor/github.com/sigstore/rekor/pkg/client/rekor_client.go:79](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/github.com/sigstore/rekor/pkg/client/rekor_client.go#L79)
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

## FUSE-REVIEW-015

- Finding: FUSE003:vendor/google.golang.org/grpc/internal/credentials/xds/handshake_info.go:176
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [GoogleContainerTools/skaffold / vendor/google.golang.org/grpc/internal/credentials/xds/handshake_info.go:176](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/google.golang.org/grpc/internal/credentials/xds/handshake_info.go#L176)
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

## FUSE-REVIEW-016

- Finding: FUSE003:vendor/google.golang.org/grpc/internal/xds/bootstrap/tlscreds/bundle.go:131
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [GoogleContainerTools/skaffold / vendor/google.golang.org/grpc/internal/xds/bootstrap/tlscreds/bundle.go:131](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/google.golang.org/grpc/internal/xds/bootstrap/tlscreds/bundle.go#L131)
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

## FUSE-REVIEW-085

- Finding: FUSE003:plugins/inputs/opensearch_query/opensearch_query.go:128
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / plugins/inputs/opensearch_query/opensearch_query.go:128](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/plugins/inputs/opensearch_query/opensearch_query.go#L128)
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

## FUSE-REVIEW-100

- Finding: FUSE003:cert/cert.py:77
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [lmarzen/esp32-weather-epd / cert/cert.py:77](https://github.com/lmarzen/esp32-weather-epd/blob/c78ad15e7933684fb5af19168f6e2da003e08b84/cert/cert.py#L77)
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

## FUSE-REVIEW-101

- Finding: FUSE003:cert/cert.py:78
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [lmarzen/esp32-weather-epd / cert/cert.py:78](https://github.com/lmarzen/esp32-weather-epd/blob/c78ad15e7933684fb5af19168f6e2da003e08b84/cert/cert.py#L78)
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

## FUSE-REVIEW-102

- Finding: FUSE003:platformio/src/main.cpp:257
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [lmarzen/esp32-weather-epd / platformio/src/main.cpp:257](https://github.com/lmarzen/esp32-weather-epd/blob/c78ad15e7933684fb5af19168f6e2da003e08b84/platformio/src/main.cpp#L257)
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

## FUSE-REVIEW-111

- Finding: FUSE003:vendor/k8s.io/apimachinery/pkg/util/proxy/dial.go:71
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / vendor/k8s.io/apimachinery/pkg/util/proxy/dial.go:71](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/vendor/k8s.io/apimachinery/pkg/util/proxy/dial.go#L71)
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

## FUSE-REVIEW-112

- Finding: queue-fingerprint:c8140f3da26ed5748132914b61459a18c25bb6c52199f8422425d34b0497b47d
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / vendor/k8s.io/apiserver/pkg/server/storage/storage_factory.go:322](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/vendor/k8s.io/apiserver/pkg/server/storage/storage_factory.go#L322)
- Source role: VENDORED_OR_THIRD_PARTY_SOURCE
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned source contains a TLS bypass/custom-verification pattern; whether the branch is enabled and the callback preserves validation needs more context.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-148

- Finding: queue-fingerprint:31b2943dfc88216c329b5588762206f4013f2e250374c50830ed9ed5b41a6369
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/networking/_helper.py:112](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/networking/_helper.py#L112)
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

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
