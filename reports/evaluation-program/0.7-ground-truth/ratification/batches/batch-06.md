# Batch 06: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-103

- Finding: queue-fingerprint:dfd5fc5290016b8ee45b4b2062b807194a9d1e021504f7e81f27a959c4c139f3
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / cmd/agent/container/setup.go:602](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/cmd/agent/container/setup.go#L602)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-104

- Finding: queue-fingerprint:0805d9f3bacbad4c16d87410722e87b1667c68e25b398094974f4381c4ad2a70
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / cmd/pro/start.go:975](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/cmd/pro/start.go#L975)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-105

- Finding: queue-fingerprint:275c23305859c027cc888f82b51be8d89ecdf5b5762561569cbee1ddf9f71ed8
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / cmd/pro/start.go:1083](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/cmd/pro/start.go#L1083)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-106

- Finding: queue-fingerprint:0a1a05a8e44baf6dbc108c8ba2e517c10fa869f483a43409338d4e4e75ab78aa
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / cmd/pro/start.go:1503](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/cmd/pro/start.go#L1503)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-108

- Finding: queue-fingerprint:efab8b53337a4bad249fc0efb7604a492623c3e66a04a4f834d0680523860d9c
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / pkg/http/http.go:15](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/pkg/http/http.go#L15)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-109

- Finding: queue-fingerprint:b05d51454268c832dc8e06d3833451fe37c3af13ece178c452f1268536f09117
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / pkg/platform/instance.go:149](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/pkg/platform/instance.go#L149)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-110

- Finding: queue-fingerprint:6673d882cda1f5f90ef97e4d1cd5977d3d5c449ec5faae193b290e79bb04cee9
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [loft-sh/devpod / pkg/ts/derp.go:20](https://github.com/loft-sh/devpod/blob/5a0efcbff6610ab114b421f68a890739a452e66b/pkg/ts/derp.go#L20)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-113

- Finding: queue-fingerprint:ac4a6d4c6358fad68da8fdb7cf53da8a4a3be1b3837b4a2bc4d0307ccf100259
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / extra/healthcheck.go:27](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/extra/healthcheck.go#L27)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-140

- Finding: queue-fingerprint:e30a9ebfa248ecb129ec23eabcd396bb906457afa4a2fed96eea407c823cde9f
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/daum.py:9](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/daum.py#L9)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics. It is a valid static candidate under FUSE004 1.2.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-141

- Finding: queue-fingerprint:35cd3524c85b4bbe6b51652ac1c80caa7a54021d201676783f8f20c81235b276
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/dctp.py:33](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/dctp.py#L33)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics. It is a valid static candidate under FUSE004 1.2.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-143

- Finding: queue-fingerprint:bbc2d87bc9f0b5a622200008765c1e63b151ed1c5cf249e8f10f1543427629da
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/kakao.py:15](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/kakao.py#L15)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics. It is a valid static candidate under FUSE004 1.2.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-144

- Finding: queue-fingerprint:373cf8a5e97676ad84788dfb656274ad5a45651eb555f1e1bf9a9479825ae03f
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/kaltura.py:36](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/kaltura.py#L36)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics. It is a valid static candidate under FUSE004 1.2.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-145

- Finding: queue-fingerprint:0c91bf964be6470fdadc1d9bb95cb525ade085a83a18c6f4d25bcf2154d23882
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/ninecninemedia.py:15](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/ninecninemedia.py#L15)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics. It is a valid static candidate under FUSE004 1.2.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-146

- Finding: queue-fingerprint:bb9e98145e320f6d6658e253b8d3fb435f90efd8bfa5a4cbb52e417b53d7790f
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/ustream.py:254](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/ustream.py#L254)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics. It is a valid static candidate under FUSE004 1.2.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-147

- Finding: queue-fingerprint:243f945ed93f018f9079a5974f085aca322ff25d6ab95ce728c2c60ea2f9105a
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/wistia.py:25](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/wistia.py#L25)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics. It is a valid static candidate under FUSE004 1.2.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned extractor code contains a non-loopback HTTP endpoint matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
