# Batch 05: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-039

- Finding: FUSE004:.github/extensions/terminal-mockup/assets/html2canvas.min.js:20
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [cli/cli / .github/extensions/terminal-mockup/assets/html2canvas.min.js:20](https://github.com/cli/cli/blob/aec38089147ae38264668843fa6126022c56a0e4/.github/extensions/terminal-mockup/assets/html2canvas.min.js#L20)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned asset contains an HTTP endpoint match; production inclusion and endpoint use are not established. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned asset contains an HTTP endpoint match; production inclusion and endpoint use are not established.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-051

- Finding: queue-fingerprint:9ca424f966f1b96f649d456f94ba01b141be2011b95c9545c08a66cb030d7be1
- Rule: FUSE004 1.2.0
- Reported severity: medium
- Pinned source: [coollabsio/coolify / public/js/pusher.js:8](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/public/js/pusher.js#L8)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: NEEDS_MORE_EVIDENCE / LOW
- Preliminary rationale: The pinned asset contains an HTTP endpoint match; production inclusion and endpoint use are not established. The disposition remains unresolved until the missing applicability/reachability evidence is supplied.
- Source observation: The pinned asset contains an HTTP endpoint match; production inclusion and endpoint use are not established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the endpoint is used at runtime, why HTTP is required, data sensitivity, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-043

- Finding: FUSE-GHA-002:.github/workflows/windows-periodic-trigger.yml:25
- Rule: FUSE-GHA-002 1.0.0
- Reported severity: info
- Pinned source: [containerd/containerd / .github/workflows/windows-periodic-trigger.yml:25](https://github.com/containerd/containerd/blob/9f3f084b43b203fe16cf7baeae01c0b63a87499c/.github/workflows/windows-periodic-trigger.yml#L25)
- Source role: CI_WORKFLOW_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-GHA-002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this workflow runs on a protected release path, its privileges, and the downstream impact of action changes are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-098

- Finding: FUSE-GHA-002:.github/workflows/build.yml:41
- Rule: FUSE-GHA-002 1.0.0
- Reported severity: info
- Pinned source: [libsdl-org/SDL / .github/workflows/build.yml:41](https://github.com/libsdl-org/SDL/blob/28e0acbbdfbd669fbfe34cf44d945196698b48d0/.github/workflows/build.yml#L41)
- Source role: CI_WORKFLOW_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-GHA-002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this workflow runs on a protected release path, its privileges, and the downstream impact of action changes are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-099

- Finding: FUSE-GHA-002:.github/workflows/generic.yml:34
- Rule: FUSE-GHA-002 1.0.0
- Reported severity: info
- Pinned source: [libsdl-org/SDL / .github/workflows/generic.yml:34](https://github.com/libsdl-org/SDL/blob/28e0acbbdfbd669fbfe34cf44d945196698b48d0/.github/workflows/generic.yml#L34)
- Source role: CI_WORKFLOW_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-GHA-002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this workflow runs on a protected release path, its privileges, and the downstream impact of action changes are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-017

- Finding: queue-fingerprint:d5d28890bba582b7e90e66c6525bd8467c16ef61c158547a20efedac426ceb33
- Rule: FUSE-GHA-002 1.0.0
- Reported severity: info
- Pinned source: [Termix-SSH/Termix / .github/workflows/release.yml:220](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/.github/workflows/release.yml#L220)
- Source role: CI_WORKFLOW_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-GHA-002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this workflow runs on a protected release path, its privileges, and the downstream impact of action changes are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-135

- Finding: FUSE-GHA-002:.github/workflows/cpp.yml:12
- Rule: FUSE-GHA-002 1.0.0
- Reported severity: info
- Pinned source: [uNetworking/uWebSockets / .github/workflows/cpp.yml:12](https://github.com/uNetworking/uWebSockets/blob/05e6c8b55b4d28293cf23570f0f61318f8600560/.github/workflows/cpp.yml#L12)
- Source role: CI_WORKFLOW_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-GHA-002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this workflow runs on a protected release path, its privileges, and the downstream impact of action changes are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-002

- Finding: FUSE-SW002:deploy/buildpacks/Dockerfile:15
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [GoogleContainerTools/skaffold / deploy/buildpacks/Dockerfile:15](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/deploy/buildpacks/Dockerfile#L15)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-SW002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-003

- Finding: FUSE-SW002:deploy/skaffold/Dockerfile:16
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [GoogleContainerTools/skaffold / deploy/skaffold/Dockerfile:16](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/deploy/skaffold/Dockerfile#L16)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-SW002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-133

- Finding: queue-fingerprint:e2d7a07d296d705ce7845da45d6ad855325b7ab67e2b9a9d89a6fd5c2ae1ad33
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [slackhq/nebula / docker/Dockerfile:1](https://github.com/slackhq/nebula/blob/c3663cf1505038977e7418c242b0939b33383c59/docker/Dockerfile#L1)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-SW002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-149

- Finding: FUSE-SW002:Dockerfile:15
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [zizmorcore/zizmor / Dockerfile:15](https://github.com/zizmorcore/zizmor/blob/ce9d94bc2c4545e6aa49e3bc43cb00f4e0f906ca/Dockerfile#L15)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-SW002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-150

- Finding: FUSE-SW002:Dockerfile:30
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [zizmorcore/zizmor / Dockerfile:30](https://github.com/zizmorcore/zizmor/blob/ce9d94bc2c4545e6aa49e3bc43cb00f4e0f906ca/Dockerfile#L30)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics. It is a valid static candidate under FUSE-SW002 1.0.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains an explicit mutable image tag or floating action branch reference matching the rule semantics.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-074

- Finding: queue-fingerprint:e7d8df042522be9420f5d19031ca694f2018e8939ec0e3a393b670bcf4b15389
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [fatedier/frp / pkg/plugin/client/http2https.go:45](https://github.com/fatedier/frp/blob/7ec6ac82f2cb51c2090922f2c040df6418c3eab5/pkg/plugin/client/http2https.go#L45)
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

## FUSE-REVIEW-075

- Finding: queue-fingerprint:8d9c8529ad2078339a9c21c653e4305d85bbf2cd295a3dfb6c0447c99a54f51b
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [fatedier/frp / pkg/plugin/client/https2https.go:45](https://github.com/fatedier/frp/blob/7ec6ac82f2cb51c2090922f2c040df6418c3eab5/pkg/plugin/client/https2https.go#L45)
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

## FUSE-REVIEW-086

- Finding: FUSE003:plugins/inputs/prometheus/kubernetes.go:266
- Rule: FUSE003 1.4.0
- Reported severity: high
- Pinned source: [influxdata/telegraf / plugins/inputs/prometheus/kubernetes.go:266](https://github.com/influxdata/telegraf/blob/17ae018ecfc56d4af37c208feeddbd447735b79c/plugins/inputs/prometheus/kubernetes.go#L266)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_VALID / MEDIUM
- Preliminary rationale: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made. It is a valid static candidate under FUSE003 1.4.0; it is not a confirmed vulnerability or exploitability claim.
- Source observation: The pinned source contains the rule-relevant TLS verification behavior at this location; no exploitability claim is made.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the affected call/configuration is enabled and reachable, callback validation behavior, and deployment exposure are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
