# Batch 10: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-128

- Finding: FUSE002:internal/cli/clientkey.go:33
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [passteque/gluetun / internal/cli/clientkey.go:33](https://github.com/passteque/gluetun/blob/809600f56f2215e0fe8cddd85fc0874bba2e450c/internal/cli/clientkey.go#L33)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-129

- Finding: FUSE002:internal/provider/utils/openvpn.go:322
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [passteque/gluetun / internal/provider/utils/openvpn.go:322](https://github.com/passteque/gluetun/blob/809600f56f2215e0fe8cddd85fc0874bba2e450c/internal/provider/utils/openvpn.go#L322)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-130

- Finding: FUSE002:internal/provider/utils/openvpn.go:332
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [passteque/gluetun / internal/provider/utils/openvpn.go:332](https://github.com/passteque/gluetun/blob/809600f56f2215e0fe8cddd85fc0874bba2e450c/internal/provider/utils/openvpn.go#L332)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-131

- Finding: FUSE002:internal/provider/utils/openvpn.go:342
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [passteque/gluetun / internal/provider/utils/openvpn.go:342](https://github.com/passteque/gluetun/blob/809600f56f2215e0fe8cddd85fc0874bba2e450c/internal/provider/utils/openvpn.go#L342)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The marker is used by OpenVPN key parsing/support code; no embedded key payload is established at this location.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-132

- Finding: queue-fingerprint:3af49d77f1d1da3d3a09fe55e1bc3818f434d6386bfa4c96252df488a6036cf8
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [skylot/jadx / jadx-core/src/main/java/jadx/core/deobf/FileTypeDetector.java:73](https://github.com/skylot/jadx/blob/32290b9209520a2fe20e1810b401a5bb95d8e51c/jadx-core/src/main/java/jadx/core/deobf/FileTypeDetector.java#L73)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker is part of file-type recognition code, not evidence that a private key is stored at this location. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker is part of file-type recognition code, not evidence that a private key is stored at this location.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-022

- Finding: queue-fingerprint:250cd0a8459da2ec93b2aa1b945a8e11ea83dc0706e21d104dd499cc50d7fbf7
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:11](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L11)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-023

- Finding: queue-fingerprint:96a316891835d0d06b2c1c1787116d74c373be83c0dd41a4f896e625e2973ee8
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:33](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L33)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-024

- Finding: queue-fingerprint:1b1e9e1595041ced215320843f698931fe727a5b3ebd2a4eff4c9ecce987c386
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:61](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L61)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-025

- Finding: queue-fingerprint:ab04ca2c761628323d6f4a0b8fbc265a97ab9c6b178f8c0e69d4d88ea0248856
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:64](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L64)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-026

- Finding: queue-fingerprint:e4c0918bd4311209201f564437c360b41aa174cfde5107116bdd87a3e374a0eb
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:67](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L67)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-027

- Finding: queue-fingerprint:ad39f54b237bd28200b0471f57fe6cb48acbf493443681db822636b60558ab7b
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:71](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L71)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-028

- Finding: queue-fingerprint:4443e20f7b3dff49e369a950a3ca78f885568bb2787772a0ed0041b1d5687326
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:74](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L74)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-029

- Finding: queue-fingerprint:aaae7e52b377ac31bacb5678cab4bb1e45d64a01db8ea17899caa65af8d03227
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:254](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L254)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-030

- Finding: queue-fingerprint:2410584878238a2f24aa9e600a0c54b4834af27fa5fe0aa4e261c111825d1390
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:277](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L277)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-031

- Finding: queue-fingerprint:9a62a44887cd676e7b98c00a38e3e5d052a49b4644ca95119b37e11c76c33c43
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [Termix-SSH/Termix / src/backend/utils/ssh-key-utils.ts:331](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/utils/ssh-key-utils.ts#L331)
- Source role: PARSER_OR_KEY_FORMAT_SUPPORT_CODE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The matched PEM marker is part of SSH key-format parsing/recognition code, not a private-key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
