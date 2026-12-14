# Batch 09: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-049

- Finding: queue-fingerprint:24dc6c1d4ce93632c477b8419c710296bbe7daee3e05806fe278f43be4ffefe5
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / database/seeders/PrivateKeySeeder.php:20](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/database/seeders/PrivateKeySeeder.php#L20)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The key marker is part of seed/transfer-test setup material; no live customer key or production inclusion is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The key marker is part of seed/transfer-test setup material; no live customer key or production inclusion is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-055

- Finding: queue-fingerprint:97691dbf0b66770e31574dc1492628bb3d998a8bc4cbf0dcd358f8147933ef60
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / scripts/transfer-test/seed-inventory.php:49](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/scripts/transfer-test/seed-inventory.php#L49)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The key marker is part of seed/transfer-test setup material; no live customer key or production inclusion is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The key marker is part of seed/transfer-test setup material; no live customer key or production inclusion is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-056

- Finding: queue-fingerprint:9b102e8aa2677fd2683ee8544d5cb4cec600ecebc85786795d62b502e9f74966
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [coollabsio/coolify / scripts/transfer-test/seed-inventory.php:670](https://github.com/coollabsio/coolify/blob/c685f0326455d347d12ffe9f9fc998e3a893a733/scripts/transfer-test/seed-inventory.php#L670)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The key marker is part of seed/transfer-test setup material; no live customer key or production inclusion is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The key marker is part of seed/transfer-test setup material; no live customer key or production inclusion is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-114

- Finding: queue-fingerprint:b0673e7bbdae6b7148cf11f62323a77328a409f9952555e9771afe7bd6963c1b
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/bg-BG.json:1734](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/bg-BG.json#L1734)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-115

- Finding: queue-fingerprint:287e9ee2c47b86368d8ebc83358147e85f3b6325603f19032302f6e2650fa18b
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/ca.json:1661](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/ca.json#L1661)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-116

- Finding: queue-fingerprint:3c5fa966d58f7cde80a7b231e035df1cb7931ff4ab8bc6968b936d097c3615fb
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/en.json:1405](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/en.json#L1405)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-117

- Finding: queue-fingerprint:c86d2b6d0c25384936022c76043ec7a36aae6159b15b777f015b68908781f625
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/en_GB.json:1618](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/en_GB.json#L1618)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-118

- Finding: queue-fingerprint:e34644a838d3a50cb59ffbb505c449497d8d8b0f15d37b60eac557ef016bc0c6
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/fr-FR.json:1754](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/fr-FR.json#L1754)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-119

- Finding: queue-fingerprint:d4c11d526472454b67c25daad2f0257022c55f8b6b5a423f28d60cf9f0bd4ebf
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/gl.json:1401](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/gl.json#L1401)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-120

- Finding: queue-fingerprint:662dff31610f9ba2271d24ada8a8a7f515331c441e95f65ea01dceb1957ce3b1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/hr-HR.json:1715](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/hr-HR.json#L1715)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-121

- Finding: queue-fingerprint:9b5efe20e70ec18ecb45704213cee59fad2610127d2e5555d1b4ae9ed1529abd
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/pt-BR.json:1711](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/pt-BR.json#L1711)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-122

- Finding: queue-fingerprint:c3f1807d4981ec96b94d527f44de60dc0554f785d707b59684f12dcc3ccae0b5
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/sk.json:1702](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/sk.json#L1702)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-123

- Finding: queue-fingerprint:a74702d72a64fa380acb10caf6a6f3a5f2be857b131c13632b1da236ca42c8da
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/sv-SE.json:1696](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/sv-SE.json#L1696)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-124

- Finding: queue-fingerprint:1d10ab7de7e230ce58c1da195dc621aeb0333f175a4a652cf935ed2f4975495a
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/uk-UA.json:1695](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/uk-UA.json#L1695)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-125

- Finding: queue-fingerprint:a6aae0f303482fcb2d3956d57dcf417a849592128729a81fed4255d9d9736377
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [louislam/uptime-kuma / src/lang/zh-CN.json:1751](https://github.com/louislam/uptime-kuma/blob/7ad2b5b65457f19c57887081e7fd0d6d3d18f01f/src/lang/zh-CN.json#L1751)
- Source role: LOCALIZATION_HELP_TEXT
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM marker occurs in translated instructional/help text rather than as a key payload. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM marker occurs in translated instructional/help text rather than as a key payload.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
