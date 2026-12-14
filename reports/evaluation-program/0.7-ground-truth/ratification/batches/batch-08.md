# Batch 08: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-062

- Finding: queue-fingerprint:32ab922c2d3a16d59d801ee7b1bd10bba13a9f00906cc89ed081ba3695f28e1e
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-elixir.js:281](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-elixir.js#L281)
- Source role: SYNTAX_HIGHLIGHTER_LANGUAGE_DATA
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like token is part of syntax-highlighting language data, not an authentication secret. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like token is part of syntax-highlighting language data, not an authentication secret.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-063

- Finding: queue-fingerprint:fdfb16fab30871c3b9538f4accfcc57592f2c75bd593932f72baf06da07177fe
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-handlebars.js:1120](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-handlebars.js#L1120)
- Source role: SYNTAX_HIGHLIGHTER_LANGUAGE_DATA
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like token is part of syntax-highlighting language data, not an authentication secret. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like token is part of syntax-highlighting language data, not an authentication secret.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-064

- Finding: queue-fingerprint:c7bb5d300391d3e462258e3db8aa88c3732f97b96be3b77717c408a95bf59e2f
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-html_ruby.js:576](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-html_ruby.js#L576)
- Source role: SYNTAX_HIGHLIGHTER_LANGUAGE_DATA
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like token is part of syntax-highlighting language data, not an authentication secret. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like token is part of syntax-highlighting language data, not an authentication secret.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-065

- Finding: queue-fingerprint:0e6a9d2a994be041d5155e5572903601d559725ac19a5f313897cc1550669d0a
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-jade.js:1224](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-jade.js#L1224)
- Source role: SYNTAX_HIGHLIGHTER_LANGUAGE_DATA
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like token is part of syntax-highlighting language data, not an authentication secret. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like token is part of syntax-highlighting language data, not an authentication secret.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-066

- Finding: queue-fingerprint:e1a103f6f0b3f31c87ea1ddc68f8901e671b0d6fe3b0f536e4e2c1f1d753fe41
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-markdown.js:1763](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-markdown.js#L1763)
- Source role: SYNTAX_HIGHLIGHTER_LANGUAGE_DATA
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like token is part of syntax-highlighting language data, not an authentication secret. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like token is part of syntax-highlighting language data, not an authentication secret.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-067

- Finding: queue-fingerprint:97db1291c73f71d96b1110429f3381a594bfea1ed45ca18638719c35c211e427
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-twig.js:99](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-twig.js#L99)
- Source role: SYNTAX_HIGHLIGHTER_LANGUAGE_DATA
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like token is part of syntax-highlighting language data, not an authentication secret. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like token is part of syntax-highlighting language data, not an authentication secret.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-009

- Finding: FUSE001:vendor/cloud.google.com/go/auth/credentials/internal/externalaccount/aws_provider.go:53
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [GoogleContainerTools/skaffold / vendor/cloud.google.com/go/auth/credentials/internal/externalaccount/aws_provider.go:53](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/cloud.google.com/go/auth/credentials/internal/externalaccount/aws_provider.go#L53)
- Source role: VENDORED_OR_THIRD_PARTY_SOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like match is an AWS security-token header/field name in vendored authentication code; no credential value is embedded at this location. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like match is an AWS security-token header/field name in vendored authentication code; no credential value is embedded at this location.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-014

- Finding: FUSE001:vendor/go.lsp.dev/protocol/semantic_token.go:56
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [GoogleContainerTools/skaffold / vendor/go.lsp.dev/protocol/semantic_token.go:56](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/vendor/go.lsp.dev/protocol/semantic_token.go#L56)
- Source role: VENDORED_OR_THIRD_PARTY_SOURCE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The token-like term is part of a vendored language-server semantic-token protocol definition, not a credential. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The token-like term is part of a vendored language-server semantic-token protocol definition, not a credential.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-134

- Finding: queue-fingerprint:fe7ae229282ff4654cb552c2e78a08c43c64917e2b26e51f76fad1cd9e6ff1b9
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [softprops/action-gh-release / __tests__/util.test.ts:323](https://github.com/softprops/action-gh-release/blob/5b67e0445579dbbc73123f98adabbb4d44389730/__tests__/util.test.ts#L323)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like literal is in a test/helper fixture; no live credential or production use is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like literal is in a test/helper fixture; no live credential or production use is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-018

- Finding: queue-fingerprint:c221cae1b204a421019ee059d241573abbfc812486142b1ce7e92ccf9c2af714
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [Termix-SSH/Termix / src/backend/tests/database/routes/host-normalizers.test.ts:269](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/tests/database/routes/host-normalizers.test.ts#L269)
- Source role: TEST_EXAMPLE_OR_FIXTURE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like literal is in a test/helper fixture; no live credential or production use is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like literal is in a test/helper fixture; no live credential or production use is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-019

- Finding: queue-fingerprint:25d52513f511627bfd9919c8042a61a4a9d8538ab2b0ceb0bc2c80af0cad8203
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [Termix-SSH/Termix / src/backend/tests/plugins/sandbox/bridge-handlers.test.ts:105](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/tests/plugins/sandbox/bridge-handlers.test.ts#L105)
- Source role: TEST_EXAMPLE_OR_FIXTURE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like literal is in a test/helper fixture; no live credential or production use is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like literal is in a test/helper fixture; no live credential or production use is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-020

- Finding: queue-fingerprint:4a45f32b7e807842bb1052363d7f258a7f2ad00171f21597701e78d7ad84daaf
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [Termix-SSH/Termix / src/backend/tests/plugins/security/credential-shapes.test.ts:34](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/tests/plugins/security/credential-shapes.test.ts#L34)
- Source role: TEST_EXAMPLE_OR_FIXTURE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like literal is in a test/helper fixture; no live credential or production use is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like literal is in a test/helper fixture; no live credential or production use is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-021

- Finding: queue-fingerprint:7ac2e579d86d365da080fe5916de74e1c01f0b3c8cbcb4b9094964ce6791792e
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [Termix-SSH/Termix / src/backend/tests/upgrade/protocol-auth-migration.test.ts:140](https://github.com/Termix-SSH/Termix/blob/c43f799d72db2253b24568cc581cf95b8a7a18c3/src/backend/tests/upgrade/protocol-auth-migration.test.ts#L140)
- Source role: TEST_EXAMPLE_OR_FIXTURE
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like literal is in a test/helper fixture; no live credential or production use is established. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like literal is in a test/helper fixture; no live credential or production use is established.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-142

- Finding: queue-fingerprint:f795560f77677a3c50b3b5122e611261b96b9d8a3b6c98576cbb831578f5923f
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [yt-dlp/yt-dlp / yt_dlp/extractor/hotstar.py:27](https://github.com/yt-dlp/yt-dlp/blob/72a28cf0ef9e4d7a73af4baaa8c33fce63f6c3a5/yt_dlp/extractor/hotstar.py#L27)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The credential-like token is service/extractor protocol metadata in source code, not a stored credential value. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The credential-like token is service/extractor protocol metadata in source code, not a stored credential value.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched value is live credential material, its source/control, production inclusion, and runtime use are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-042

- Finding: FUSE002:tlsconfig/testkey.pem:1
- Rule: FUSE002 1.1.0
- Reported severity: high
- Pinned source: [cloudflare/cloudflared / tlsconfig/testkey.pem:1](https://github.com/cloudflare/cloudflared/blob/b32699aad6a882b282aafc9d73a914f47f3232ec/tlsconfig/testkey.pem#L1)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The PEM file is explicitly named testkey.pem and is under the pinned TLS test configuration tree; no production use is shown. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The PEM file is explicitly named testkey.pem and is under the pinned TLS test configuration tree; no production use is shown.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether the matched marker is an actual private-key payload or only a sample/parser/text marker, key reuse, and production inclusion are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
