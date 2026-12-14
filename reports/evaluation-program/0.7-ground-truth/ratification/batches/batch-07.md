# Batch 07: 15 packets

Progress at this export: 0/150 reviewed.
The order puts all P2-suspected occurrences first, then the remaining packets by
preliminary disposition and deterministic rule/source ordering. These are not decisions.

## FUSE-REVIEW-127

- Finding: FUSE-SW001:src/python/pants/util/contextutil_test.py:84
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [pantsbuild/pants / src/python/pants/util/contextutil_test.py:84](https://github.com/pantsbuild/pants/blob/5f530cec5ce6fb62719cf610705fa7b3e2dac027/src/python/pants/util/contextutil_test.py#L84)
- Source role: PYTHON_UNIT_TEST
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The shell-enabled subprocess call is in a Python unit-test helper; the record does not show attacker-controlled input or deployed execution. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The shell-enabled subprocess call is in a Python unit-test helper; the record does not show attacker-controlled input or deployed execution.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-032

- Finding: FUSE-SW001:tools/make_width_tables.py:22
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [Textualize/rich / tools/make_width_tables.py:22](https://github.com/Textualize/rich/blob/3a109ccdffe5b2d0e30684a304fbd388e99ce57b/tools/make_width_tables.py#L22)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The shell-enabled calls are in a code-generation utility; the inspected command structure is fixed and does not establish attacker-controlled command text. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The shell-enabled calls are in a code-generation utility; the inspected command structure is fixed and does not establish attacker-controlled command text.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-033

- Finding: FUSE-SW001:tools/make_width_tables.py:53
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [Textualize/rich / tools/make_width_tables.py:53](https://github.com/Textualize/rich/blob/3a109ccdffe5b2d0e30684a304fbd388e99ce57b/tools/make_width_tables.py#L53)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The shell-enabled calls are in a code-generation utility; the inspected command structure is fixed and does not establish attacker-controlled command text. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The shell-enabled calls are in a code-generation utility; the inspected command structure is fixed and does not establish attacker-controlled command text.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-139

- Finding: queue-fingerprint:1b98f688112d2c38541dce30bc2dba5ad35582f34ccae1e58bcb30be1cb824ae
- Rule: FUSE-SW001 1.0.0
- Reported severity: medium
- Pinned source: [xi-editor/xi-editor / rust/compile_size_compare.py:118](https://github.com/xi-editor/xi-editor/blob/a2dea3059312795c77caadc639df49bf8a7008eb/rust/compile_size_compare.py#L118)
- Source role: APPLICATION_OR_TOOL_SOURCE_ROLE_NOT_ESTABLISHED
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The shell-enabled call is a fixed compiler-size helper command; no attacker-controlled command content is shown. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The shell-enabled call is a fixed compiler-size helper command; no attacker-controlled command content is shown.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether command data can be attacker-controlled, whether the code runs in the relevant deployment, and the command trust boundary are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-038

- Finding: FUSE-SW002:its/environments/fedora-jdk8/Dockerfile:18
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [apache/maven / its/environments/fedora-jdk8/Dockerfile:18](https://github.com/apache/maven/blob/a75bf9131b9728971b5ce62b8e818b9010373d11/its/environments/fedora-jdk8/Dockerfile#L18)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The mutable image tag is in a Maven integration-test environment Dockerfile; production image use is not shown. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The mutable image tag is in a Maven integration-test environment Dockerfile; production image use is not shown.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-004

- Finding: FUSE-SW002:examples/grpc-e2e-tests/cloud-spanner-bootstrap/Dockerfile:10
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [GoogleContainerTools/skaffold / examples/grpc-e2e-tests/cloud-spanner-bootstrap/Dockerfile:10](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/examples/grpc-e2e-tests/cloud-spanner-bootstrap/Dockerfile#L10)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-005

- Finding: FUSE-SW002:examples/grpc-e2e-tests/service/Dockerfile:10
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [GoogleContainerTools/skaffold / examples/grpc-e2e-tests/service/Dockerfile:10](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/examples/grpc-e2e-tests/service/Dockerfile#L10)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-006

- Finding: FUSE-SW002:integration/examples/grpc-e2e-tests/cloud-spanner-bootstrap/Dockerfile:10
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [GoogleContainerTools/skaffold / integration/examples/grpc-e2e-tests/cloud-spanner-bootstrap/Dockerfile:10](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/integration/examples/grpc-e2e-tests/cloud-spanner-bootstrap/Dockerfile#L10)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-007

- Finding: FUSE-SW002:integration/examples/grpc-e2e-tests/service/Dockerfile:10
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [GoogleContainerTools/skaffold / integration/examples/grpc-e2e-tests/service/Dockerfile:10](https://github.com/GoogleContainerTools/skaffold/blob/9504a7c4464a384c677130081fd1f56c57e6c37f/integration/examples/grpc-e2e-tests/service/Dockerfile#L10)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The mutable image tag is in an example/integration-test Dockerfile, not a demonstrated product image build.
- Raw evidence: RAW_RECORD_MATCHED
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-126

- Finding: queue-fingerprint:9172b864de1d21419388865ad33b351c19a7df6ab90f61bfd0813b0796190ea2
- Rule: FUSE-SW002 1.0.0
- Reported severity: low
- Pinned source: [nektos/act / pkg/runner/testdata/localdockerimagetest_/Dockerfile:1](https://github.com/nektos/act/blob/9ae6f10002ba61c3af7112d2a2df1458e22d872a/pkg/runner/testdata/localdockerimagetest_/Dockerfile#L1)
- Source role: CONTAINER_BUILD_CONFIGURATION
- Preliminary: LIKELY_FALSE_POSITIVE / HIGH
- Preliminary rationale: The mutable image tag is in nektos/act testdata, a local Docker test fixture. This is a likely false positive for a production-vulnerability interpretation, not proof that the surrounding project is secure.
- Source observation: The mutable image tag is in nektos/act testdata, a local Docker test fixture.
- Raw evidence: SOURCE_CONTEXT_ONLY
- Applicability: build UNKNOWN; configuration UNKNOWN; runtime UNKNOWN
- Case-specific unknowns:
  - Whether this Dockerfile is used to build or publish a deployed image, and the impact of a mutable tag in that workflow, are unknown.
- Detector triage: NONE.
- Human decision: UNREVIEWED. Record one explicit decision with the single-packet command.

## FUSE-REVIEW-037

- Finding: queue-fingerprint:0eeecc423618dcd36bd760f77cb3ff582b84660804543a67596a63a103c280ac
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [actions/actions-runner-controller / charts/gha-runner-scale-set-experimental/tests/autoscaling_runner_set_resource_meta_omission_test.yaml:289](https://github.com/actions/actions-runner-controller/blob/eca1a62a7fbe50bb1b21ba55fe923bde653c6f9e/charts/gha-runner-scale-set-experimental/tests/autoscaling_runner_set_resource_meta_omission_test.yaml#L289)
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

## FUSE-REVIEW-001

- Finding: queue-fingerprint:2bdbba4593cffc9d04ab36efc73a59e530911b752b1d85e8d30d1d205867d5ce
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [C4illin/ConvertX / tests/pages/helpers/app.ts:121](https://github.com/C4illin/ConvertX/blob/6c4e3eca96b831efae1932bcd77bc9914e514bd4/tests/pages/helpers/app.ts#L121)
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

## FUSE-REVIEW-059

- Finding: queue-fingerprint:b438a50dad88bf64c0e0c439dda1268de7e5efaf5a49554a25ea1e9c784f4d12
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-asciidoc.js:60](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-asciidoc.js#L60)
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

## FUSE-REVIEW-060

- Finding: queue-fingerprint:6f3ca02855b27eda7e62878660c3b363d0533a36f26969072982fa5b12f4fdde
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-cirru.js:27](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-cirru.js#L27)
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

## FUSE-REVIEW-061

- Finding: queue-fingerprint:6e5c9e6904ee4253e30310e6a36dbd93de9d2fa5df5caec32b68e623e404ba35
- Rule: FUSE001 1.9.0
- Reported severity: medium
- Pinned source: [dianping/cat / cat-home/src/main/webapp/assets/js/editor/mode-dockerfile.js:56](https://github.com/dianping/cat/blob/e815e74d4c2dd74edac831241f1253fcc7d25381/cat-home/src/main/webapp/assets/js/editor/mode-dockerfile.js#L56)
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

## Recording a decision

Use scripts/record_field_ratification.py for one packet ID at a time. The index, CSV, summary, and cards are refreshed from the explicit record.
