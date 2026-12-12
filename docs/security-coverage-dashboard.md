# FUSE security coverage evaluation

Dataset: `fuse-controlled-coverage-v1`; FUSE `0.7.0rc1`.
Synthetic and controlled fixtures only. This is engineering telemetry, not a field-accuracy claim.

| Cases | Pass | Fail | False positive | False negative | Abstain | Unsupported | Not analyzed | Partial |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 76 | 58 | 0 | 0 | 0 | 17 | 1 | 0 | 56 |

| Class | Status | Maturity | Cases | Pass | Fail | Abstain |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| hardcoded_credentials | SUPPORTED | 2 | 3 | 3 | 0 | 0 |
| private_key_material | SUPPORTED | 1 | 2 | 2 | 0 | 0 |
| tls_verification_bypass | SUPPORTED | 2 | 2 | 2 | 0 | 0 |
| plaintext_http | SUPPORTED | 1 | 2 | 2 | 0 | 0 |
| plaintext_mqtt | SUPPORTED | 1 | 2 | 2 | 0 | 0 |
| esp_idf_boot_validation | PARTIAL | 2 | 2 | 2 | 0 | 0 |
| esp_idf_deep_sleep_validation | PARTIAL | 2 | 2 | 2 | 0 | 0 |
| python_subprocess_shell_true | SUPPORTED | 2 | 2 | 2 | 0 | 0 |
| docker_mutable_image_tag | SUPPORTED | 1 | 2 | 2 | 0 | 0 |
| docker_privileged_user | NOT_SUPPORTED | 0 | 0 | 0 | 0 | 0 |
| python_unsafe_yaml | SUPPORTED | 2 | 5 | 5 | 0 | 0 |
| python_dynamic_eval | PARTIAL | 1 | 2 | 2 | 0 | 0 |
| general_command_injection | PARTIAL | 2 | 0 | 0 | 0 | 0 |
| java_command_injection | NOT_SUPPORTED | 0 | 0 | 0 | 0 | 0 |
| dependency_vulnerability_matching | REQUIRES_EXTERNAL_ANALYZER | 2 | 0 | 0 | 0 | 0 |
| git_history_secret_detection | REQUIRES_EXTERNAL_ANALYZER | 1 | 0 | 0 | 0 | 0 |
| iac_misconfiguration | REQUIRES_EXTERNAL_ANALYZER | 1 | 0 | 0 | 0 | 0 |
| cpp_semantic_flows | EXPERIMENTAL | 2 | 0 | 0 | 0 | 0 |
| binary_security_observations | EXPERIMENTAL | 2 | 0 | 0 | 0 | 0 |
| firmware_inventory_and_rootfs | PARTIAL | 2 | 0 | 0 | 0 | 0 |
| hardware_debug_exposure | EXPERIMENTAL | 2 | 0 | 0 | 0 | 0 |
| rtl_structural_security | EXPERIMENTAL | 1 | 0 | 0 | 0 | 0 |
| cicd_workflow_security | PARTIAL | 2 | 0 | 0 | 0 | 0 |
| sql_injection | PARTIAL | 2 | 3 | 2 | 0 | 0 |
| path_traversal | NOT_SUPPORTED | 0 | 0 | 0 | 0 | 0 |
| unsafe_deserialization | NOT_SUPPORTED | 0 | 0 | 0 | 0 | 0 |
| ssrf | NOT_SUPPORTED | 0 | 0 | 0 | 0 | 0 |
| xxe | NOT_SUPPORTED | 0 | 0 | 0 | 0 | 0 |
| authorization_logic | NOT_SUPPORTED | 0 | 0 | 0 | 0 | 0 |
| runtime_exploitability | REQUIRES_RUNTIME_EVIDENCE | 0 | 0 | 0 | 0 | 0 |
| matlab_command_injection | PARTIAL | 1 | 27 | 17 | 0 | 10 |
| matlab_dynamic_code_evaluation | PARTIAL | 1 | 20 | 13 | 0 | 7 |

## Coverage changes
No previous coverage snapshot was supplied; changes remain unknown.

Curated false-positive interpretation controls: 1.
Known false-negative or unsupported-gap cases: 1.

A missing native signal for an unsupported language is reported as unsupported, not as a clean result.

Architecture and controlled fixture telemetry. It does not measure field accuracy, precision, recall, exploitability, or comprehensive repository coverage.

## Tiered research evaluation

Controlled synthetic, internal regression, historical real-world, and live public repository results are kept separate in the [tiered evaluation dashboard](evaluation-program-dashboard.md).
