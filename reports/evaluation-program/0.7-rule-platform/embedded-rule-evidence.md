# ESP-IDF rule evidence

## Scope

The bundled `vigil.esp-idf` pack evaluates selected Kconfig-style files as text. Its six facts describe explicit `y`, `n`, not-set, missing, conflicting, or unsupported observations. Two same-file composites emit candidate findings when the declared evidence resolves to TRUE. The fixture set is synthetic and covers positive, negative, contextual, and malformed inputs. No firmware image was built and no physical device was provisioned or tested.

## Implemented rules

| Rule | Configuration evidence | Interpretation and limit |
| --- | --- | --- |
| `FACT-SECURE-BOOT` | `CONFIG_SECURE_BOOT` | Records an explicit configuration state. It does not establish the bootloader, signed image, or eFuse state on a device. |
| `FACT-FLASH-ENCRYPTION` | `CONFIG_SECURE_FLASH_ENC_ENABLED` | Records the selected configuration. It does not establish encrypted flash or provisioning. |
| `FACT-FLASH-ENCRYPTION-DEVELOPMENT-MODE` | `CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT` | Records the configured development mode; the composite also requires flash encryption enabled in the same file. |
| `FACT-JTAG-ALLOWED` | `CONFIG_SECURE_BOOT_ALLOW_JTAG` | Records the selected debug option. The Kconfig reference warns that it negates flash-encryption protections and some Secure Boot protections when the relevant features are enabled. |
| `FACT-TLS-SKIP-VERIFY-DEFAULT` | `CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY` | Records the default option only. ESP-TLS behavior also depends on whether the application supplies another verification method. |
| `FACT-TLS-INSECURE-OPTIONS` | `CONFIG_ESP_TLS_INSECURE` | Records the selected option and does not infer the calling application's verification behavior. |
| `ESP-JTAG-WITH-SECURITY` | JTAG allowed and Secure Boot or flash encryption enabled in one file | Emits a medium-severity configuration candidate. It is not evidence of deployed device state or physical JTAG access. |
| `ESP-FLASH-ENCRYPTION-DEVELOPMENT-MODE` | Flash encryption enabled and development mode selected in one file | Emits a medium-severity configuration candidate. It is not evidence that a device was provisioned with development-mode eFuses. |

## Primary documentation reviewed

- [ESP-IDF configuration options reference](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/kconfig-reference.html), including the `CONFIG_SECURE_BOOT_ALLOW_JTAG` description.
- [Secure Boot v2](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/secure-boot-v2.html).
- [Flash Encryption](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/flash-encryption.html), including the difference between development and release configuration and device eFuse state.
- [ESP-TLS](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/protocols/esp_tls.html), including the skip-verification option and other application-level verification methods.
- [Security feature enablement workflows](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/security-features-enablement-workflows.html).

The pack's individual rule references are also recorded in `src/vigil_fuse/rule_packs/packs/esp_idf_core.toml`. Kconfig values and behavior vary with target and ESP-IDF version; these rules do not claim one configuration applies to every chip family or release.

## Deferred rules

OTA safety, NVS encryption, and provisioning security were researched but are not represented as findings in this pack. OTA conclusions depend on partition layout and update flow. NVS encryption can depend on the selected encryption scheme, key partition, flash-encryption configuration, and device provisioning. Protocomm provides several security versions and transport choices, including an explicitly unsecured mode; a useful finding needs context about the enabled version and the application path. These require more complete project or build evidence than the current same-file Kconfig facts provide.

Build inclusion and cross-file/component correlation are deferred. Schema 1.0 has only `same_file` scope, so settings from separate files cannot combine. A selected source option may differ from the configuration used for a particular release build. Source presence, build inclusion, runtime execution, device provisioning, and external reachability remain separate claims.

Zephyr and U-Boot packs are also deferred. This increment validates the reusable pack format and one bounded ESP-IDF domain; it does not claim ecosystem coverage for those platforms.
