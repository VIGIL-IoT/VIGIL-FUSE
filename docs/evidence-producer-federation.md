# Evidence producer federation

The evidence producer federation is an experimental FUSE-owned routing and execution bridge for selected existing optional analyzers. FUSE retains normalization, coverage, provenance, applicability, correlation, policy, and unknown-state interpretation. A producer contributes evidence to a reviewable FUSE finding; its severity or verdict does not become FUSE truth.

The initial federation snapshot recorded below was built from `origin/main` at `4afc396`, with local merge commit `bf0f833` and `origin/main` at `f1c5086`. Profile-to-adapter execution was in place for migrated existing adapters, and Trivy filesystem SCA could use an explicitly supplied local cache. Controlled synthetic runs through the envelope for Semgrep, Trivy IaC and secrets, Gitleaks history, and Syft inventory are recorded below. Those findings and checks are historical evidence, not the current validation state.

## Current validation status (2026-12-10)

The current campaign adds an experimental, opt-in SSLyze producer through the separate `validate` command. It accepts one explicit HTTPS origin, requires an exact short-lived target authorization, uses only a digest-pinned local image, and does not change the normal passive `scan` path. Parser, authorization, policy, artifact, schema, and evidence-graph behavior have fixture coverage. See [authorized active validation](active-validation.md) for commands and limitations.

The Windows host has the Docker CLI installed, but `docker info` could not reach the Docker Desktop daemon on 2026-12-10. No SSLyze image digest was verified locally and no endpoint was contacted. SSLyze is not live validated. Nmap, ZAP, and Nuclei active producers remain deferred. Current hosted-check and merge state is available from the repository pull request rather than duplicated here.

## Contract and report behavior

Producer contract schema `0.1` records producer identity and type, capability, execution mode, target identity and digest, tool/configuration identity, status, coverage, bounded references to normalized findings and artifacts, limitations, sandbox metadata, and FUSE provenance. Raw analyzer output is not a producer evidence record. Existing adapters must validate and normalize input before FUSE builds this envelope. Start timestamps and elapsed-time metadata are not yet recorded.

Statuses remain distinct: `completed`, `partial`, `unavailable`, `unsupported`, `failed`, `timeout`, `blocked`, and `skipped`. None means clean. A completed run with omitted or invalid finding references becomes partial. A missing tool or failed launch cannot claim that sandbox controls were applied.

Report schema `1.19` includes `producer_federation` with the selected profile, bounded routes, and actual producer runs. `scan --plan --producer-profile ...` emits `plan_only: true` and starts no analyzer. A scan without `--plan` invokes selected routes for which the required adapter and sandbox inputs are available. Each selected route must have a corresponding run; failed, skipped, unavailable, unsupported, and partial results remain explicit. Existing analyzer results outside a capability's allowed mode remain in the legacy analyzer coverage and findings, but are not represented as producer runs. Text reports show route status, actual run status, version, coverage, sandbox claims, and limitations. SARIF remains the finding interchange; the canonical federation envelope is in FUSE JSON and text reports.

When a producer reference points to a FUSE finding, FUSE checks finding ID, fingerprint, rule, path, and line before adding an evidence-graph edge. Every run must include one coverage record for its capability, with a status that matches the run. The row partitions `findings_observed` exactly into referenced and omitted counts; completed coverage cannot contain omissions. Imported envelopes with duplicate coverage capabilities or inconsistent counts are rejected. Producer identity, capability, and execution mode must also match the producer registry. Trivy IaC and image references are separated by their adapter rule identity, while the public finding analyzer label remains compatible. Run, coverage, limitation, route, and artifact-hash nodes retain provenance. Graph import records artifact paths as metadata and does not open them. Because imported reports are not authenticated, producer-to-artifact edges are marked `ASSERTED` and retain the report identity as provenance; this records the report's claim, not verified artifact ownership. Build, firmware, and hardware facts keep their own evidence and unknown states.

JSON and text reports sanitize analyzer detail, remove terminal and bidi controls, and cap the field at 512 characters. Filesystem failures in analyzer adapters report the exception type without copying the exception string, which can contain local paths.

## Profiles

`--producer-profile` selects opt-in adapter execution and routing. The existing FUSE `--profile` continues to select source discovery and rules. Profiles only invoke adapters already supported by FUSE and do not install tools, pull images, or broaden discovery scope.

| Producer profile | Requested capabilities | Cost intent |
| --- | --- | --- |
| `standard` | Source patterns, dependency inventory and advisories, IaC, current-tree secrets | Low to medium; no high-cost semantic or firmware engines |
| `deep-source` | Standard plus semantic source flow | High-cost interprocedural evidence when an active producer is available |
| `binary` | Binary metadata and call graph | One selected binary or firmware image |
| `firmware` | Firmware signatures, binary metadata, call graph | Binwalk and Ghidra roles remain distinct |
| `deep-firmware` | Root filesystem, deep firmware evidence, call graph | EMBA remains unavailable until a bounded runner is implemented |
| `history` | Standard plus Git-history secrets | History evidence remains separate and redacted |
| `full` | Target-aware union of eligible capabilities | Never means every installed tool; high-cost routing requires explicit selection |

A route may be selected, unavailable, unsupported, or blocked by policy. In execution reports, a selected route has an execution state and a matching run. Profiles avoid duplicate default SCA work: Trivy is preferred for filesystem SCA when a local database cache is supplied; Syft and OSV-Scanner are retained as fallbacks or explicit corroborators. Disagreement is preserved rather than voted away.

Imported routes must match both producer capability registration and the capability's accepted route list. The `fallback` flag must match the capability preference order. `selected` and `unavailable` routes also require a registered execution mode that supports that capability. Planned or import-only capabilities can remain `unsupported`, and `blocked_by_policy` can record a requested mode that the producer cannot use; neither status claims that the producer ran. Plan reports keep `plan_only: true`; execution reports set it false and require a matching producer, capability, and execution-mode run for every selected route.

## Current producer support matrix

The license column reflects GitHub's repository license metadata checked on 2026-12-04. Repository metadata does not cover every database, ruleset, binary, service, or product term. FUSE does not vendor these tools or detection content.

| Producer | Intended capability | Current FUSE integration | Upstream repository license |
| --- | --- | --- | --- |
| [Joern](https://github.com/joernio/joern) | Deep source semantic flow and CPG evidence | Strict normalized import path exists; a live FUSE runner is not implemented. `deep-source` remains unavailable or import-only. | Apache License 2.0 |
| [Semgrep CE](https://github.com/semgrep/semgrep) | Broad source patterns with explicit local rules | Host adapter plus digest-pinned Docker execution. Docker mode disables networking, mounts the target read-only, and mounts external rules read-only. FUSE rejects `extends` so registry rules are not fetched. | GNU LGPL v2.1 |
| [Trivy](https://github.com/aquasecurity/trivy) | IaC, current-tree secrets, local images, dependency inventory and advisories | Existing bounded adapters cover selected IaC, secret, local-image, and filesystem SCA paths. SCA uses `--offline-scan`, disables database updates, and mounts only the explicitly supplied cache read-only. Advisory coverage remains partial until database freshness and live output are validated. Syft/OSV remain fallbacks. | Apache License 2.0 |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Compiled binary functions, calls, and references | Existing opt-in Headless adapter; federation mapping has fixture coverage, while a controlled live run through the new envelope is pending. Host-only. | Apache License 2.0 |
| [EMBA](https://github.com/e-m-b-a/emba) | Deep firmware and root-filesystem evidence | No FUSE-managed runner yet. Do not execute from the `deep-firmware` plan. | GNU GPL v3.0 |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Git-history secrets | Existing optional history adapter preserves redaction and partial shallow-history coverage. Live validation of the new envelope is pending. | MIT License |
| [Binwalk](https://github.com/ReFirmLabs/binwalk) | Firmware signature identification | Existing opt-in identification only; the current FUSE path does not extract firmware. | MIT License |
| [Syft](https://github.com/anchore/syft) | Component inventory | Existing fallback and explicit inventory adapter. | Apache License 2.0 |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Advisory matching | Existing advisory adapter. Network access is explicit; strict no-network mode is supported. | Apache License 2.0 |
| [CodeQL](https://github.com/github/codeql) | Imported or selected semantic evidence | Existing optional database/SARIF workflow remains separate; review chosen distribution terms independently. | Repository metadata lists MIT; product terms may differ |
| [LIEF](https://github.com/lief-project/LIEF) | Bounded binary structure metadata | Existing optional metadata support; complements Ghidra. | Apache License 2.0 |
| [SSLyze](https://github.com/nabla-c0d3/sslyze) | Explicitly authorized TLS protocol observation for one HTTPS origin | Separate experimental `validate` command; digest-pinned Docker image, exact-scope authorization, fixture-tested parser and graph import. No local image digest or controlled endpoint execution was available for live validation. | GNU AGPL v3.0 |

The [REA repository](https://github.com/morluto/rea) is a development aid only and is not a FUSE dependency. Its executable was not found on `PATH` during the 2026-12-04 environment check. REA was not needed because existing FUSE adapters and official repository interfaces provided the relevant contracts. The [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill) repository was cloned for the requested audit; its methodology is not part of scans or package installation.

## Execution and trust boundaries

- Installing FUSE does not install a producer. Profile scans do not pull images or download rules. A selected route starts only the existing adapter whose requirements are available.
- Trivy filesystem SCA requires `--producer-profile` and `--trivy-cache-dir`; the cache is mounted read-only, network access is disabled, and database updates are skipped. Missing cache leaves Trivy SCA unavailable and permits registered Syft/OSV fallbacks.
- Container adapters use user-supplied local images. FUSE does not pull missing images. Network access remains disabled unless an existing adapter's explicit network option is selected.
- Host execution is not an OS sandbox and can access resources available to the current user. Docker controls apply only to existing paths that use the Docker analyzer runner.
- `doctor` reports host binary presence, version-probe outcome, FUSE adapter status, adapter test status, live validation status, capabilities, and sandbox requirements as separate facts. PATH presence alone never establishes an adapter or live readiness.
- Analyzer output, findings, paths, and artifacts are untrusted. Existing adapters enforce their own byte, count, path, and schema bounds. The producer envelope stores normalized references, not raw output. Secret-producing adapters must preserve redaction.
- No producer may run project scripts because a manifest mentions them. Firmware and binaries remain static inputs; static references do not imply runtime execution.

### Doctor readiness stages

Text and JSON doctor output preserve the existing `availability` and `integration` fields and add `readiness_stages`, `summary_status`, `capability_execution_modes`, `sandbox_requirements`, and `sandbox_requirement` for each producer.

The `readiness_stages` object distinguishes:

- `binary`: `BINARY_PRESENT` or `NOT_FOUND`. Python packages such as LIEF are reported in the separate `package` stage.
- `version_probe`: `VERSION_PROBED`, `VERSION_PROBE_FAILED`, or `NOT_PROBED`.
- `adapter`: `ADAPTER_AVAILABLE` for active or import-only FUSE support, otherwise `BLOCKED`.
- `adapter_validation`: `ADAPTER_VALIDATED` when FUSE has an active or import-only adapter with contract tests, otherwise `NOT_VALIDATED`. This describes repository validation evidence and does not mean tests ran during `doctor`.
- `live_validation`: `LIVE_VALIDATION_PENDING` for active adapters. `BLOCKED` means the live producer runner is not implemented, as with Joern's import-only role or EMBA's planned role.

`summary_status` is derived conservatively. An active adapter without a host executable or package is `BLOCKED`; a found executable or package whose version probe fails is `BINARY_PRESENT` or `PACKAGE_PRESENT`, respectively; an active adapter with a confirmed version and contract tests is `ADAPTER_VALIDATED`. Import-only roles can summarize as `ADAPTER_VALIDATED` for the import path while their live stage remains `BLOCKED`. An executable or version probe never implies `LIVE_VALIDATED`. Doctor does not run analyzers or inspect per-scan Docker images, so controlled live results remain a scan-report fact and are not inferred here.

`capability_execution_modes` lists registered modes per capability. `sandbox_requirements` summarizes whether Docker, host execution, or import-only operation applies. The producer-level `sandbox_requirement` calls out mixed requirements and explains that host execution is not an OS sandbox.

## Synthetic evidence fixture

`tests/fixtures/producer-federation/` includes inert source, package metadata, IaC, a placeholder environment file, compilation-database data, short non-runnable binary and firmware byte sequences, and a synthetic KiCad netlist. The test builds a normalized Semgrep-shaped record, joins it to a FUSE finding by exact identity, and places that finding in a graph with build-inclusion and hardware-topology evidence. The fixture proves contract and graph plumbing only. It does not run an analyzer or measure detection quality.

## Validation and remaining gates

On 2026-12-05, the Windows `PATH` check found no Joern, Semgrep, Trivy, EMBA, Gitleaks, Binwalk, Syft, OSV-Scanner, or REA executable. Docker images were later used for controlled synthetic federation runs. These results do not establish detection quality on representative projects or external image publisher provenance. Trivy filesystem SCA remains unvalidated because no local vulnerability database was supplied. Historical adapter tests and upstream integration records do not substitute for controlled live runs through the federation envelope.

### Controlled Semgrep validation

- FUSE commit: `eb28d85b5d7ccb333642caffedc3cc23e9ccba56`. The working tree was modified; its validation snapshot SHA-256 was `61bf7e655807e0bf880e8fe5ea97b706cae7fb22fc91eef58acb97612cee8e13`.
- Producer: Semgrep CE `1.188.0`, `source.pattern`, Docker mode. The locally built validation image digest was `sha256:db4d39ac5ccf462d81ed20671b731508ac1f9736a048d2ba1456b43d096dc365`. It was built from Python base image digest `sha256:fd95fa221297a88e1cf49c55ec1828edd7c5a428187e67b5d1805692d11588db` and installed `semgrep==1.188.0`. The official publisher image could not be downloaded in this environment, so this run does not validate that publisher image.
- FUSE input manifest SHA-256: `a94effe3987bd8c6fac20370752ad093bf3922447c4f72114c814ed8ef1123ad`. The benign `input.c` fixture SHA-256 was `6f783974ba7b065f94fd034f80aa53afa0c51aafa353eb8f13f46661c595adea`; the local rules file SHA-256 was `6c6c52efa8fe53f333cc2beadabf39a604b13f165d31da96a921ddae327a5a01`.
- Execution used Docker Engine 28.5.1, `--network none`, read-only root and target, UID 65532, no Linux capabilities, no-new-privileges, 1 CPU, 1 GiB memory limit, 64 PIDs, and a 64 MiB temporary filesystem. FUSE measured 8.63 seconds; peak memory was not measured.
- FUSE recorded the Semgrep report version and one normalized candidate. Producer status was `partial` because file coverage is not independently verified. Other selected standard-profile routes were unavailable, so FUSE returned exit code 2 for incomplete coverage.
- Raw Semgrep JSON SHA-256: `65803c1c15fa8033f5c1beb39f7f2664216ccb706f79f0332bb653fb8738ed6a`. Normalized FUSE `findings.json` SHA-256: `e3480bfc1de249db0ba2209e6d383951af7407e0ec67af4e6ab45ecc621ab805`. The raw report remains outside the repository; the federation run schema does not yet serialize a raw-output digest.

This historical run validates only the Semgrep adapter and its selected federation route on that controlled fixture. The follow-up runs on merged source are recorded below.

### Follow-up controlled producer validations at merged source

All four runs below used FUSE source commit `bf0f83361e8dc6e06093dc7d4ab55b94962454af`, synthetic local targets, digest-pinned Docker analyzer images, and `--no-network`. Their findings and component hashes are normalized FUSE artifacts. Raw analyzer output was not persisted, so no raw-output hash is available. These fixtures validate route and evidence plumbing; they do not measure detection quality on real projects.

- **Semgrep CE 1.188.0**, `source.pattern`, Docker mode. The local validation image digest was `sha256:db4d39ac5ccf462d81ed20671b731508ac1f9736a048d2ba1456b43d096dc365`. The fixture SHA-256 was `416cbc8d015222c2c12e4dc95fa21505935855ff72e75f7c2c7c227718a3aa4a`; the rules SHA-256 was `b8ecbcc8bd18b857bde22fe030166108ec9723f42f00a344e1d7602a47d1ef7d`; and the input manifest SHA-256 was `0e8a8555492b59bec21777d80f10432f04f833a97caaa9814691e4fc8d64d566`. FUSE reported `partial` with one normalized finding because file coverage was not independently verified. The normalized `findings.json` SHA-256 was `f5303f0139ba95bad83c5aff4a7ef9cc4066402016ad4e51461c10d1af72b772`. This was a locally built validation image, not the official publisher image.
- **Trivy 0.77.0**, `iac.configuration` and `secret.current-tree`, Docker mode. The image digest was `sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`. FUSE reported both routes `partial`, with nine IaC findings and one secret finding, ten normalized findings total. The input manifest SHA-256 was `efe251d274d127064818e9d82eb9a2d265b5bfa88a314f6c7b0d17426cbf734c`. Input file hashes were `package.json` `acac347d7db93430eaa1282a4780dca1c243b04f1a258cb0ec2e5199b481b606`, `main.tf` `5f0a587d1f53199c70f83878e6dd6d52971fe4f4e843364eb8a4e57c1e88c82e`, and synthetic `credentials.env` `458cf710a1a6bfdd8cdd4020d774211bbc36fcb6713deed7d51bc2f4c0154fd02`. The normalized `findings.json` SHA-256 was `cb6cda017726fdda6ed2cfd042dd3d681f5ec1f34b3e6115dae134d4456591de`. No Trivy SCA cache or vulnerability database was supplied. The saved reports contain no raw synthetic credential value.
- **Gitleaks 8.30.1**, Git-history secrets, Docker mode. The image digest was `sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f`. The synthetic fixture commit was `e96726a28485380895475f5d6dbd81f2d00495d4`, tree `a08c8c6692ba89be1f697a0901e8730a2175feb6`, and fixture SHA-256 `0b0693146426d53ab03c983672dd377233191e8db4c34fee3994e561145dc638`. FUSE completed the route with one redacted finding; the exact synthetic token was absent from saved report files. The normalized history artifact SHA-256 was `2d0acdaadb4ac69e2e76d07f771c255ef`, and `findings.json` SHA-256 was `5a9b11992e37debca7e10efc02b21848eb248ed5660362e74bba665cdc0412ac`.
- **Syft 1.55.0**, component inventory, Docker mode. The image digest was `sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a`. The `requirements.txt` SHA-256 was `80478f949de05c3fb4b25202eaefc5d3984f9e8cee5788df334c821668c06689`. FUSE completed the route with two components and zero findings. The CycloneDX artifact SHA-256 was `1e4659f26e6e6e00070086ce81e971433c96460438223a7a13c819213e309255`; normalized `findings.json` SHA-256 was `3db505e71b5ad6b523ab6d0cfbf9c0f7446fa80c0beb02ce630b2552ac2b2ee0`.

The Linux/Python 3.12.10 full test suite passed on the unmodified merge commit in a bounded no-network Docker sandbox: 1,365 passed, 29 skipped, 326 subtests passed, and 78% statement coverage. The source snapshot came from `git archive` at the exact commit, with synthetic local Git metadata; the host worktree and `.git` common directory were not exposed.

The merge gate remains open until the outstanding host and managed-tool boundary facts are resolved, required hosted checks pass, and a representative routing evaluation records selected/skipped producers, statuses, coverage, unknowns, resource use, and limitations. Cloudflare `run-3` finalized incomplete with one deferred Syft provenance unit and two `needs_validation` leads. Later source follow-ups address the Syft claim semantics and relative `PATH` resolution, but the historical report remains unchanged and host-specific validation is still open. Both Cloudflare semantic validators and safe-open CLI validators passed; the CLI checks ran in a bounded, no-network Linux Docker container because the Windows Node runtime lacks the required open flags. The Codex Security diff review reported zero confirmed findings but covered 38 of 98 changed-file inventory entries and retained the same two leads. Performance measurements remain `NOT_MEASURED` for this campaign. See [architecture](architecture.md), [deep evidence](deep-engine.md), and [threat model](threat-model.md).

A follow-up source review found no cross-producer artifact source on the normal Syft scan path. It did find that an imported, unauthenticated report can label an arbitrary artifact as Syft output. Evidence-graph import now marks producer-to-artifact links `ASSERTED`, includes the imported report identity as provenance, and states that report authenticity and artifact contents were not verified. The graph preserves the claim without presenting it as verified ownership. Regression coverage constructs a Syft run that names `trivy-sca.json` and checks the resulting assertion semantics.

The implementation and regression-test snapshot passed the Linux/Python 3.12.10 full suite in a bounded no-network Docker sandbox: 1,366 passed, 29 skipped, and 326 subtests passed. The test snapshot was built from `git archive` at `bf0f833`, overlaid with the five modified tracked files, and given synthetic local Git metadata. The host worktree and common `.git` directory were not exposed. Documentation-only edits recorded this result afterward. This run did not recalculate coverage.

Analyzer child environments now remove empty and relative `PATH` entries, which could otherwise resolve helper commands from the scanned repository. A regression test observes the actual child environment. An isolated, no-network Docker probe ran the current history adapter against a synthetic one-commit repository containing an executable repository-local `git` sentinel while `PATH` began with `.`. Cached Gitleaks `v8.30.1` completed and the sentinel was not executed. The image digest was `sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f`. This is supplemental local evidence only: the pinned host release is `8.30.0`, and Windows host behavior and managed-tool directory trust remain unverified. The finalized Cloudflare run-3 report remains unchanged and incomplete.

After this PATH hardening, the complete suite and coverage threshold passed in bounded, no-network Linux Docker: 1,367 passed, 29 skipped, 326 subtests, and 78% total coverage. The test snapshot came from `git archive` at `bf0f833`, overlaid all seven modified tracked files, and used synthetic local Git metadata. The Windows worktree and common `.git` directory were not exposed. Pytest completed in 73.14 seconds; the coverage report exceeded the 75% CI threshold. The same source snapshot passed the security coverage check (76 cases, 58 passed, 1 explicitly unsupported), full Ruff check, Ruff format check (328 files), and mypy (164 source files).

Historical checkpoint (2026-12-08): the representative FUSE profile run on a real target remained pending. The cached Semgrep image could host the FUSE imports, but the profile enforced no-network mode and the host adapter skipped Semgrep unless an analyzer sandbox context was active. The available packaging image had no analyzer binaries, and no Docker daemon or host socket was exposed inside the FUSE container. The host FUSE process was not run outside the sandbox. At that checkpoint, publishing, hosted checks, merge, and branch cleanup were still pending. See the current validation status above for this campaign's newer evidence.
