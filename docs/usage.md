# Using FUSE

FUSE is a local command-line tool for reviewing embedded and IoT project sources, configuration, hardware inventories, dependency inputs, and selected firmware images. It gathers evidence for review. A finding is not proof that a deployed device is vulnerable.

## Install from PyPI

The latest stable package is version 0.6.0.

The published [`vigil-fuse` package](https://pypi.org/project/vigil-fuse/) requires Python 3.11 or newer. Install the isolated command-line tool with pipx:

```sh
pipx install vigil-fuse==0.6.0
```

If you already have an active virtual environment, install with pip instead:

```sh
python -m pip install vigil-fuse==0.6.0
```

For pipx setup instructions on your operating system, see the [pipx installation guide](https://pipx.pypa.io/stable/installation/).

## Install from the repository

FUSE requires Python 3.11 or newer. From the repository root, create and activate a virtual environment, then install the project in editable mode.

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

Linux or macOS:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Check the CLI and available optional tools:

```sh
vigil-fuse --version
vigil-fuse doctor
```

Doctor reports executable and version checks separately from adapter readiness. It inspects the selected Docker context locally and probes the daemon only when that context uses a Unix socket or Windows named pipe. Remote contexts are reported as skipped. The daemon probe is bounded, starts no container, and never checks a remote endpoint. To check a selected digest-pinned image in the local Docker store, pass it explicitly:

```sh
vigil-fuse doctor --sandbox-image trivy=ghcr.io/a/trivy@sha256:<64-hex-digest>
```

The image check uses local `docker image inspect`; it never pulls the image. Live analyzer validation remains `NOT RUN` until a separate controlled integration check is performed.

The native scanner uses Python and its declared core parser packages. Optional analyzer stages need their own executables on `PATH`.

## Experimental cryptographic inventory

The feature branch adds opt-in `vigil-fuse crypto inventory`, `crypto tls`, and `crypto catalog` commands. They do not alter regular scan defaults, and they are not part of the published 0.6.0 package. The local inventory can write JSON, SARIF, or CycloneDX 1.7 CBOM. The TLS command requires an explicit authorized-target flag and performs one certificate-verified handshake. See the [crypto expansion guide](crypto-expansion.md) for commands, safety boundaries, and unsupported checks.

## Interactive terminal launch

The interactive banner and command prompt preserve the terminal background, adapt to narrow terminals and legacy encodings, and honor `NO_COLOR`. Explicit commands and redirected output omit decoration.

Open a terminal in the project folder and run:

```sh
vigil-fuse
```

The first interactive launch shows a short welcome and quick-start guide before opening a session; it does not start a scan. Use `vigil-fuse welcome` to show the guide again. FUSE stores only a welcome-seen marker in the per-user state directory (`%LOCALAPPDATA%\Vigil-FUSE` on Windows, `~/Library/Application Support/vigil-fuse` on macOS, or `$XDG_STATE_HOME/vigil-fuse` on Linux, falling back to `~/.local/state/vigil-fuse`). It does not store scan or identity data, and the marker is optional: unreadable or unavailable state does not affect normal CLI use. Explicit commands such as `--help`, `--version`, `doctor`, and `scan` keep their existing behavior.

Use `/help` to list commands, `/target "path with spaces"` to change the target, `/profile esp-idf` to choose a profile, and `/scan` to scan the current target. `/findings` reviews only the latest in-memory scan result and never starts another scan. It orders findings by severity and confidence, then by rule, file, line, fingerprint, and ID. Add filters with `/findings severity high confidence medium`, `/findings analyzer fuse-native`, `/findings rule FUSE001`, `/findings applicability unknown`, `/findings validation not-validated`, `/findings file src/`, `/findings cwe CWE-798`, `/findings component openssl`, or `/findings search "bootloader config"`. Filters compose across commands; `/findings clear severity` removes one and `/findings clear` removes all. Use `/findings next`, `/findings prev`, or `/findings page 2` to navigate. Search covers rule ID, title, analyzer, category, file, CWE, and component name, not evidence text. `/finding 1` opens an item on the current visible page; an exact finding ID or unambiguous exact fingerprint can select any finding in the current result. Numeric indexes are temporary display aliases. The detail view keeps severity, confidence, applicability, and validation separate, and bounds displayed evidence and code flow. No findings is not a claim that a target is secure. Optional reasoning is not started automatically; use `vigil-fuse reason <findings.json> --finding <exact-id>` explicitly when wanted. The list remains plain text in basic input mode, adjusts to narrow terminals, uses ASCII-compatible output, and emits no color, including when `NO_COLOR` is set. `/plan`, `/sbom`, `/vulnerabilities`, `/firmware`, `/ghidra`, `/baseline`, `/doctor`, `/status`, and `/exit` are also available. Quote paths that contain spaces. Scans use the same options and evidence rules as the regular CLI; Ghidra does not export decompiled pseudocode.

Install `vigil-fuse[cliui]` to enable command suggestions, editing, and in-memory command-name history. The history omits paths and option values. Without the optional extra, FUSE uses basic input. After an interactive scan, FUSE asks `Create a PDF report? [y/N]`; XeLaTeX renders the PDF with Times New Roman. A pdfLaTeX-only installation uses a Times-compatible font. JSON, text, and SARIF reports are written independently.

### Scan progress

Scan progress is based on scanner and analyzer lifecycle events. Discovery may report the number of paths visited and supported files found; it shows a percentage only when both the completed and total work counts are known. No time-based percentage or ETA is shown. Complete, partial, unavailable, skipped, failed, timed out, incompatible, and unsupported stages remain distinct, so skipped or unavailable analysis is not presented as a clean result. Interactive terminals use restrained status lines; redirected and CI runs use plain `[FUSE]` log lines on stderr. JSON and SARIF remain on stdout without progress text. The versioned internal event sink is also the planned source for a future desktop progress view. Review the report coverage section for the canonical scan status.

## Preview a scan

Use `--plan` to preview selected inputs, stages, limits, and optional tools before running analysis:

```sh
vigil-fuse scan path/to/embedded-project --plan
```

Planning does not run analyzers or project commands. It also reports bounded project identity evidence and advisory stage recommendations; those recommendations do not enable tools. Choose a profile when the target needs framework-specific discovery:

```sh
vigil-fuse scan path/to/esp-idf-project --profile esp-idf --plan
vigil-fuse scan path/to/zephyr-project --profile zephyr --plan
vigil-fuse scan path/to/embedded-linux-project --profile embedded-linux --plan
```

Use `generic` for projects without a specific profile. FUSE does not run PlatformIO, `west`, CMake, compilers, or commands listed in `compile_commands.json`.

Use `rtl` to focus discovery on Verilog/SystemVerilog, Yosys scripts, and common FPGA constraints. Generic scans also select `.v`, `.vh`, `.sv`, `.svh`, and `.ys` files. RTL presence does not imply build inclusion; see the [RTL security-analysis guide](rtl-security-analysis.md). Formal checks are separate explicit commands, are never run during a normal scan, and support only a narrow one-bit RTL subset; see the [formal validation guide](formal-validation.md).

## Scan a project

Run the scan and write its reports to a folder:

```sh
vigil-fuse scan path/to/embedded-project --output-dir .fuse-results
```

The output folder contains `findings.json`, `findings.txt`, `findings.sarif`, `FUSE_SCAN_PROVENANCE.json`, and `CITATION.cff`. The provenance file records hashes of the exact three report files and a safe target/configuration identity. Citation metadata uses the canonical repository authors and runtime version. JSON preserves structured findings and coverage details. Text is convenient for terminal review. SARIF is available for compatible code-scanning tools.

Without `--output-dir`, FUSE writes to a sibling `.fuse-results/<target-name>/` directory so the scan does not create output inside the target. An explicit output directory can be selected for CI or local workflows.

Optionally evaluate an explicit Rego policy or the bundled reference policy:

```sh
vigil-fuse scan path/to/embedded-project --policy reference:production-iot
vigil-fuse scan path/to/embedded-project --policy path/to/policies --output-dir .fuse-results
```

Policy output is written separately as `policy-results.json`. It requires OPA on `PATH`; missing OPA or unsupported evidence produces `unknown` and never changes FUSE finding severity. See [policy-as-code](policy-as-code.md) for the input and result schemas and the policy boundary.

Limit the scope with repeatable path patterns, or select a stable report label that does not contain a local path:

```sh
vigil-fuse scan path/to/embedded-project \
  --include "src/**" \
  --exclude "vendor/**" \
  --target-label organization/repository \
  --output-dir .fuse-results
```

Set `--fail-on high` to return exit status 1 when a finding at high severity or above is present. The default does not fail based on severity.

## Optional analysis stages

Optional analyzers run only when requested. Install and trust the relevant tools before enabling them.

| Option | Tool | What it does |
| --- | --- | --- |
| `--sbom` | Syft | Creates a CycloneDX software inventory. |
| `--vulnerabilities` | OSV-Scanner | Checks detected manifests or a supplied SBOM against advisories. Network access may occur. |
| `--git-history` | Gitleaks | Checks commits reachable from the target's `HEAD` and records redacted finding metadata. |
| `--firmware` | Binwalk | Identifies signatures in one selected firmware image. FUSE does not extract the image. |

### Run optional analyzers in Docker

Host execution is the default. For hostile or untrusted inputs, Docker mode runs each requested analyzer from a separate local image identified by a SHA-256 digest. The image must expose the analyzer as a matching entrypoint or on `PATH`. FUSE uses `--pull=never`, so fetch and inspect images before scanning. A missing image or Docker runtime produces an unavailable analyzer status. FUSE does not fall back to a host executable.

```sh
docker pull anchore/syft:v1.55.0
docker image inspect --format '{{index .RepoDigests 0}}' anchore/syft:v1.55.0

vigil-fuse scan path/to/embedded-project \
  --sbom \
  --analyzer-sandbox docker \
  --sandbox-image syft=anchore/syft@sha256:<64-hex-digest> \
  --output-dir .fuse-results
```

Repeat `--sandbox-image` for each requested tool: `syft`, `osv-scanner`, `binwalk`, and `gitleaks`. A local image can be pinned by its `sha256:<64-hex-digest>` image ID. Only use images you trust. The report records the image reference and the isolation settings used for each completed or failed analyzer stage.

Docker mode sets a non-root user, read-only container root and input mounts, dropped Linux capabilities, `no-new-privileges`, the Docker daemon's seccomp policy, a private PID namespace, private IPC and cgroup namespaces, no devices, no network, one CPU, 1 GiB memory, 64 processes, and a bounded 64 MiB scratch filesystem. The host report directory is never bind-mounted. If it is nested in the scanned directory, FUSE masks that path inside the container with bounded temporary storage. Syft writes CycloneDX JSON to stdout, which FUSE captures under a 50 MiB limit and writes to the report directory only after the container exits. When OSV-Scanner consumes that generated inventory, FUSE mounts only the SBOM file read-only. Other analyzer diagnostics share a 10 MiB capture limit. FUSE rejects a container configured with seccomp unconfined and checks the other created settings before starting the analyzer. The Docker engine and the selected analyzer image remain part of the trusted computing base. On Linux rootless Docker, resource limits require cgroup v2 with the systemd cgroup driver.

Online OSV advisory lookup needs explicit network access for that container:

```sh
vigil-fuse scan path/to/embedded-project \
  --vulnerabilities \
  --analyzer-sandbox docker \
  --sandbox-allow-osv-network \
  --sandbox-image osv-scanner=ghcr.io/google/osv-scanner@sha256:<64-hex-digest> \
  --output-dir .fuse-results
```

This gives bridge networking only to OSV-Scanner. Other analyzer containers remain offline. Do not combine the flag with `--no-network`. Offline vulnerability checks need an OSV database available inside the selected image.

For an offline dependency check, use `--no-network` with the vulnerability stage and a suitable local OSV database:

```sh
vigil-fuse scan path/to/embedded-project \
  --vulnerabilities \
  --no-network \
  --output-dir .fuse-results
```

Offline checks can be incomplete if the local advisory database is missing or stale. The report records stage status and coverage.

Firmware signature analysis uses a single image target:

```sh
vigil-fuse scan path/to/firmware.bin \
  --firmware \
  --output-dir .fuse-firmware-results
```

The result is signature evidence, not proof that a specific device runs the image. FUSE does not extract or execute firmware.

## Authorized active validation

`scan` remains passive. Use `vigil-fuse validate --plan` to preview a selected finding and one exact HTTPS origin without inspecting Docker or contacting the endpoint. Running the active TLS check requires a separate, short-lived authorization artifact and an already local digest-pinned SSLyze image. It records protocol observations and an adjacent evidence graph without changing the source finding. Follow the [authorized active validation guide](active-validation.md) for commands, authorization boundaries, and artifact semantics. Nmap, ZAP, and Nuclei are not currently active producers.

## Hardware inputs

Repository scans inventory recognizable hardware filenames. The inventory indicates that a design or manufacturing file may be present. FUSE does not parse every schematic or PCB format by default, and file presence does not prove a debug interface is accessible.

You can explicitly import a BOM or inspect one KiCad XML netlist:

```sh
vigil-fuse scan path/to/project \
  --hardware-bom path/to/board-bom.csv \
  --hardware-netlist path/to/board-netlist.xml \
  --output-dir .fuse-hardware-results
```

The BOM import creates a CycloneDX hardware inventory. The netlist check reports informational debug-interface candidates only. Review the schematic, PCB, production configuration, and physical device before making an exposure claim.

## Review findings

Each finding includes evidence and location where available. Severity represents potential impact. Confidence represents the strength of the evidence. Applicability and validation are separate fields. Do not combine them into one score or treat a candidate signal as a confirmed vulnerability.

Review scan coverage and optional-stage status along with the findings. An unavailable analyzer, skipped input, or partial scan means the report covers less than the full target.

Keep reports private when they contain project paths, dependency details, hardware inventory, or security findings. Check the output before sharing it.

Build a bounded context packet for one finding from the JSON report when preparing it for a separate reasoning tool:

```sh
vigil-fuse reasoning-context .fuse-results/findings.json \
  --finding FUSE-001-1 \
  --output .fuse-results/context.json \
  --pretty
```

This command requires no model or GPU and writes one exact finding packet. It preserves the scanner's finding and coverage status, redacts sensitive text, and keeps deployment stages such as configured, built, linked, run, physically populated, and externally accessible distinct. See [the local reasoning guide](local-reasoning.md) for the input and authority boundaries.

## Configuration and more detail

Use `--config fuse.example.toml` as a starting point for repeatable scan settings. Command-line options can override supported settings.

Read more about [finding fields](finding-schema.md), [optional integrations](integrations.md), [hardware analysis](hardware-analysis.md), [firmware analysis](firmware-analysis.md), and [rule development](rule-development.md).

Additional migrated layers:

- [Compiler-semantic C/C++ evidence](cpp-semantic-analysis.md)
- [Embedded applicability](embedded-applicability.md)
- [Cyber-physical analysis](physical-reachability.md), [digital-twin descriptions](digital-twin.md), [flight software](flight-software-analysis.md), and [resilience indicators](radiation-resilience.md)
- [RTL and FPGA analysis](rtl-security-analysis.md), [bounded formal validation](formal-validation.md), and [Rego/OPA policy evaluation](policy-as-code.md)
- [Go/Kubernetes execution foundation](kubernetes-operator.md)
- [Offline Julia research](research/julia-research-engine.md) and [R workflows](../research/R/README.md)
- [Final standalone repository migration report](standalone-fuse-final-migration.md) and [machine-readable parity ledger](../migration/full-parity-ledger.json)

## Desktop GUI

Install with `python -m pip install -e .` in a Tk-enabled Python environment, then run `vigil-fuse-gui`. See [desktop GUI setup, workflow, coverage and limitations](desktop-gui.md).
