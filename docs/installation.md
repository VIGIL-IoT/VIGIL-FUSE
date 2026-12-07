# Installation and setup

FUSE requires Python 3.11 or newer. The base package has no runtime dependencies. Install the optional `matlab` extra for Tree-sitter and its MATLAB grammar. MATLAB itself and optional external analysis tools remain separate and are not launched unless configured for a scan.

## Install the current source

The adapted feature set is in this repository source. From the repository root:

~~~powershell
python -m pip install .
vigil-fuse --version
vigil-fuse doctor
~~~

To enable source-only MATLAB parsing from this checkout, run `python -m pip install ".[matlab]"`.

The published PyPI `0.6.0` package does not include this development feature; it remains unchanged.

For development, include the test, documentation, and interactive terminal tools:

~~~powershell
python -m pip install -e ".[dev,cliui,matlab]"
~~~

Producer profiles are opt-in with `--producer-profile`; `scan --plan` records route plans without executing analyzers, while a normal scan invokes selected supported adapters. Profiles do not install tools or pull images. Trivy filesystem SCA requires `--analyzer-sandbox docker` and an operator-supplied local database via `--trivy-cache-dir`; the cache is mounted read-only and updates are disabled. The optional esp-idf extra installs PyYAML for bounded dependencies.lock parsing. The research extra is for optional Python analysis scripts and does not enable R or Julia.

## Published package status

The stable package is version 0.6.0:

~~~powershell
python -m pip install vigil-fuse==0.6.0
~~~

To install the latest release instead, use `python -m pip install vigil-fuse`.

## Interactive terminal

Run vigil-fuse from the project folder to open an interactive session without starting a scan. Type /help to list commands. /target [directory] displays or changes the current target; /profile [name] selects a profile; /scan, /plan, /findings, /finding, /baseline, and /doctor provide the main scan and review actions. /findings filters and pages the latest in-memory scan result; /finding accepts a visible page index or exact finding ID or fingerprint. This review remains available in basic input mode without the optional cliui extra. The cliui extra enables command suggestions, editing, and in-memory command-name history. Paths and option values are not saved in that history.

After an interactive scan, FUSE can ask whether to create a PDF report. XeLaTeX uses Times New Roman. If only pdfLaTeX is installed, the PDF uses a Times-compatible font and reports that fallback. If compilation fails or neither engine is available, FUSE retains the LaTeX source and JSON, text, and SARIF outputs remain available.

## Optional setup command

vigil-fuse setup reports optional analyzers and can provision a bounded set of pinned tools after explicit consent. Use --dry-run to inspect the plan without downloading or changing the machine.

- --minimal checks the Python environment and does not install tools.
- --recommended checks Git, OPA, and Verible, and offers pinned Syft, OSV-Scanner, and Gitleaks releases for user-local installation.
- --full also reports manually managed tools such as Binwalk, Docker, Ollama, Ghidra, Java, and pdfLaTeX.
- --research reports Python extras and R, Julia, Rust, and Zig availability. It never installs language toolchains.

Setup does not download models, weights, GPU components, or toolchains. A missing optional tool leaves its analysis stage unavailable or partial; it does not prevent the core scanner from running. See [Windows setup](windows-setup.md) for the PowerShell helper and [dependency model](dependency-model.md) for pinned versions and hashes.

## Optional Clang adapter

The Clang LibTooling analyzer is a separate native executable. LLVM is not a Python package dependency. Build it using the [native instructions](../native/clang-analyzer/README.md), then follow the [semantic evidence guide](cpp-semantic-analysis.md). It creates a candidate only for exact direct calls named `gets`; other observations remain evidence. Host execution is not an OS sandbox; use an isolated environment for untrusted source.

## Package verification

See [local release validation](releasing.md) for wheel and source archive builds, metadata checks, fresh virtual environment installation, installed CLI smoke checks, and package-resource verification. This workflow stops before tagging or publishing.
