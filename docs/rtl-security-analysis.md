# RTL security analysis

FUSE accepts Verilog and SystemVerilog files as analysis inputs. RTL describes hardware logic; Python FUSE interprets its security meaning and creates normal FUSE findings. The scan is static and bounded.

## Backend choice

The `native` backend is the default and preserves existing behavior. It uses [Verible](https://github.com/chipsalliance/verible)'s `verible-verilog-syntax` JSON token output when available, then runs FUSE's structural extractor. FUSE does not depend on Verible's concrete-syntax-tree node layout. If Verible is missing, times out, exceeds the output limit, or cannot return usable tokens, FUSE uses its bounded structural tokenizer. That tokenizer has no external dependency and is not a complete language implementation.

An experimental ANTLR backend is available for validation:

```powershell
python -m pip install 'vigil-fuse[antlr]'
vigil-fuse scan . --profile rtl --rtl-parser antlr
```

`[scan].rtl_parser` accepts `native`, `antlr`, or `auto`; `--rtl-parser` overrides the configuration. `auto` selects ANTLR only when the matching Python runtime and generated parser are available, otherwise it selects the existing native path. Explicit `antlr` selection never falls back: a missing or incompatible runtime is recorded as unsupported parser coverage. Scan reports identify the actual parser in `parse_coverage.parser` and each file's `parse_status`.

The generated Python parser and lexer are pinned to ANTLR 4.13.2 and the SystemVerilog grammar at `antlr/grammars-v4` commit `ed7602ed3793c0d64db51c3eec804d0803a0d87a`. Ordinary ANTLR scans need the optional Python runtime but do not need Java or the generator JAR. `vigil-fuse doctor` reports the runtime, generated parser, Java, and generator as separate readiness stages; Java and the generator are developer-only regeneration tools. See [grammar provenance](decisions/ADR-0011-antlr-systemverilog-backend.md) and `grammars/antlr/systemverilog/UPSTREAM.md` for source hashes and regeneration details.

Yosys is not used to parse or execute a project. FUSE reads only literal paths from `read_verilog` and explicit `hierarchy -top` values in `.ys` scripts to record build metadata. It never runs a user script. Yosys documents broad Verilog-2005 support and a smaller SystemVerilog subset, so it is not the general SystemVerilog front end. [Surelog](https://github.com/chipsalliance/Surelog) provides a broader SystemVerilog preprocessor, parser, elaborator, and UHDM flow, but its integration would add substantially more build and runtime surface than this bounded evidence extractor needs. The selected adapter therefore has no mandatory RTL tool dependency.

References: [Verible syntax tool](https://github.com/chipsalliance/verible/tree/master/verible/verilog/tools/syntax), [Yosys `read_verilog`](https://yosyshq.readthedocs.io/projects/yosys/en/0.47/cmd/read_verilog.html), and [Surelog](https://github.com/chipsalliance/Surelog).

## Inputs and inventory

The generic profile recognizes `.v`, `.vh`, `.sv`, `.svh`, and `.ys`. The `rtl` profile also selects common project metadata and constraint formats: `.xdc`, `.sdc`, `.qsf`, `.qpf`, `.pcf`, `.lpf`, and `.xpr`.

The inventory records Verilog/SystemVerilog source files, packages, testbench candidates, include directives, conditional macro names, constraint and project files, module declarations, inferred top-module candidates, and literal Yosys-declared tops. A top-module candidate is inferred from module instantiation within the analyzed source set. It may be an unused library module, and it does not establish the project's selected top.

Each RTL file is marked `PRESENT`. A file receives `BUILD_INCLUDED` only when its literal relative path appears in a selected `.ys` file's `read_verilog` command. FUSE does not infer exclusion from the absence of that metadata. Includes and preprocessor directives are inventoried but not expanded by either parser. Conditional branches remain observation-only and make parse coverage partial. The ANTLR grammar is a parser, not a SystemVerilog compiler or preprocessor.

## Extracted evidence

The normalized `hardware_inventory.rtl_analysis` report data is capped by file count, source bytes, token count, module-unit count, per-file diagnostics, and evidence count. The ANTLR adapter uses the existing limits of 200 files, 2 MiB per file, 200,000 lexer tokens, and 500 units, and retains at most eight diagnostics per file. It includes:

- module, interface, program, and package names; ports; parameters; and instance connections
- `always` process kind, line, sensitivity, clock and reset candidates
- assignments and literal-vs-expression classification
- debug, JTAG, test, scan, bypass, unlock, and maintenance signals
- security-context literals or comparisons, with values redacted
- reset polarity and reset-assigned security state candidates
- simple `case (state_name)` state-machine candidates

State-machine and top-module labels are syntactic candidates. FUSE does not prove reachability, state coverage, or security properties.

The FUSE-owned unit IR is built from either parser path before security evidence is evaluated. Evidence graph exports bounded `RTLModule` and `RTLSignal` nodes for security-relevant identifiers. An inferred `references` edge records a static assignment-input observation with its source file and line. The parser does not resolve expression semantics, control flow, synthesis, runtime reachability, physical exposure, or vulnerability.

## Parser comparison

Run a bounded, local comparison without executing corpus code:

```powershell
$env:PYTHONPATH = 'src'
$rtlRepo = 'C:\repos\rtl-project'
python scripts/compare_rtl_parsers.py $rtlRepo --max-files 50 --repository https://github.com/lowRISC/opentitan --revision 0e1c0c6a1a6fb596832d490788db218b1d04ee09 > rtl-parser-comparison.json
```

Use the repository URL and exact commit actually checked out. The script skips symlinks, caps source size, file count, and ANTLR parse time, and emits per-file plus aggregate counts and timing. The native structural tokenizer is always marked partial because it does not establish complete grammar coverage. Files excluded by `--max-files` are counted separately from parse coverage. Timings are observations and can vary by machine; counts and input hashes are reproducible for the same source bytes and tool versions.

### Pinned repository sample

The following bounded run used the sorted first selection at each pinned revision, a 50-file maximum except for PicoRV32's 20-file sample, and an 8-second per-file ANTLR limit. `failed` counts files with terminal failed coverage; syntax errors and resource limits remain `partial` and are visible in diagnostics. Native coverage is partial for every selected file because that backend is a structural tokenizer.

| Repository | Revision | Selected / available | ANTLR full / partial / failed | Native full / partial / failed |
| --- | --- | ---: | ---: | ---: |
| [PicoRV32](https://github.com/YosysHQ/picorv32) | `ef203c2b0a3fb793280f5114941416c425c5b461` | 20 / 41 | 2 / 18 / 0 | 0 / 20 / 0 |
| [Ibex](https://github.com/lowRISC/ibex) | `3be5223a8d2700b443bdbb37f9f7a11b4ec65646` | 50 / 216 | 8 / 42 / 0 | 0 / 50 / 0 |
| [OpenTitan](https://github.com/lowRISC/opentitan) | `0e1c0c6a1a6fb596832d490788db218b1d04ee09` | 50 / 187 | 18 / 32 / 0 | 0 / 50 / 0 |
| [PULP AXI](https://github.com/pulp-platform/axi) | `5210dd43453c63c596d5bad32c4e751dec1396e3` | 50 / 65 | 0 / 50 / 0 | 0 / 50 / 0 |

Diagnostic categories included unsupported preprocessing or grammar constructs, per-file resource limits, and syntax errors. ANTLR elapsed times for those runs were 107.7 seconds for PicoRV32, 255.8 seconds for Ibex, 169.7 seconds for OpenTitan, and 283.1 seconds for PULP AXI. These are machine-dependent measurements, and resource-limit counts are sensitive to host load. The limited samples establish parsing feasibility and expose gaps; they do not establish corpus-wide grammar completeness or security accuracy. ANTLR remains experimental, and `native` remains the default.

The built 0.6.0 wheel from the feature tree was 996,220 bytes versus 715,363 bytes for the `a7630e3c71f5cd99d5b6d44b0310e360cf33a828` main baseline, an increase of 280,857 bytes (39.3%). The wheel contains generated Python parser sources and no ANTLR JAR.

## Security findings

The initial rules create candidates for contextual fixed security material (`FUSE-RTL-001`), an external debug-named input controlling a debug-named signal (`FUSE-RTL-002`), a permissive constant assigned to a security/debug control (`FUSE-RTL-003`), and a permissive value assigned to a security-related state in a detected reset branch (`FUSE-RTL-004`). Literal values are redacted from evidence and reports.

Signal names alone produce inventory evidence, not vulnerability findings. Conditional macro branches are observation-only. Findings have conservative static confidence and unknown applicability; Python owns their severity, confidence, applicability, and remediation. Review the selected build and surrounding logic before treating a candidate as a defect.

## Limits

The ordinary RTL scan performs no formal verification, gate-level proof, timing analysis, physical FPGA proof, or runtime validation. A separate experimental `formal-validate-rtl` command can check one explicitly selected target and guard within a narrow one-bit model; its result is bounded to the encoded transition system and is not a security proof. Neither path establishes that source was synthesized, programmed, reachable at runtime, or physically exposed. The scanner does not fully parse or elaborate all language constructs, expand includes/macros, resolve generated files, or interpret arbitrary build scripts. The ANTLR backend is experimental and does not alter the default parser or the meaning of FUSE-RTL-001 through FUSE-RTL-004. Tool unavailability leaves ordinary scans functional through the existing native parser path. See the [formal validation guide](formal-validation.md) for the supported subset and result semantics.
