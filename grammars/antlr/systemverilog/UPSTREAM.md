# SystemVerilog grammar provenance

FUSE vendors the lexer and parser grammar from `antlr/grammars-v4` at commit
`ed7602ed3793c0d64db51c3eec804d0803a0d87a` (`verilog/systemverilog`). The
grammar README describes SystemVerilog IEEE 1800-2017 coverage. Each grammar
file carries its upstream MIT license and copyright notice; generated parser
files retain those notices.

| File | Upstream Git blob |
| --- | --- |
| `SystemVerilogLexer.g4` | `3223e5553b1b83c16b08504bd3dfa4bd9df5c7cb` |
| `SystemVerilogParser.g4` | `9e469e4ace5016e05edd27be7e22c5e923a16465` |

The generator is ANTLR 4.13.2. The official `antlr-4.13.2-complete.jar` is
verified by SHA-256 `eae2dfa119a64327444672aff63e9ec35a20180dc5b8090b7a6ab85125df4d76`.
Only the lexer and parser are generated, with listeners and visitors disabled.
FUSE's generation script adds provenance comments while retaining the upstream
license block. Generated modules use only ANTLR runtime imports and can live in
an installed Python package. The generator JAR is cached under
the ignored `build/antlr-cache/` directory and is not included in distributions.

Upstream references:

- [SystemVerilog grammar README](https://github.com/antlr/grammars-v4/blob/ed7602ed3793c0d64db51c3eec804d0803a0d87a/verilog/systemverilog/README.md)
- [grammars-v4 house rules](https://github.com/antlr/grammars-v4/blob/ed7602ed3793c0d64db51c3eec804d0803a0d87a/House_Rules.md)
- [ANTLR 4.13.2 downloads](https://www.antlr.org/download)

The grammar does not evaluate Verilog/SystemVerilog preprocessor directives or
include files. FUSE reports these inputs as partially parsed rather than
assuming a macro configuration.
