# Repository language composition

The README chart is generated from the current `main` commit. It walks Git's committed tree and uses the pinned GitHub Linguist image to classify each tracked blob. The JSON inventory records the path, byte count, detected language, MIME type, and Linguist generated/vendor flags for every file. The inventory records a SHA256 fingerprint of sorted source paths, blob IDs, and file modes. Commit timestamps and commit IDs are excluded so committing the generated assets does not invalidate them. Linguist's `Open Policy Agent` label is shown as `Rego`; `.v` and `.vh` HDL files are kept as `Verilog`, while `.sv` and `.svh` files are kept as `SystemVerilog`.

The compact SVG is a line graph sorted by byte share. Every point is individually labeled with the language name and exact percentage.

Language percentages are byte-weighted: a language's bytes divided by the total bytes of classified textual-language files. Every detected language is listed, including documentation, configuration, build files, and generated or vendored text. There is intentionally no `Other` category and no top-N cutoff.

Tracked textual files with no Linguist language are listed in `unclassified_files` and do not affect percentages. Binary and other non-text files are listed in `non_language_assets` and also do not affect percentages. The generator reads the selected Git commit, not untracked or modified working-tree files.

To regenerate locally, install Docker Desktop, then run:

```powershell
git add -- <changed-source-files>
python scripts/generate_language_composition.py --ref (git write-tree)
python scripts/generate_language_composition.py --ref (git write-tree) --check
git add -- assets/generated/language-composition.svg assets/generated/language-composition.json
```

The script runs the official Linguist container pinned by digest with network access disabled. It writes `assets/generated/language-composition.svg` and `assets/generated/language-composition.json`. The `language-composition` workflow regenerates from `main` and fails when the committed files differ, then uploads the verified files as an additional artifact. It never commits changes or creates branches. The two output paths are excluded from measurement to prevent recursive self-measurement; all other tracked files, including generated or vendored content, remain included. The staged-tree command includes the final source edits before committing; `--ref main --check` verifies a committed main tree.
