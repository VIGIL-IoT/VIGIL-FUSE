# AI skills and specialist tools reference

**Updated:** 2026-12-05

This register records the specialist tools named by the repository engineering prompt, whether they are available in this Codex session, and whether they were used for FUSE. Availability here does not mean a tool is a FUSE runtime dependency. Local repository code remains the source of truth for claims about FUSE behavior.

## Used for FUSE

| Skill or tool | Source | Availability | Use in this repository | Artifacts and validation |
| --- | --- | --- | --- | --- |
| Anatomy | [wheresryan22/anatomy](https://github.com/wheresryan22/anatomy) | Installed as a Codex skill | Reused the conceptual finding model, which keeps severity, confidence, applicability, and validation separate. The existing model remains a teaching aid, not a scan result or physical device | `docs/figures/fuse-finding-model.svg`, its light-theme counterpart, and `site/diagrams/fuse-finding-model.html`; the current site links the static model and interactive source |
| Taste Skill | [Leonxlnx/taste-skill](https://github.com/leonxlnx/taste-skill) | A frontend design equivalent is available in this session | Used the type-led technical direction and adapted its hero to the requested FUSE evidence-layer scene. Existing FUSE colors and technical content remain the starting point | `site/index.html`, `site/styles.css`, and `site/hero-scene.js`; source checks cover reduced motion and fallback behavior. The requested viewport screenshots remain unverified because the in-app browser timed out before inspection |
| Diagram Design | [cathrynlavery/diagram-design](https://github.com/cathrynlavery/diagram-design) | Installed as a Codex skill | Reused the existing trust-boundary and Ghidra figures because they explain distinct questions and remain grounded in current source. Mermaid stays the maintainable architecture reference | `docs/diagrams/fuse-trust-boundaries.html`, `docs/figures/fuse-trust-boundaries.svg`, and `site/diagrams/fuse-ghidra-pipeline.html`, integrated in `docs/architecture.md` and the site |
| Archify | [tt-a1i/archify](https://github.com/tt-a1i/archify) | Current upstream tag v3.3.4 inspected in a temporary checkout; no global skill installation | Used its current typed workflow format and repository-backed source checks for the interactive scan path | `site/diagrams/fuse-scan.workflow.json` and `site/diagrams/fuse-scan.html`; validation and regeneration details are in `docs/generated-artifacts.md` |
| Three.js and Vite | [Three.js](https://github.com/mrdoob/three.js) and [Vite](https://github.com/vitejs/vite) | MIT packages, exact-pinned in `package.json` and `package-lock.json` | Direct Three.js builds the procedural layer illustration. Vite produces static Vercel assets and leaves the hero scene in a lazy chunk | `site/hero-scene.js`, `vite.config.mjs`, and `scripts/build-site.mjs` |
| Crawl4AI | [unclecode/crawl4ai](https://github.com/unclecode/crawl4ai) | Python package 0.9.5 is installed in the working environment | Existing maturity research used it to collect official NIST, Docker, OSI, GitHub, Python Packaging, and Semgrep sources. This pass used it only to verify prompt-listed public skill repository pages, not to inspect local FUSE or NOEMA source | See `docs/research/maturity-100-closure-plan-2026-11-02.md`. This pass fetched the Anatomy, Diagram Design, Taste Skill, and ManimGX pages. Remaining GitHub pages timed out in Crawl4AI, so their contents are not treated as verified |

## Referenced writing skills

The pasted prompt names the following README and technical-writing repositories. Their stated purpose and activation conditions are recorded here. Crawl4AI timed out while opening these GitHub pages during this pass, so the owner/repository strings below are references copied from the prompt, not independent claims that the pages are currently available. No missing URL is inferred.

| Skill reference from prompt | Purpose and trigger | Availability and use |
| --- | --- | --- |
| `adewale/good-readme` | Evidence-based README audit and composition for a project repository | Not available as a local skill. Equivalent repository review, README updates, and link validation were used |
| `indubitably-ai/readme-writing` | README organization, navigation, examples, and presentation | Not available as a local skill. Equivalent repository documentation review was used |
| `JayRHa/agent-skills` `readme-generator` | README structure, badges, quick start, usage, configuration, and examples | Not available as a local skill. The README was written against the current CLI and validated locally |
| `JayRHa/agent-skills` `technical-writer` | Precise technical guides, API references, release notes, and tutorials | Not available as a local skill. The guide and current implementation were checked with repository documentation validation |
| `riekelt/technical-writer` | Evidence-backed technical writing that distinguishes implemented and planned behavior | Not available as a local skill. FUSE docs use implementation and test evidence and label limitations |
| `Shpigford/readme` | Comprehensive README guidance when a longer project overview is useful | Not available as a local skill. The existing README was retained and selectively improved |
| `matt-riley/writing-and-editing` | Final editorial review for clarity, structure, consistency, and tone | Not available as a local skill. A project-specific editorial review was applied |
| `boffti/github-profile-readme` | GitHub profile README conventions | Not applicable. FUSE is a project repository, not a GitHub profile README |

## Referenced visualization and hardware tools

| Skill or tool | Repository reference | Trigger and fit for FUSE | Availability and use |
| --- | --- | --- | --- |
| ManimGX | [academa-labs/manimgx](https://github.com/academa-labs/manimgx) | Use when time-dependent signal, state, or algorithm behavior benefits from animation | Evaluated and skipped. The scroll-linked Three.js scene and interactive Archify workflow already explain the visual progression; a rendered video would repeat them |
| KiCad Happy | [aklofas/kicad-happy](https://github.com/aklofas/kicad-happy) | PCB-specific editing or review workflow | Not available and not used. FUSE reads selected KiCad XML data and does not author boards |
| KiStack | [American-Embedded/KiStack](https://github.com/American-Embedded/KiStack) | KiCad board design and PCB workflow | Not available and not used. Board authoring is outside this repository's purpose |
| AI-PCB-layout | [ChengminLi/AI-PCB-layout](https://github.com/ChengminLi/AI-PCB-layout) | PCB placement and routing assistance | Not available and not used. FUSE does not generate PCB layouts |
| kicad-mcp-pro | [oaslananka/kicad-mcp-pro](https://github.com/oaslananka/kicad-mcp-pro) | MCP-based KiCad project interaction | Not available and not used. FUSE does not edit a KiCad project |
| circuit-skills | [punkfab/circuit-skills](https://github.com/punkfab/circuit-skills) | Circuit and PCB design tasks | Not available and not used. No FUSE-owned circuit exists to validate |
| Matplotlib, Plotly, and R with ggplot2 | Named as optional scientific visualization tools in the prompt | Use for measured quantitative data when they improve statistical or scientific communication | No new plots were needed. Existing FUSE scan figures are generated from checked-in data by repository scripts |

## Verified source pages

These page checks were performed with Crawl4AI 0.9.5 on 2026-11-02. A successful fetch verifies that the page was retrievable and that its repository identity and description matched the referenced tool. It does not establish code quality, safety, compatibility, or suitability for adoption.

| Source | Type and authority | Decision supported | Limitation |
| --- | --- | --- | --- |
| [Anatomy](https://github.com/wheresryan22/anatomy) | Upstream project repository | Preserve the existing finding-model illustration; assess whether an isometric mechanism would explain Ghidra analysis accurately | No new Anatomy figure was generated. Ghidra is a software-only flow and a physical-machine metaphor would imply hardware not present in the repository |
| [Diagram Design](https://github.com/cathrynlavery/diagram-design) | Upstream project repository | Create the optional Ghidra software pipeline while retaining Mermaid for the broad, frequently maintained architecture | Page metadata and description only; implementation claims come from local source, tests, the Ghidra integration guide, and `docs/threat-model.md` |
| [Taste Skill](https://github.com/leonxlnx/taste-skill) | Upstream project repository | Record the visual skill used for the website restyle | The local NOEMA source remained the page-style reference |
| [ManimGX](https://github.com/academa-labs/manimgx) | Upstream project repository | Record the referenced animation tool and why no animation was added | Page metadata and description only |

## Research and validation notes

- The local NOEMA source checkout was used to understand the website reference. Crawl4AI was not used to inspect either local repository.
- Crawl4AI 0.9.5 successfully retrieved the Anatomy, Diagram Design, Taste Skill, and ManimGX GitHub pages. Other prompt-listed GitHub pages timed out during this pass. Their references are retained from the prompt and their contents are marked unverified.
- Tools named by the prompt are not automatically adopted. They are used when they add a concrete capability to FUSE and have a verifiable validation path.
- No third-party skill source code was copied into FUSE as part of this audit. The existing vendored Anatomy kit retains its notice and license under `scripts/vendor/anatomy/`.

## Token-efficient coding stack

The second supplied prompt named these tools for retrieval, implementation minimization, semantic navigation, skill discovery, and large-output handling. Availability below reflects this Codex session. The repository links are references from the prompt; they were not independently reviewed or configured during this documentation follow-up.

| Tool | Upstream reference | Session availability | Use in this task |
| --- | --- | --- | --- |
| Lean Coding Agent | [JeremyFaubert/lean-coding-agent-skill](https://github.com/JeremyFaubert/lean-coding-agent-skill) | Local Codex skill available and read | Used focused retrieval, bounded outputs, root-cause diagnosis, and a risk-based verification ladder |
| Ponytail | [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) | No executable or MCP tool detected | Applied the minimal-change checklist manually. No installation or integration was needed |
| Serena | [oraios/serena](https://github.com/oraios/serena) | Serena MCP tools were not available | Used targeted symbol and exact-text search with `rg`, then read only affected file sections |
| skill-search | [sowhan/skill-search](https://github.com/sowhan/skill-search) | No skill-search tool or command detected | Used native Codex skill discovery because only the directly relevant repository skills were needed |
| Token Optimizer MCP | [ooples/token-optimizer-mcp](https://github.com/ooples/token-optimizer-mcp) | No Token Optimizer MCP tool was connected | Filtered workflow logs to failing steps and requested bounded output instead of loading full logs |

These fallbacks preserve the requested optimization goals without adding dependencies or changing FUSE runtime behavior.
