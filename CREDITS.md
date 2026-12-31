# Credits and inspirations

P2P-AI IDE is a hybrid IDE and ADE (agent development environment). These projects shaped it. Unless a row says
otherwise, **only ideas, layouts or workflows were taken; no source code or assets were copied**. Bundled third-party
code keeps its own licence: see [NOTICE](NOTICE), `app/src-tauri/THIRD-PARTY-NOTICES.txt` and the lockfiles.

Licence column: as stated by the source. Rows marked † were checked for NEXUS Engine on 2026-12-05 (nexus-engine
`CREDITS.md`); the rest were added 2026-12-08 from the projects' own pages and package metadata. Re-check a licence
at the source before reusing any code, and add an `Attribution:` header and a NOTICE line when you do.

## Editor and extensions

| Project | Licence | What informed the IDE | Link |
|---|---|---|---|
| **Visual Studio Code** (Microsoft) | MIT (the `vscode` source); Microsoft's builds and the Visual Studio Marketplace have their own terms | Workbench layout, extension API and contribution points, Dark Modern / Light Modern themes; the editor uses VS Code's services through `@codingame/monaco-vscode-api` (bundled, MIT) | <https://github.com/microsoft/vscode> |
| **VSCodium** | MIT | Open-source VS Code build without Microsoft telemetry; Open VSX as the extension registry; the Node extension host is our own build of the open server (I6c) | <https://vscodium.com/> |
| **Open VSX** (Eclipse Foundation) | Server EPL-2.0; each extension has its own licence | The only registry the IDE contacts; signature and hash checks before install; browse, categories and detail pages (I6a-I6d, HX-5..HX-8) | <https://open-vsx.org/> |
| **Monaco Editor** / **monaco-vscode-api** (Microsoft / CodinGame) | MIT | The editor itself (bundled) | <https://github.com/CodinGame/monaco-vscode-api> |

The IDE never contacts the Visual Studio Marketplace: its terms limit use of the Marketplace and its extensions to
Microsoft's own products and services.

## Agents and the ADE

| Project | Licence | What informed the IDE | Link |
|---|---|---|---|
| **Claude Code** and **Claude desktop** (Anthropic) † | Proprietary | Ask / Plan / Auto style permission modes, per-run approval, plan-and-log views, project instructions that only the person edits; ideas only | <https://claude.com/claude-code> |
| **NEXUS Engine Desktop, Develop tab** (same owner) | MIT OR Apache-2.0 | Agent workspace board, evidence-before-done rule, record shape and ids shared with Develop (HX-1..HX-4, I8e); no code copied, the IDE has its own implementation | <https://github.com/Shatoshinakamoto/nexus-engine> |
| **NEXUS Engine settings export and share codes** (same owner) | MIT OR Apache-2.0 | IDE settings file and share codes (HX-16): the share-code envelope layout (NXE header, HKDF context, lookup id) is kept compatible on purpose; documenter idea for "Explain this folder" (HX-19); code written anew | <https://github.com/Shatoshinakamoto/nexus-engine> |
| **Hermes Agent Kanban** (Nous Research) † | Hermes Agent is MIT | A model may request review but not finish work; board tools a model calls | <https://hermes-agent.nousresearch.com/docs/user-guide/features/kanban> |
| **FocusQueue** (haelyra) † | No licence published: no licence file and no licence line in the README at commit `721cbe3`, read 2026-12-22 (so: ideas only) | "Today's focus" plus one ordered queue (built, HX-1). Planned in the FQK plan ([`docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md`](docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md)): one focus list across projects with a separate order file, task search with field words, one plan per task kept outside the repository, a review receipt bound to one commit, an archive-first finish. Built here 2026-12-26: a list of deleted records, so an old copy cannot bring one back (FQK-8), and a secret check that refuses the whole write (FQK-13). Ideas only. We read its public documents and some source files. No code was copied. The section name "Today's focus" matches FocusQueue | <https://github.com/haelyra/FocusQueue> |
| **Kairos-IDE** (haelyra) | AGPL-3.0-only (read 2026-12-22 at commit `70c2dd9`) | Planned in the FQK plan: a start block that fits a token budget with a reserved part per scope and an honest "N more not shown" line, origin stamps and a quote check on proposed notes, one receipt per save attempt, honest agent status. Built here 2026-12-26: the secret check on notes and board records (FQK-13). Ideas only. We read its public documents and some source files. No code, prompts, word lists, schemas or test data were copied. Not bundled or linked; not affiliated with or endorsed by its author. Code derived from Kairos-IDE is never part of this repository: it goes only into a separate, unofficial AGPL-3.0 fork (owner decision 2026-12-22, plan section 4.6) | <https://github.com/haelyra/Kairos-IDE> |
| **OpenClaw** (OpenClaw Foundation) † | MIT | Reaching agents from chat channels (planned) | <https://github.com/openclaw/openclaw> |
| **OpenAI Codex** and **OpenCode** † | Apache-2.0 / MIT | Sandbox design and agent workflow; the Windows sandbox code vendored in P2P-AI carries its LICENSE and NOTICE | <https://github.com/openai/codex>, <https://github.com/anomalyco/opencode> |
| **Sheprd** (Fabien Penso, sheprd-labs) | Apache-2.0 | Agent path locks with deadlock refusal (SHP-1), turn checkpoints as hidden Git refs (SHP-2), the test rail (SHP-8), and the rest of the SHP plan (`docs/roadmap/SHEPRD-CONCEPTS-PLAN.md`); behaviour read from its public docs, ideas only, no code copied | <https://github.com/sheprd-labs/sheprd> |
| **omasheet** (Stephen Roe) | MIT | Plain-text sheets with named tables, one formula per column, units and uncertainty (OMS-I1, OMS-I2), and checks that a tool runs after each edit (OMS-I3); ideas only, no code copied. The sheet reader is nexus-engine's own (`core/nexus-sheet`, same owner) | <https://github.com/librasteve/omasheet> |
| **LTX Desktop** and **Kintsugi** (Lightricks) | LTX Desktop Apache-2.0; Kintsugi MIT | The LTX plan (`docs/roadmap/LTX-CONCEPTS-PLAN.md`): the conflict mender `scripts/mend_conflicts.py` follows Kintsugi's rule "resolve what is safe, flag the rest" and LTX Desktop's habit that the repository checks itself; planned rows LTX-I2..I7 (proof frontier, staged time estimate, lanes, refusals with numbers). Read from their public repositories and docs; ideas only, no code copied. LTX model weights are under Lightricks' own licences and are not used here | <https://github.com/Lightricks/LTX-Desktop>, <https://github.com/Lightricks/Kintsugi> |
| **Google Antigravity** † | Proprietary | Agent manager view (planned) | <https://antigravity.google/> |
| **TandemForge** (same owner) | see its repository | Local OS sandbox ported from it (I5c), local engine pairing (I7) | <https://github.com/Shatoshinakamoto/TandemForge> |
| **P2P-AI** (same owner) | Apache-2.0 | Gateway, discovery, missions, licence routing protocols | <https://github.com/Shatoshinakamoto/nexus-p2p-network> |
| **Blood / BloodV2 / FTLC** (`anomalyco/blood`, `Shatoshinakamoto/BloodV2`, `rysana-os/ftlc`) | MIT / MIT + runtime exc (FTLC trademark respected) | Fast inner-loop toolchain catalog & `BV2-IR v1` workflow hints (`toolchains_fastloop.rs`); ideas only | <https://github.com/Shatoshinakamoto/BloodV2> |
| **HorizonKV / OpenLife / SmolSwarm / Matt Pocock / Smith Chart** | MIT / CC BY 4.0 / Apache-2.0 | Honest 4-bucket KV readout, pause badges, 7-step loop, anti-"gear-buy" fan-out guard, Möbius `Γ` metric (`workflow_kv_hints.rs`, `builder_ux_hints.rs`); full table in `Nexus-Mono-Repo/CREDITS.md` | <https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/CREDITS.md> |
