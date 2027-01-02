# Hybrid IDE + ADE plan (HX ids)

**Requested by:** Pheonix, 2026-12-08 ("make this a hybrid IDE and ADE ... base some of the NEXUS Engine Develop page
capabilities into it ... native display of publicly available VS Code / VSCodium extensions ... finish all goals").
**Status:** plan + batch 1 built 2026-12-08. Rules from the owner: commit directly to `main`; unstable code in separate
opt-in files; work from the cloud and list PC checks (section 8); go with the recommended option; never let GPU work
disturb the display (this repository does no GPU work); follow `CLAUDE.md` and keep `docs/` current.

## 1. What "hybrid IDE and ADE" means here

* **IDE** (already shipped, phases I0 to I7): open a folder, Monaco editor with VS Code services, source control,
  run and test in a sandbox, extensions from Open VSX, gateways and missions.
* **ADE** (agent development environment, new): the place where the *agents'* work is planned, queued, checked and
  reviewed with the same weight as the code. A person (or a model, under limits) keeps goals, a queue, notes, checks
  and credits next to the files, and agents work from that queue. NEXUS Desktop's Develop tab already does this for
  NEXUS; the IDE gets the same model, in its own app, with **one agent loop** (roadmap I8e: share ids, no second loop).

The two halves share one rule: **an agent can propose, a person approves**. The ADE board enforces it in code
(section 4), the same way the Develop board in nexus-engine does.

## 2. Inventory of what is open (2026-12-08)

From `docs/ROADMAP.md`, `docs/roadmap/OWNER-GOALS-2026-12-05.md` and `docs/security-audit-2026-12-05.md`
(generated totals: 35 of 48 entries done, 13 not done).

| Id | What | Where it goes in this plan |
|---|---|---|
| I8a | Engine-aware chat routing; served lane needs the gateway to report it | partly gateway-side (P2P-AI); client display built. HX-12 |
| I8b | Licence/profile awareness and refusal messages (G-25) | HX-9 (batch 2) |
| I8e | Develop-tab parity contract: shared run and artifact ids (G-20) | HX-2, HX-3 (id and schema contract, batch 1) |
| I8f | Terminal/CLI parity (`p2pai` has no mission command) | gateway-side; contract exists |
| I8g | PC/manual checks | section 8 PC pass list |
| I9 | Private fork (G-12) | Partial 2026-12-08: distribution profile here, master IDE build in P2P-AI-Private (PRV-12) |
| AUD-IDE-02 | Tauri GTK3 warnings, yanked `pin-project-lite` | upstream; re-check each batch (HX-18) |

## 3. Brainstorm: what the IDE gains

### 3.1 From the NEXUS Develop tab (nexus-engine, DEV ids; ideas ported, schema shared)
Project page with instructions and knowledge (person-only), a goal/plan/todo queue with "today's focus" and the rest,
notes (brainstorm, research, artifacts as text), validation checks with person-approved commands bound to a SHA-256 of
the argv and workdir, credits ledger, routing policy shown read-only, Ask/Plan/Auto modes, context ring, bypass
window (person-only, time boxed), subagent thread tree.

### 3.2 From the finished P2P-AI network features
Public gateway directory with signed adverts (done, I2b), account sign-in (done), tool-lane check and per-mission
public-sandbox confirmation (done, I8c), plan-and-log with event resume (done, I8d), engine routing display (I8a),
**passive/opt-in network training status** (NT roadmap; show opt-in state and receipts, never enable silently: HX-14),
**peer swarm / slice status** (read-only view of peers the gateway reports: HX-15), **settings export/import share
codes** (nexus-settings; HX-16), licence pools and refusals (I8b: HX-9).

### 3.3 From the NEXUS runtime
Local `nexus-proxy` and `nexus-runtime` discovery (done), context packer and Data Airlock (done via proxy). Planned:
show the model's context window and the "fit" prediction before a run (RTM nexus-fit; HX-13), MCP-NX tool layer as an
optional tool source for the agent (read-only listing first; HX-17), native documenter summaries (DOC ids) as the
"explain this folder" action (HX-19).

### 3.4 Native display and install of public extensions (Open VSX)
Built already (I6a to I6d): search, signature-verified install, themes, grammars, snippets, web extensions in a
worker, Node extensions in a VSCodium-based server. **Gap: the display is a list of names and descriptions.** Plan
HX-5..HX-8: a native detail page (readme, changelog, licence, categories, rating, download count, publisher and
verified flag, repository link, dependencies and pack members), paging and sort, categories and "recommended for this
folder" (from file types, no network), update check, and an install-preview that lists what an extension contributes
(themes, languages, commands) and which permissions it asks for before the person clicks Install.

**Marketplace terms (important).** The Visual Studio Marketplace terms of use limit use of the Marketplace and its
extensions to Microsoft's own products and services; many extensions' licences also say so. Open-source editors such as
VSCodium therefore use **Open VSX** (an Eclipse Foundation registry). ADR-029 D1 already fixes this: **this IDE reads
Open VSX only and never calls marketplace.visualstudio.com**. Extensions are shown with their own licence field, and an
extension that is not on Open VSX simply is not offered (the person can install a downloaded `.vsix` by hand: HX-8,
with the same signature or hash checks and a visible "unsigned, from file" warning).

### 3.5 Inspirations (ideas only; licences respected)
Nothing below was copied as code. The maintained list is [CREDITS.md](../../CREDITS.md). Before any code is reused its licence is read at the source, an `Attribution:` header
and a `NOTICE` / CREDITS line are added, and the licence file is kept. Names below are the owner's list.

| Inspiration | What we borrow (idea) | Licence note |
|---|---|---|
| VS Code (Microsoft) | Workbench services, extension API shape, Dark Modern theme, Monaco | MIT source; Microsoft builds and the Marketplace have separate terms (not used) |
| VSCodium | Open-source build, Open VSX as registry, telemetry off | MIT |
| Open VSX (Eclipse Foundation) | Public extension registry and signatures | Server EPL-2.0; each extension has its own licence |
| Claude Code / Claude desktop (Anthropic) | Plan/Ask/Auto modes, context ring, slash commands, subagent threads, permission prompts | Proprietary products: behaviour ideas only |
| NEXUS Desktop and Develop tab | Board, checks, credits, side panels, theme | Same owner, same project |
| Hermes Agent (Nous Research) | Kanban "request review" signal; model cannot mark done without evidence | Verify licence at source before any reuse |
| OpenClaw | Gateway/channel framing for agents | Verify licence at source before any reuse |
| FocusQueue (haelyra) | "Today's focus / rest of the queue" layout | Already credited in nexus-engine CREDITS.md; ideas only |
| OpenAI Codex, OpenCode | Rust sandbox design and diff cards (already credited, vendored with LICENSE and NOTICE in P2P-AI) | Apache-2.0 |
| Google Antigravity, Arena, Cogentic | Agent-manager and evaluation ideas (credited in nexus-engine) | Ideas only |

## 4. Design: the ADE board (HX-1, built in batch 1)

* **File:** `core/src/ade.rs`, opt-in: not wired into any existing command; the shell adds it behind an "Agent
  workspace" setting (default off) in batch 2. Removing the module is one `pub mod` line.
* **Schema:** `ade/v1`, a small board whose records map one-to-one onto the Develop board; `export_develop` writes
  them in Develop's shape with `it_`/`ck_`/`nt_` + the same 16 hex ids (G-20, I8e; [contract](../features/develop-parity-contract.md)).
* **One file per workspace:** `<app data>/ade/<workspace-id>.json`, written atomically, owner-only, size capped.
* **Items:** kinds `goal | plan | todo | note`, states `queued | focus | review | done`, optional linked checks.
* **Actors:** `person` and `model`. A model can add items, add notes, move an item to `focus` or `review`, and request
  review. A model **cannot** mark an item `done` if it has checks that have not passed, approve or run a check, change
  a check's command without clearing its approval, or edit project instructions (persistent prompt-injection risk).
* **Evidence:** an item with linked checks becomes `done` only when every linked check last passed with the exact
  command digest the person approved (SHA-256 over argv + workdir). Otherwise a model's "done" becomes `review`.
* **Caps:** items 2,000, checks 100, notes 1,000, text lengths, no control characters, closed enums (CWE-20, CWE-400).

Security standards for the whole feature: NIST AC-3/AC-6 (least privilege), SA-11 (completion needs evidence), SI-10
(input validation), AU-2 (activity log); OWASP ASVS V5.1, V4.1; CWE-20, CWE-117, CWE-284, CWE-400, CWE-749.

## 5. Task table

Status: Done / Batch 1 (this commit) / Planned. Order is the recommended build order.

| Id | Task | Status |
|---|---|---|
| HX-1 | `ade.rs` board: items, notes, checks, actors, evidence rule, tests | Done 2026-12-08 |
| HX-2 | Share ids and schema with the Develop board (I8e contract page) | Done 2026-12-08: export + contract page; NEXUS Develop boardImport on nexus main 70935931. 2026-12-26 (FQK-42): `ade/v2`, `develop-export/v2` in both directions, hand-off folder |
| HX-3 | Tauri commands `ade_get` / `ade_act` + "Agent workspace" view behind a setting | Done 2026-12-08 |
| HX-4 | Model blocks: a chat reply with a fenced `ade` JSON block is applied as the **model** actor after the same limits | Done 2026-12-08 (applied on the person's click) |
| HX-5 | `ext_detail.rs`: Open VSX detail record (readme, licence, rating, categories, publisher verified flag, links) with caps and text-only output | Done 2026-12-08 |
| HX-6 | Extension detail page and install preview in the Extensions view | Done 2026-12-08 |
| HX-7 | Search paging, sort, category filter; "recommended for this folder" from file types, offline | Done 2026-12-08 |
| HX-8 | Install from a local `.vsix` with a visible "not from registry" warning and hash display | Done 2026-12-08 (code needs a second confirmation) |
| HX-9 | Licence/profile awareness and actionable refusals (I8b, G-25) | Done 2026-12-08: refusals + receipts + project accepted set (cb21eb9); agent-turn and extension receipts (cded9fb, f9e9394) |
| HX-10 | Checks runner in the local sandbox (person-approved argv, digest-bound), results into the board | Done 2026-12-08 (gateway, local sandbox or container) |
| HX-11 | Credits ledger view (what was borrowed, from where, under which licence) per workspace | Done 2026-12-08 |
| HX-12 | Show the **served** lane when the gateway starts reporting it (I8a) | Done 2026-12-08 (7c5657f): `served_model_engine` from P2P-AI 8e9c2a05 shown in the app and the VS Code extension |
| HX-13 | Context ring and fit prediction from the NEXUS runtime | Done: ring (3c76ad8) + fit verdict from NEXUS `GET /v1/nexus/fit` (5b7ef6d, real runtime check); features/context-ring.md |
| HX-14 | Network-training opt-in status (read-only, never enables) | Done (81a0456; features/nexus-node-status.md) |
| HX-15 | Peer swarm status (read-only) | Done (81a0456; features/nexus-node-status.md) |
| HX-16 | Settings export/import with share codes | Done: file (92179f9) + share codes via the P2P-AI relay (3a0229b), real relay e2e; features/settings-export.md |
| HX-17 | MCP-NX tool listing as an optional agent tool source | Done 2026-12-08: read-only list (5a1c336) on nexus-engine e79c9bb3, and agent use of READ-ONLY tools with per-call approval via NEXUS `/nexus/tools/execute` (7309812). Write/destructive tools are not offered by design |
| HX-18 | Dependency and audit refresh per batch; AUD-IDE-02 | Done 2027-01-01: `cargo audit --file core/Cargo.lock` (0 CVEs, 0 warnings across 119 crates); `cargo audit --file app/src-tauri/Cargo.lock` (0 CVEs, 7 upstream GTK3/transitive warnings across 542 crates, including yanked `field-offset` 0.3.6 via `gtk` 0.18.2); `npm --prefix app audit --audit-level=moderate` (0 vulnerabilities); `npm --prefix vscode-extension audit --omit=dev --audit-level=moderate` (0 vulnerabilities; 3 moderate dev-only via `@vscode/vsce` -> `minimatch`). |
| HX-19 | Native documenter "explain this folder" action | Done (f510371; features/explain-folder.md) |
| HX-20 | Embed in NEXUS Desktop's IDE/ADE tab (G-22) following the embedding contract | Done (code): `core/src/embedding_contract.rs` (host contract validator + picker-first `nexus-blood.workspace_setup.v1` hook, CCR-3) and `app/src/embeddingContract.ts`; PC host tab integration remains. |

## 6. Dependencies

No new crates in batch 1 (serde, serde_json, sha2 already locked). CVE check: no new third-party dependency, so the
lockfile audit from 2026-12-05 stands; re-run `cargo audit` and `npm audit` in HX-18 (not performed in this commit
because no dependency changed).

## 7. Limitations and risks

* The board is only as strong as the person's review: `review` items must actually be reviewed. The UI (batch 2)
  shows the digest of a check's command before approval.
* Open VSX descriptions and readmes are untrusted text: shown as text or sanitised Markdown only (HX-6).
* Extension licences vary; the detail page shows the declared licence and does not interpret it.

## 8. PC pass list (checks that need the owner's computer)

1. I6a live Open VSX install on Windows; HX-6 detail page, HX-7 category browse and HX-8 install from a `.vsix` file
   (OS file dialog) in the desktop window.
2. I6b webview extension check; I6c click-through (existing I8g row).
3. Agent workspace view click-through in the Tauri app on Windows: add, approve and **Run** a check in the local sandbox
   (AppContainer) and the gateway sandbox; licence messages against a gateway with licence routing on.
4. I7 TandemForge side-by-side with a real model; Accounts desktop click-through.
5. HX-14/HX-15 panel against a real NEXUS Runtime (swarm off, swarm on, management token set -> "open NEXUS Desktop").
6. HX-16 in the desktop window: Export/Import through the OS dialogs, and a share code made on one computer and opened
   on a second one through a gateway with `GATEWAY_SETTINGS_SHARES=keys` (cloud only tested `open` and `off`).
7. HX-13 ring against a real P2P-AI gateway `/api/show`; HX-19 Explain this folder with a real model.
8. HX-12 against a P2P-AI gateway with real Ollama and NEXUS nodes: the footer names the engine that served.
9. HX-17 in the desktop window with NEXUS Proxy started by NEXUS Desktop (`NEXUS_MCP_NX=1`, real MCP servers).
10. No GPU work is involved in any HX task.

## 9. Test evidence

See `HistoryTest/runs/` folders named `ade-*` (linked from the changelog entry of each batch).
