# Open roadmap rows, one line each

Generated from `nexus-p2p-ide` at `1af3b9882` for [BUILD-GUIDE.md](BUILD-GUIDE.md). This page copies states; it does not change them.
It has no check boxes on purpose, so the roadmap counts do not move. Text is cut short: **read the source line before you start.**

**Lane** is a guess from keywords. Build = write code. Connect = the library exists, nothing uses it. Measure = run the study first, build only on a measured gain. Machine = needs the owner's PC or other hardware. Owner = needs a decision; do not build.

Total: 136 rows. Build 105, Connect 2, Machine 19, Measure 6, Owner 4.

## [docs/ROADMAP.md](../ROADMAP.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L57 | 57 | Machine | I8g PC/manual checks still open: I6a live Open VSX install, I6b webview check, I7 side-by-side TandemForge real-model check,… | open |
| L61 | 61 | Build | M7 IDE Dev-Orchestrator: core built: Go gateway sidecar (pinned path and SHA-256, loopback, locked-down env, per-launch admin… | partial |
| L62 | 62 | Build | M9/M10 IDE Routing pages: core built: typed routing setup with the gateway's validation, presets, check/save/dry-run client and… | partial |
| L63 | 63 | Machine | M8 macOS sandbox in the IDE and M12 Codex runner: core built: Seatbelt profile generator and `sandbox-exec` runner, pinned… | partial |

## [docs/security-audit-2026-12-05.md](../security-audit-2026-12-05.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| AUD-IDE-02a | 37 | Build | (HW/upstream) Six GTK3-stack warnings wait for a Tauri release that drops GTK3; re-run `cargo audit` on each Tauri bump… | open |

## [docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md) (43)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| FQK-1 | 486 | Build | Credits package. (a) With this plan: credit rows in the three CREDITS.md files, a changelog line in each repository, this plan… | ~ parts (a) and (b) 2026-12-22; (c) to (e) open |
| FQK-2 | 487 | Build | Ask the author. The owner posts the letter in section 9 as a GitHub Discussion or issue on Kairos-IDE, or by any contact the… | ready to send, not sent |
| FQK-3 | 493 | Machine | "Choose your IDE" view, the default tile, and a safe Open for our own IDE (4.1, 4.2 and the launch rules in 4.3). The choice… | ~ built 2026-12-26 with its tests (docs/features/ide-chooser.md in nexus-engine). Windows run on the owner's… |
| FQK-4 | 494 | Machine | Kairos tile: find and open (way 1 in 4.3). An opt-in module with its own off switch kept by the app, not by the window, and left… | ~ 2026-12-26: the switch, the tile and its warning box, only in builds made for testing. On Windows the tile… |
| FQK-43 | 495 | Build | Find and open a Windows build of the fork through the external IDE contract (4.7). NEXUS side only, in the opt-in module of… | ~ 2026-12-26: the rules that do not depend on Windows, with tests that compare them with the contract page.… |
| FQK-5 | 496 | Machine | Fetch a pinned Kairos, verify, stop (way 2). This is new code: nothing in the engine fetches with git today, and the ARTEX… | after FQK-4 and, ideally, the author's reply |
| FQK-6 | 497 | Build | E, I; T export only | ~ 2026-12-26: NEXUS writes and reads the folder, with a card in the IDE / ADE tab… |
| FQK-7 | 498 | Build | Hand-off over MCP. No new tool: a budgeted mode on the existing coord_read and develop_read tools, which calls the FQK-16… | ~ 2026-12-26: read-only switch, budgets on both read tools, waiting list with Accept and Decline in the… |
| FQK-8 | 499 | Machine | Open from NEXUS. P2P-AI-IDE imports a hand-off folder picked in the system picker into the Agent workspace under the same ids.… | ~ 2026-12-26: built in P2P-AI-IDE (docs/features/project-handoff.md there). Open: once by hand on the… |
| FQK-9 | 500 | Owner | Hand a task to Kairos through its own command line. The first version only shows a command to copy. That command holds only… | owner decision (8.2), and after the FQK-1 source map |
| FQK-41 | 501 | Build | Our IDE says its version and whether it is running. A version flag, a single-instance rule (a second start focuses the first… | ~ 2026-12-26: built in P2P-AI-IDE (docs/features/single-instance.md there). Open: NEXUS reads the marker and… |
| FQK-42 | 502 | Build | Board record v2. A new ade/v2 record in the IDE and a develop-export/v2 file: a revision per record, a list of deleted ids, the… | ~ 2026-12-26: develop-export/v2 in the engine and the IDE. 1,000 generated boards there and back; v1 files… |
| FQK-10 | 508 | Build | E (shared by I, T) |  |
| FQK-11 | 509 | Build | E, then I, T |  |
| FQK-12 | 510 | Build | Fixed-context audit. Measure everything sent before the person's request for each agent kind (the CLI worker with lean mode on).… |  |
| FQK-13 | 516 | Build | Secret check on every memory write. A safety fix, on by default. Covered: engine coordinator rules, suggestions and memory notes… | ~ 2026-12-26: engine coordinator rules, suggestions, notes and all MCP writes; the IDE's notes and board;… |
| FQK-14 | 517 | Build | E, I; T after the owner's decision |  |
| FQK-15 | 518 | Build | E, I; T after the owner's decision |  |
| FQK-16 | 519 | Build | Budgeted start block. One small routine chooses which saved facts an agent sees when it starts. There is a token limit. Facts… |  |
| FQK-17 | 520 | Measure | Scoped one-line fact files (person, project, task): one bullet per fact, the person's own lines never rewritten, tools only… |  |
| FQK-18 | 521 | Build | Tool-free helper call. One function for small decisions (capture, matching, verdicts): fresh context, an asserted empty tool… |  |
| FQK-19 | 522 | Build | E, I; T after the owner's decision |  |
| FQK-20 | 523 | Build | Match new work to an existing task. First a keyword ranking that offers up to three "Continue this task?" choices with no model… |  |
| FQK-21 | 529 | Build | One focus list across projects. At most five items in total, picked from all projects, then the rest. The manual order is kept… |  |
| FQK-22 | 530 | Build | Task search with field words, and switchable ordering. It filters on each keystroke; a bare word that equals a state (or a… |  |
| FQK-23 | 531 | Build | One plan per task, a start card, a few commands every agent uses. A lasting task folder in the app data folder, outside the… |  |
| FQK-24 | 532 | Build | Honest status. Every agent row shows exactly one of requested, running, waiting on you, stopped, unknown, as a word plus an… |  |
| FQK-25 | 533 | Build | Needs-you records. One lasting record per situation, so repeats update the same record; agents may only propose a review; at… |  |
| FQK-26 | 534 | Build | Held turns and honest recall. IDE: each agent chat turn is journalled before it is sent; after a close or crash, pending changes… |  |
| FQK-27 | 535 | Build | E, T, then I |  |
| FQK-28 | 536 | Measure | E, T, then I | study first |
| FQK-29 | 537 | Build | T, E; I shows the receipt |  |
| FQK-30 | 538 | Build | I, then E; T branch only |  |
| FQK-31 | 539 | Build | Decision points bound to a checkpoint. It adds one thing: a checkpoint id on the existing decision record. In the IDE it uses… |  |
| FQK-32 | 540 | Build | A hand-over, nothing is built here. Two ideas go to the rows that own them. To NTI-63 (nexus schedule, built): after a missed… | hand to NTI-63 and SHP-20 |
| FQK-33 | 541 | Build | E, T, then I |  |
| FQK-34 | 542 | Build | I, then E, T |  |
| FQK-35 | 543 | Machine | UX lessons as an automated click-through audit. The twelve checks listed under this table, in each app's click-through harness.… |  |
| FQK-36 | 544 | Machine | Capacity advisor measured on the owner's PC: whole-machine load, model fit and live workers give "room for N more". Advice only.… | PC only |
| FQK-37 | 565 | Build | Signed, scoped facts between my own devices. Sharing between machines is the sources' idea; the signed form without a server is… | needs FQK-13, FQK-14 |
| FQK-38 | 566 | Build | My queue, order and plans on every machine. Each record type has its own conflict rule, taken from the NR-11 sync fabric or with… |  |
| FQK-39 | 567 | Owner | Team scope in Cluster Rooms (TandemForge only today; rooms already share a task board): a shared plan and facts with per-scope… | owner decision |
| FQK-40 | 568 | Build | Needs-you relay. A second device may answer only board decisions that a channel could already make. It may never answer a system… | agree with SHP-N9 |

## [docs/roadmap/LTX-CONCEPTS-PLAN.md](LTX-CONCEPTS-PLAN.md) (51)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| LTX-E1 | 122 | Machine | Media job planner. A new opt-in module prices a picture or video request in latent cells (width/8 x height/8 x frames), predicts… | ~ built, opt-in, SD-Turbo law measured in the cloud and confirmed on a Windows PC (sections 6.2, 6.5); runs… |
| LTX-E5 | 126 | Build | Measured-cell harness. A script runs real jobs under a hard memory cap and binary-searches the limit, records peak memory and… | ~ first version: scripts/real/media_plan_cells.py and the probe measure a grid, hold cells back for checking… |
| LTX-E6 | 127 | Build | Evict and retry once. On an allocation failure in a media engine, unload idle residents (RTM-9), retry one rung lower on the… |  |
| LTX-E7 | 128 | Build | Studio shows the plan: sizes and frame counts that do not fit are greyed out with the reason and the numbers; a memory meter; a… |  |
| LTX-E8 | 129 | Build | Join the frontier with nexus-fit: proven model loads and context sizes for language models |  |
| LTX-E9 | 134 | Machine | Lanes on the job registry. A lane per resource or provider (local CPU, local GPU, each provider); set once from the stored spec;… |  |
| LTX-E10 | 135 | Build | Provider job id and orphan cancel for jobs sent to a gateway, a peer or a 9router provider: store the id when the provider… |  |
| LTX-E11 | 136 | Build | Never-wait device lease for short side steps (prompt rewrite, thumbnail, classifier) on top of gpu_safety::lock(); on refusal… |  |
| LTX-N1 | 137 | Build | The same id and cancel contract on gateway jobs, with the id in the receipt, so a client that crashed does not leave paid work… |  |
| LTX-E12 | 142 | Build | Recipes as data. registry/media-recipes.json with a schema: id, mode, engine, adapter, trigger phrase, strength range, required… |  |
| LTX-D1 | 143 | Build | Studio home becomes a tool gallery: one entry per recipe, quick search, deep link nexus://studio/<tool> (allow-listed like… |  |
| LTX-E13 | 144 | Build | Prompt rewrite with rules. Off, auto or manual; local model by default; trigger phrase kept and re-checked; no second rewrite;… |  |
| LTX-E14 | 145 | Build | Assistant as a queue client. Job numbers per turn, stable ids with input equality so a retry returns the first job, a cap per… |  |
| LTX-E15 | 146 | Build | An adapter that does not match the model is reported, never skipped silently (check image_lora.rs first) |  |
| LTX-D2 | 147 | Build | Assets page over the output registry: path-free ids, thumbnails, "ask about this" |  |
| LTX-E16 | 152 | Build | LAN Remote core. One-time grant (5 minutes, single use) exchanged for a device session; revoke list; failed-exchange limit; no… |  |
| LTX-D3 | 153 | Build | Desktop Remote page: QR (reuse settings_pack::qr_rows), device list, revoke |  |
| LTX-N2 | 154 | Build | Beyond the LAN (LTX's stated non-goal): carry the Remote surface over the peer swarm's end-to-end channel, so no central relay… |  |
| LTX-E17 | 162 | Build | Windows with carry frames and a reference still for the native clip, to pass 16 frames under the same memory; measure drift with… | OGEC |
| LTX-E18 | 163 | Build | Learned motion: test a motion module of the AnimateDiff family (LongAnimateDiff, 16 to 64 frames) against Text2Video-Zero on the… | NRT |
| LTX-E19 | 164 | Build | Negative prompts for few-step models by steering the cross-attention output (NAG idea): measure prompt adherence against the… | NRT |
| LTX-E20 | 165 | Measure | Gradient-estimation denoise loop (fewer steps): benchmark on SD 2.1 and SDXL | NRT |
| LTX-E21 | 166 | Measure | Two stages: small first pass, latent upscale, short refine: benchmark on SDXL | NRT |
| LTX-E22 | 167 | Measure | Permissive fast picture model. Study Z-Image-Turbo (Apache-2.0, 6B, 8 steps) as the licence-clean partner of SD-Turbo (Stability… |  |
| LTX-E23 | 168 | Machine | LTX-2.x through a separate helper process (their Apache-2.0 pipelines), for machines with a 16 to 24 GB GPU: text, image and… |  |
| LTX-E24 | 169 | Owner | Research: what a native LTX-class engine needs (22B transformer, Gemma 4 12B encoder, video and audio VAE). Needs the GPU path,… |  |
| LTX-E25 | 170 | Build | Invisible marks (VideoSeal, AudioSeal) beside the signed mark, opt-in, with a detect route; documented as "not a signature" |  |
| LTX-E26 | 171 | Build | Licence ids ltx-2-community and ltx-2x-community in licence detection and pools (LIC): opt-in, not permissive, revenue notice… |  |
| LTX-E27 | 172 | Build | Control pre-processors with permissive weights (depth, pose) and training recipes as data for native LoRA training |  |
| LTX-E31 | 176 | Connect | Native diffusion transformer engine with flow-matching samplers (asked by the coordinator 2026-12-22; OGEC-8 waits on it). The… | ~ NRT, OGEC. Step 0 done 2026-12-22 (section 4.5.2): Sana-Sprint passes the gate at 1,024 pixels (28 s… |
| LTX-N3 | 178 | Measure | Research: spread guided tiles or decode bands of one job over peers (their "tiled data-parallel" and "distributed decoder"),… |  |
| LTX-X2 | 334 | Build | Generated contracts with a drift check: the route list becomes front-end types, and CI fails when the generated file differs… |  |
| LTX-X3 | 335 | Build | Write the service-boundary rule into the contributor guides: tests fake only at the side-effect boundary; one place logs… |  |
| LTX-X4 | 336 | Machine | A "measuring cells" page for PC runs (mains power, sleep block, background users, cold and warm) used by every thread that… |  |
| LTX-X5 | 337 | Build | Listing pattern for the NEXUS MCP gateway in editor directories: install configuration only, sign-in discovered from the server,… |  |
| LTX-X6 | 338 | Build | Updates: a periodic check and "never restart while a job runs" |  |
| LTX-X7 | 339 | Machine | Hardware floor notice: replace only the tools that cannot run; keep the rest of the app |  |
| LTX-I1 | 344 | Build | Conflict mender and marker check in the repository (LTX-X1), then a "Mend log conflicts" action in Source Control and in… | ~ script, tests and manual are in the repository; the Source Control action is open (section 6.1) |
| LTX-I2 | 345 | Build | Lanes for agent work. One local lane (the local model and sandbox), one lane per gateway; fixed at enqueue; after a crash the… |  |
| LTX-I3 | 346 | Build | Before a mission starts: will it fit and how long, with numbers; joins budgets.rs (SHP-14) and bandwidth_fit_advisor.rs |  |
| LTX-I4 | 347 | Build | Recipe gallery for development tasks: each recipe names its inputs, has quick search and a deep link |  |
| LTX-I5 | 348 | Build | Phone approvals: pair by QR over the LAN Remote core and allow or decline held runs and writes from the phone; revoke per device |  |
| LTX-I6 | 349 | Build | Numbered, idempotent mission steps: a retry returns the first step instead of running it twice |  |
| LTX-I7 | 350 | Build | One set of screens for the desktop app and the VS Code extension through a host adapter, with a lint rule that forbids direct… |  |
| LTX-T2 | 356 | Build | Proof frontier for models. Record which local model and context size finished which kind of step cleanly on this machine;… |  |
| LTX-T3 | 357 | Build | Lanes: one local-model lane (memory), provider lanes beside it, never-wait lease for small steps |  |
| LTX-T4 | 358 | Build | Staged time estimate and budget check before a mission, corrected per machine and model |  |
| LTX-T5 | 359 | Build | Refusals with numbers in the Model Registry ("needs 15.8 GB, this machine has 12.0 GB") |  |
| LTX-T6 | 360 | Build | Approvals page reachable from a paired phone |  |
| LTX-PC-3 | 576 | Build | LAN Remote pairing from a real phone (after LTX-E16) | open |
| LTX-PC-4 | 577 | Machine | Fast SD-Turbo kernels on the PC (a processor without AVX-512): speed against the default, and at most 1 of 255 apart. Exact… | open |

## [docs/roadmap/SHEPRD-CONCEPTS-PLAN.md](SHEPRD-CONCEPTS-PLAN.md) (37)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| SHP-1 | 71 | Build | I, then E, T | ~ I built incl. UI 2026-12-22 (Path locks panel, person-only force unlock; the chat agent claims before each… |
| SHP-2 | 72 | Build | Turn checkpoints as hidden Git refs (refs/nexus/checkpoints/<branch>/<n>): a temporary index captures tracked + untracked… | ~ I built incl. UI 2026-12-22 (Checkpoints in Source Control; automatic checkpoints around agent turns,… |
| SHP-3 | 73 | Build | Agent worktrees. "New worktree for this agent / mission" (git worktree add under the app's data folder, never inside the repo),… | ~ I built incl. UI 2026-12-22 (Source Control > Agent worktrees; removal only after a report and a second… |
| SHP-4 | 74 | Build | Overlap reports ("pods"). Each agent announces plan PATH [SYMBOL]; the store reports other agents (other worktrees, and via… | ~ I built incl. UI 2026-12-22 (plans shared by a repository's worktrees, staged check, chat agent announces… |
| SHP-5 | 75 | Build | Repository memory shared across worktrees. Markdown is the source of truth, SQLite FTS index rebuildable; scoped reads (an… | ~ I built incl. UI 2026-12-22 (Agent workspace > Repository memory; notes shared by all worktrees; assistant… |
| SHP-6 | 80 | Build | Line-anchored review notes → one prompt. Notes on diff lines or files, numbered; "Send to agent" builds one prompt (path:line,… | ~ I built incl. UI 2026-12-22 (notes beside every diff, prompt into the chat box or Copy) |
| SHP-7 | 81 | Build | Annotate a page for the agent in the native browser (NTI-10): pick element / region, selector path + text + short HTML snippet +… |  |
| SHP-8 | 82 | Build | Test rail. nexus rail run -- <cmd> (and the IDE Run panel) streams per-test pass/fail into a side panel using the existing… | ~ I built 2026-12-22 (Run and test side panel, docs/features/test-rail.md in nexus-p2p-ide); E (nexus rail)… |
| SHP-9 | 83 | Build | Rewind and fork. Rewind a stopped chat to before a prompt (conversation and, optionally, files via SHP-2 checkpoints, with typed… | ~ I built incl. UI 2026-12-22 (Rewind and Fork in Agent chat; files only through the turn's start checkpoint… |
| SHP-10 | 84 | Build | Review service over MCP. Expose the Quality hub (QAH) as a review service an agent or another app can call, and accept external… |  |
| SHP-11 | 89 | Build | Durable turns. Journal each agent turn and queue (prompt, attachment paths, origin) before dispatch; after a crash everything… |  |
| SHP-12 | 90 | Build | Session daemon. Move Develop work loops and nexus agent sessions into a per-user daemon (supervisor.rs grows a session role) so… |  |
| SHP-13 | 91 | Build | Event stream with cursors. INSTANCE:SEQ cursors and wait commands over the coord / Develop stores so scripts and agents never… |  |
| SHP-14 | 96 | Build | Task budgets with one root ledger. turns / tokens / seconds; reserve a turn before dispatch, return it if delivery is refused;… | ~ I built incl. UI 2026-12-22 (Budget bar in Agent chat; reserve/release/settle in core agent_turn.rs,… |
| SHP-15 | 97 | Build | Proposed provider failover. When a provider returns a real usage-limit error (typed, not text-matched), offer "switch and share… |  |
| SHP-16 | 98 | Build | Traces. Redacted FTS index of agent sessions (NEXUS's own, and opt-in Claude Code / Codex session files) with "which session… |  |
| SHP-17 | 103 | Machine | Person-first machine lease queue. Exclusive driver lease on a machine (the owner's PC, a browser broker session, a VM) with… | ~ N built 2026-12-22 (SHP-N5, gateway coordinator queues) |
| SHP-18 | 104 | Build | Teleport a worktree (unpushed commits + uncommitted changes, secret-scanned) to another machine over nexus-swarm; smart dispatch… |  |
| SHP-19 | 105 | Build | Needs-you overview across machines: agents waiting first, then running, then done; answer from the row; snooze a busy chat until… |  |
| SHP-20 | 110 | Owner | Capped automations. Declarative steps (pull, run check, start agent with prompt) with required token and time caps, approval… |  |
| SHP-21 | 111 | Build | Declarative UI mods. A folder of JSON describing status items, side panels and palette commands, drawn in the app theme; no code… |  |
| SHP-22 | 112 | Build | One command catalog. One table generates the CLI subcommands, MCP tools and palette entries, so every Develop / coord action is… |  |
| SHP-23 | 113 | Machine | Demo mode with a scripted fake backend and a journal of what would have happened; used by the click-through screenshot harnesses… |  |
| SHP-24 | 114 | Build | Local merge queue for many threads. Threads offer commits; a private checkout assembles a replaceable future branch and runs the… |  |
| SHP-25 | 115 | Build | Nightly consolidation ("dreaming") for coordinator memory: summarise the day's notes and lessons (LRN) into proposals the person… |  |
| SHP-N1 | 129 | Machine | My fleet: a signed membership log. Each of a person's machines and phones signs add / remove / label operations with its node… | ~ built 2026-12-22: library internal/fleet + gateway carrier fleet_log.go (GATEWAY_FLEET_LOG, /v1/fleet/log,… |
| SHP-N3 | 131 | Connect | End-to-end tunnel inside relayed streams with a post-quantum hybrid handshake (X25519 + ML-KEM-768, FIPS 203) so the relay only… |  |
| SHP-N6 | 134 | Machine | Smart dispatch across my fleet. "Where should this run?" ranks my machines by free slots, hardware claims, fit card and network… | ~ read-only slice built 2026-12-22 in the Go gateway: POST /v1/fleet/dispatch answers a live member's signed… |
| SHP-N7 | 135 | Build | Teleport a workspace between my machines. Move a checkout with unpushed commits and uncommitted changes, secret-scanned,… |  |
| SHP-N8 | 136 | Build | Borrow a sandbox or VM on another of my machines with the same claim commands as a local one, when the local slots are full |  |
| SHP-N9 | 137 | Build | Phone and browser remote control. Pair with a code both sides confirm (dual approval); follow agents, answer their questions and… |  |
| SHP-N10 | 138 | Build | Typed host API when SSH is off. A host whose SSH is disabled by policy is still reachable for chats, terminals and files through… |  |
| SHP-N11 | 139 | Build | Fleet-wide traces and usage. Agent session index and token / credit usage replicated across my machines, bound to the host id… |  |
| SHP-N12 | 140 | Build | Shared workspace layout per node. One small document per node (bounded size and counts) listing its workspaces and agent tabs,… |  |
| SHP-N13 | 141 | Build | Read-only session sharing. A live link or a fixed snapshot of an agent conversation for a guest, end-to-end encrypted, admission… |  |
| SHP-N14 | 142 | Build | My fleet as local CI runners. Idle machines of my fleet take queued local-CI replay jobs (the owner's "prove CI locally before… |  |
| SHP-N15 | 143 | Machine | Forward a listening port of a remote agent's dev server to my machine over the tunnel, loopback only, opt-in per port, shown in… | ~ built 2026-12-22 in the Go agent (internal/reach/portforward.go, portforwardadmin.go; p2preach serve… |
