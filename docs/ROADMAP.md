# P2P-AI IDE roadmap and checklist

The plan and its decisions (ADR-029) live in the P2P-AI repository, `docs/restructure/agentic-ide-plan.md`, section 8.
This page tracks where each phase stands, with the pull request that shipped it. Tick items in the same commit
that ships them, then run `python3 scripts/universal_roadmap_inventory.py` (totals: [roadmap/UNIVERSAL-ROADMAP.md](roadmap/UNIVERSAL-ROADMAP.md)).

Status key: `[ ]` not started · `[~]` in progress or partly done · `[x]` done.
Last checked against `main` (d834367): 2026-11-23.

## Phases

- [x] **I0** Clickable mockup for Pheonix's approval (Design canvas, 2026-11-17)
- [x] **I1** Shell: open folder, explorer, Monaco tabs, save with conflict check, search, settings, no network (#1)
- [x] **I2** Gateways: local, manual and public list from signed adverts; keys in the OS keychain; streamed chat with history (#1)
- [x] **I3** Interactive agent: list, read, search and propose-edit tools on the open folder; diff review (#3)
- [x] **I4** Missions: sync to a gateway project, Autopilot and Auto Improve, Missions view, review of returned work (#4, Windows evidence #5)
- [x] **I5** Commands and tests, source control
  - [x] I5a Source Control view (#7)
  - [x] I5b Run and test on the gateway sandbox, per-run approval in chat (#9)
  - [x] I5c Local OS sandbox, Linux (#10) and Windows AppContainer (#11), ported from TandemForge
  - [x] I5d Local container runner, Docker or Podman, pinned UBI images (#12)
- [x] **I6** Extensions (design fixed in ADR-029 D1)
  - [x] I6a VS Code workbench services on Monaco (`@codingame/monaco-vscode-api`) and extension install from Open VSX by explicit user action (#17, 2026-11-21: themes, icon themes, grammars, snippets; [features/extensions.md](features/extensions.md)). Still to do: a live install from open-vsx.org on the PC
  - [x] I6b Web extensions in a Web Worker (2026-11-21, on #18: sandboxed iframe + worker, no Tauri commands; internet only when the person allows it per extension, through the core; [features/extensions.md](features/extensions.md#web-extensions-i6b)). Still to do: check in the desktop webviews on the PC
  - [x] I6c Node extension-host sidecar started by the Rust core, workspace trust (untrusted folder = no host), no gateway keys ([design](features/node-extensions-design.md), accepted 2026-11-22: VSCodium server downloaded on first need. Built: I6c-1 core (#20), I6c-2 editor wiring (install, trust, download and start, connection), I6c-3 real VSCodium 1.140.06880 pins, checked on the PC; PC click-through fixed 3 bugs and found that the server must match the editor's VS Code version (editor 1.145, newest VSCodium 1.143), now checked before connecting. I6c-4 (Pheonix chose to build our own server): scripts/build_node_host.py, Linux x64 1.145.2 server built and working with the real editor in the cloud. Published as pre-release node-host-1.145.2 on the IDE repo (made public 2026-11-22) and pinned for Linux x64 and Windows x64. Done 2026-11-22: Code Spell Checker from Open VSX runs in the Windows desktop app. macOS and Linux arm64 wait for a builder)
  - [x] I6d Optional Electron compatibility host for extensions with Electron-built native modules (download on first need, pinned and hashed, off by default). Done 2026-11-22: the same pinned server runs under Electron 43.8.3 in Node mode; a test extension with an Electron-only native module runs with it in the cloud ([design section 11](features/node-extensions-design.md#11-electron-compatibility-host-i6d)); on the PC the Windows desktop app downloaded Electron and ran Code Spell Checker with it ([run](../HistoryTest/runs/2026-11-22_200619Z_desktop-node-ext-electron_cc16e75/RUN.md))
- [x] **I7** TandemForge local engine: the IDE pairs with a running TandemForge and uses its local models (owner's choice 2026-11-21; this branch; [features/tandemforge-engine.md](features/tandemforge-engine.md)). Still to do: both desktop apps side by side on the PC with a real model

## Side tracks

- [x] **X** VSCodium / VS Code extension ([page](features/vscode-extension.md)). Its own TypeScript gateway client and agent tools and the IDE's Rust ones run the same test cases (`core/tests/vectors/gateway_client.json`, `agent_tools.json`, `missions.json`), so they behave the same. Phases: X1 chat and gateway picker, X2 local agent tools with diff review, X3 missions
  - [x] X1 chat view and gateway picker (2026-11-22; real VS Code 1.95.0 and 1.147.0)
  - [x] X2 local agent tools with diff review (2026-11-22; shared agent-tool test cases with the IDE; real VS Code 1.95.0 and 1.147.0)
  - [x] X3 missions (2026-11-22; shared mission test cases with the IDE; real VS Code 1.95.0 and 1.147.0)
- [x] **Accounts** Sign in to gateways with a P2P-AI account (ADR-030 phase A3, 2026-11-23; [features/account-sign-in.md](features/account-sign-in.md)): system browser with loopback PKCE, refresh token in the OS keychain, 5-minute token per gateway, one-time password change, sign out. Checked end to end with the real account service, Go gateway and Chromium. The VS Code extension signs in the same way (2026-11-23, five commands). Still to do: a desktop-app click-through on the PC
- [x] **NEXUS Engine** Discover and connect local `nexus-proxy` (`127.0.0.1:11435`, Agent chat + Context Packer + Data Airlock) and `nexus-runtime` (`127.0.0.1:11436`, native `.nexus` chat) without an API key ([features/nexus-engine.md](features/nexus-engine.md)), across core, Tauri desktop UI, and the VS Code extension; also fixed account-linked gateway model/mission loading in Chat & Missions views (2026-11-23)

## Also shipped

- App icons with the IDE badge (#2); installers, bundle settings and licence notices (#6); workspace access through a
  folder handle against link swaps (#8); third-party notices for the sandbox crates (#13); README and user guide (#14);
  npm audit gate (#15).

## Pass 6 integration backlog (2026-12-04, planning)

These items keep the IDE aligned with P2P-AI Pass 6 and nexus-engine planning. They do not
change the shipped I0-I7/X baseline above; they are follow-on work.

- [x] **I8a Engine-aware chat routing UX (read-only first):** surface gateway engine class (`ollama` / `nexus-proxy` / `nexus-native`) and routing reason in the chat/mission status line; no client-side routing decision. Built 2026-12-05 ([features/engine-routing.md](features/engine-routing.md)): opt-in per-gateway `X-P2P-Engine-Policy` / `X-P2P-Route` in the app and the VS Code extension (default: nothing sent), the chosen values shown read-only in the chat status line, and the gateway's routing refusals as fixed messages; shared cases `core/tests/vectors/routing.json`. Served engine shown since 2026-12-08 (HX-12, 7c5657f) from P2P-AI 8e9c2a05 `served_model_engine`. Not covered: missions have no routing (the gateway's `/v1/missions` does not read the headers).
- [x] **I8b Licence/profile awareness:** display project licence acceptance/routing profile (from gateway) and show refusal outcomes (`licence_denied/conflict/unknown/no_compatible`) as actionable UI, never as raw stack traces. Built 2026-12-08 ([features/licence-awareness.md](features/licence-awareness.md)): refusals as actionable messages in the app and the VS Code extension, served-model licence receipt in the app's chat; the project's accepted set shown read-only in Missions from P2P-AI `GET /v1/projects/{id}/licence` (58df9f76, IDE cb21eb9); local workspace detection (`core/src/licence.rs` `detect_workspace`, fail-closed on ambiguity/conflict, optional `X-P2P-Project-License` SPDX-only header) added 2026-12-24 (ADR-056 P3).
- [x] **I8c Tool-only sandbox nodes:** when a selected lane requires tools but no local sandbox, expose "run tools on remote sandbox node" as a mission option; require explicit user confirmation before sending work. Done 2026-12-05: Autopilot starts only where the copy lists an available `exec` tool, else "Find a gateway that runs tools"; public gateways need a per-mission confirmation (never stored). The gateway has no client-chosen tools node, so "remote sandbox" = a gateway that runs tools ([features/long-runs.md](features/long-runs.md); shared cases `core/tests/vectors/long_runs.json`).
- [x] **I8d Mid-prompt/long-horizon runs:** project plan/checkpoint view (goal, steps, last test result, next action) backed by gateway/agent-run state; resume after disconnect. Done 2026-12-05: "Plan and log" per mission (goal, steps, last test result, next action, events after the last seen sequence number, resume via the existing Resume) ([features/long-runs.md](features/long-runs.md)). Agent runs from chat are not in the view yet.
- [x] **I8e Develop-tab parity contract:** share run/artifact ids with P2P-AI-Private/nexus-engine develop tab; IDE remains its own app (no second agent loop implementation). IDE side done 2026-12-08: Develop-shaped export with shared `it_`/`ck_`/`nt_` ids ([features/develop-parity-contract.md](features/develop-parity-contract.md)); NEXUS side done 2026-12-08: Develop `boardImport` + "Import from the P2P-AI IDE" card (nexus-engine main 70935931).
- [x] **I8f Terminal/CLI parity:** document the same agent loop contract for `p2pai chat` / future nexus CLI (text-only, sandbox by default, JSON events). Done 2026-12-05 (docs): [features/agent-loop-contract.md](features/agent-loop-contract.md).
- [x] **I8h IDE/ADE drop-in tab:** keep the IDE's webview entry and core API embeddable so the NEXUS desktop's reserved IDE/ADE tab (owner goal G-22, 2026-12-05) can host it later; no NEXUS-side work here. Done 2026-12-05 as a written contract: [features/embedding-contract.md](features/embedding-contract.md) (side-by-side process first, in-process later; same command surface, CSP, keychain and one agent loop).
- [x] **I9 Private fork:** a private fork in P2P-AI-Private for autopilot and auto-improve with the master gateway, only after I8 is finished and the maintainer decides (owner goal G-12). 2026-12-08, owner said go: built without a fork as this repository at a pinned commit plus a distribution profile ([features/distribution-profile.md](features/distribution-profile.md); private PRV-12, main 4c4c638). Closed 2026-12-12; remaining work lives in P2P-AI-Private PRV-12a (BUILD, master-only auto-improve) and PRV-12b (PC, signed installers).
- [ ] **I8g PC/manual checks still open:** I6a live Open VSX install, I6b webview check, I7 side-by-side TandemForge real-model check, Accounts desktop click-through, X (VS Code extension) run in a real VSCodium. Audit 2026-12-12 (PRC-F-12, F-13, F-14): I6, I7 and X are built and their cloud tests pass again (core, app, extension); nothing else in them can be done from the cloud, so these PC checks are all that is left of those three rows.

## Multi-upstream follow-ups (PRC-F-23 to F-25, 2026-12-12, opt-in, off by default)

- [~] **M7 IDE Dev-Orchestrator:** core built: Go gateway sidecar (pinned path and SHA-256, loopback, locked-down env, per-launch admin key; Unix process group and Windows Job Object launch + child-tree teardown), slot board and "My sandboxes" parsers, release/unblock bodies, sandbox setup command lines ([features/ide-dev-orchestrator.md](features/ide-dev-orchestrator.md), `core/src/dev_orch.rs`). Tauri commands and the page built 2026-12-12 (`devorch.rs`, `DevOrchView.tsx`), Windows sidecar launch enabled 2026-12-24, loopback-only admin guard (`require_loopback` including `dev_orch::peer_action`) and expanded pin/env/dry-run tests added 2027-01-01. Pure-code `PublicAdvertListing` model, closed-schema validator, bounded response parser, and loopback draft reader (`devorch_advert_validate` / `devorch_advert_preview`, `ipc.ts`) added 2027-01-01. Left: live run against the real gateway and a real node `(PC)`/`(HW)`, plus live directory publication (`GATEWAY_DISCOVERY_ADVERTISE=on`) and remote helper TLS/relay `(BUILD)`/`(PC)`/`(HW)`. Start with the real gateway program works on Linux since 2026-12-26 (enrolment token and node key made at each start).
- [~] **M9/M10 IDE Routing pages:** core built: typed routing setup with the gateway's validation, presets, check/save/dry-run client and parsers ([features/ide-routing-pages.md](features/ide-routing-pages.md), `core/src/routing_pages.rs`). Pages built 2026-12-12 (`RoutingPagesView.tsx`). Hardened loopback-only admin guard, strict decider loopback port validation, `routingPages.ts` `auto`/`combo:`/field/dry-run-prompt parity checks, combo-limit/prompt guards in `RoutingPagesView.tsx`, and expanded dry-run/validation tests added 2027-01-01. Picker-first (`CCR-3`) form editors for pickers (mode, default, `nexus_combo`, rules), deciders (loopback URL presets, models, confidence, timeout), NEXUS pool flags, and per-combo budgets/description/tiers/RTK with full `Setup::validate` parity added 2027-01-01. Left: a live save and dry run `(PC)`/`(HW)` and decider model licence check `(OWNER)`.
- [~] **M8 macOS sandbox in the IDE and M12 Codex runner:** core built: Seatbelt profile generator and `sandbox-exec` runner, pinned `p2p-codexbox-linux` runner, remote Codex backend choice through flow settings ([features/codex-local-sandbox.md](features/codex-local-sandbox.md), `core/src/codexbox.rs`). Left: a live run on a Mac and with the real helper (HW/PC), Tauri commands, page and `codex-local` Run entry built 2026-12-12.

**Security/ops notes:** sandbox default stays on; no gateway keys in extension hosts; explicit user action for extension install/network; licence/profile data is policy metadata, not secrets.

## Easy-to-use interfaces (shared plan UIX, 2026-12-26)

- [x] **UIX-31 IDE start page, short bar, search and choices:** goals in plain words, `Ctrl+Shift+P` over views and goals, choices in place of bare text boxes with a test that guards them, Browse and pin for programs ([features/easy-use-interface.md](features/easy-use-interface.md)). Built 2026-12-26.
- [ ] **UIX-31-PC One look in the real window:** Browse for the sandbox helper and the gateway program, a refused file, and `Ctrl+Shift+P` on Windows (PC/HW).

## Not planned now

- Signed installers and releases: paused until everything is implemented and tested (Pheonix, 2026-11-21).


## NEXUS shared workflow client integration (proposed)

The client-side adoption plan is documented in [NEXUS Shared Workflow Client Integration](features/nexus-shared-workflow-client.md). Begin with read-only discovery/status and artifact retrieval only after NEXUS WFR-4 provides verified principal-to-tenant binding. Never send the cluster-wide `NEXUS_MANAGEMENT_TOKEN` from the IDE. Preserve existing path confinement, diff review, and run approval. Remote execution is gated on signed leases, worker-side authorization and adversarial contract tests.

- [x] **I10 NEXUS workflow-v1 client:** after WFR-4, implement read-only discovery/status and bounded artifact retrieval with scoped credentials and no secret exposure to the renderer or extension hosts; enable remote execution only after WFR-5/WFR-6/WFR-8 are complete. Acceptance: cross-tenant denial, credential redaction, artifact digest verification, path confinement, approval invalidation and Windows/Linux tests. (`core/src/nexus_workflow.rs`: 5/5 tests pass)
- [x] **NXH-IDE-01** Clean unused `keep` assignment warnings on Win32 builds in `core/src/workspace.rs` and verify zero-warning `cargo clippy --workspace --all-targets -- -D warnings`.
