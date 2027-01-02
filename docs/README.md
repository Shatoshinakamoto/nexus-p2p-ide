# P2P-AI IDE documentation

The IDE's plan and its decisions (ADR-029) live in the P2P-AI repository: `docs/restructure/agentic-ide-plan.md`.

| Document | Description |
|---|---|
| [roadmap/BUILD-GUIDE.md](roadmap/BUILD-GUIDE.md) | Step-by-step guide to the open roadmap goals and how each is checked |
| [roadmap/BUILD-GUIDE-ROWS.md](roadmap/BUILD-GUIDE-ROWS.md) | Every open table row with its source line (generated 2027-01-02) |
| [features/site-pages.md](features/site-pages.md) | Pages of the documentation site: how a page is written, what the builder adds from the source code, and what it refuses |
| [commands/site-tools.md](commands/site-tools.md) | `site/tools`: build, check and test the documentation site |
| [files/site-documents.md](files/site-documents.md) | Which documents of this repository the public site shows, and what is taken out of them first |
| [files/site-example-files.md](files/site-example-files.md) | `site/examples/files/`: the files and small programs that the example pages show, every option and every file |
| [configuration/site-tools-package.md](configuration/site-tools-package.md) | `site/tools/package.json`: the packages of the site builder with versions and check date |
| [features/site-visual-flows.md](features/site-visual-flows.md) | Visuals page of the documentation site: each panel is a flow file whose four steps cite real source files and names, checked on every build |
| [files/site-visual-flows.md](files/site-visual-flows.md) | `site/tools/flows/*.json`: format of a flow file and every flow with its source files |
| [commands/site-check-flows.md](commands/site-check-flows.md) | `site/tools/check-flows.mjs`: checks that every file and name a visual cites is in the repository |
| [features/site-roadmap-page.md](features/site-roadmap-page.md) | Roadmap page of the documentation site, written from the plan files and the archived test runs |
| [files/site-ecosystem.md](files/site-ecosystem.md) | `site/tools/ecosystem.json`: the list of public NEXUS sites every page of the documentation site links to, every entry and both allow-lists |
| [commands/site-browse.md](commands/site-browse.md) | `site/tools/browse.mjs`: opens every page of the site in a real browser, desktop and phone, and reports what does not work or does not fit |
| [commands/site-check-ecosystem.md](commands/site-check-ecosystem.md) | `site/tools/check-ecosystem.mjs`: checks the links between the NEXUS sites, offline or with `--live` |
| [configuration/site-vercel.md](configuration/site-vercel.md) | `site/vercel.json`: which branches deploy, when a deployment is skipped, redirects and every security header |
| [configuration/site-live-workflow.md](configuration/site-live-workflow.md) | `.github/workflows/site-live.yml`: moves the branch Vercel deploys, only when `site/` changed on `main` |
| [features/project-memory-snapshot.md](./features/project-memory-snapshot.md) | Project memory snapshot: the Claude project's memory, instructions and standing workflow rules copied into [`project-memory/`](./project-memory/README.md); refreshed with [`commands/sync-project-memory.md`](./commands/sync-project-memory.md). |
| [../CREDITS.md](../CREDITS.md) | Credits and inspirations (VS Code, VSCodium, Open VSX, Claude, NEXUS Develop, Hermes, FocusQueue, OpenClaw, Codex, OpenCode) with licence notes |
| [ROADMAP.md](ROADMAP.md) | Roadmap and checklist: where each phase (I0 to I9, side track X) stands, with the PR that shipped it |
| [roadmap/UNIVERSAL-ROADMAP.md](roadmap/UNIVERSAL-ROADMAP.md) | Universal roadmap index with generated totals, and the 2026-12-05 owner goals for the IDE |
| [`roadmap/OMASHEET-CONCEPTS.md`](./roadmap/OMASHEET-CONCEPTS.md) | Omasheet concepts plan (OMS, 2026-12-21): this repo's rows; full plan and `.nxs` format in nexus-engine. |
| [commands/universal-roadmap-inventory.md](commands/universal-roadmap-inventory.md) | The census script and its `--check` |
| [roadmap/HYBRID-IDE-ADE-PLAN.md](roadmap/HYBRID-IDE-ADE-PLAN.md) | Hybrid IDE + ADE plan (HX ids): brainstorm, Develop-tab and network features, Open VSX display, inspirations and licences, PC pass list |
| [roadmap/VIDEO-REFERENCE-FOLLOW-UPS.md](roadmap/VIDEO-REFERENCE-FOLLOW-UPS.md) | Follow-ups from the video references for this repo (VID rows) |
| [roadmap/COMMUNITY-SHARING-HUB.md](roadmap/COMMUNITY-SHARING-HUB.md) | Plan (2026-12-21, CSH ids): this repo's rows for the decentralized community sharing hub; full plan in nexus-engine |
| [roadmap/NETWORK-BENCHMARK-SCORING.md](roadmap/NETWORK-BENCHMARK-SCORING.md) | Plan (2026-12-21, NBS ids): this repo's rows for network benchmark scoring; full plan in nexus-engine |
| [roadmap/SHEPRD-CONCEPTS-PLAN.md](roadmap/SHEPRD-CONCEPTS-PLAN.md) | Plan (2026-12-21, SHP ids): concepts from the Sheprd agent workspace for NEXUS, this IDE, TandemForge and nexus-p2p-network; SHP-1/SHP-2 core built here |
| [roadmap/LTX-CONCEPTS-PLAN.md](roadmap/LTX-CONCEPTS-PLAN.md) | Plan (2026-12-22, LTX ids): concepts from LTX Desktop, the Lightricks repositories and ltx.io for NEXUS, this IDE and TandemForge (copy of the nexus-engine master); rows LTX-I1..I7 are this repository's; the conflict mender (LTX-X1, LTX-I1) is built here |
| [roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md) | Plan (2026-12-22, FQK ids): concepts from FocusQueue (no licence published) and Kairos-IDE (AGPL-3.0-only), ideas only, for NEXUS, this IDE and TandemForge; the two-IDE choice in NEXUS Desktop keeps this IDE as the default; the owner decided that licences stay and Kairos-derived code goes only into a separate AGPL-3.0 fork; copy of the master in nexus-engine; built here so far: the IDE side of FQK-6/8/13/41/42 ([changelog](CHANGELOG.md), 2026-12-26) |
| [features/licence-awareness.md](features/licence-awareness.md) | I8b: licence refusals as actionable messages and the served model's licence receipt; threat model and controls |
| [features/develop-parity-contract.md](features/develop-parity-contract.md) | I8e: how Agent workspace records map onto NEXUS Develop records and ids; approvals never travel |
| [features/project-handoff.md](features/project-handoff.md) | FQK-6/8/42: give the Agent workspace board to NEXUS and take it back as a folder of files (`nexus-handoff/v1`, `develop-export/v2`), with a preview first; format, threat model and controls |
| [features/single-instance.md](features/single-instance.md) | FQK-41: a second start shows the open window; how another program sees whether the IDE runs; threat model and limits |
| [commands/p2p-ide.md](commands/p2p-ide.md) | The IDE's own command line: `--version`, `--new-window` |
| [commands/single-instance-e2e.md](commands/single-instance-e2e.md) | `scripts/single_instance_e2e.py`: second starts, kills and options with the real program on Linux |
| [features/a2a-dispatch.md](features/a2a-dispatch.md) | A2A-3: send an Agent workspace item to an allow-listed, signature-pinned A2A 1.0 agent (opt-in, off in Offline Mode); threat model and controls |
| [features/sheets-and-checkers.md](features/sheets-and-checkers.md) | OMS-I1 to I3: `.nxs` sheets in the editor (colours, problems, values, grid), page previews with numbers from sheets, and file checkers for the assistant and the board |
| [files/nxs-book-json.md](files/nxs-book-json.md) | `nxs-book-v1`: a calculated sheet as JSON, the grid edits, and the recorded answers of the window test |
| [commands/sync-nexus-sheet.md](commands/sync-nexus-sheet.md) | `scripts/sync_nexus_sheet.py`: copies the sheet reader from nexus-engine, or compares the two |
| [roadmap/OMASHEET-CONCEPTS.md](roadmap/OMASHEET-CONCEPTS.md) | OMS ids: this repository's rows of the omasheet concepts plan; built 2026-12-26 |
| [features/ade-board.md](features/ade-board.md) | HX-1/HX-5: the agent-workspace board and the Open VSX extension detail record; threat model and controls |
| [features/mcp-nx-tools.md](features/mcp-nx-tools.md) | HX-17: read-only list of the MCP tools NEXUS Proxy's MCP-NX layer knows; threat model and controls |
| [features/community-panel.md](features/community-panel.md) | CSH-23: Community hub view: search, signed item view, hash-checked text installs into the workspace, and publishing from it with a redaction review |
| [features/benchmark-scores.md](features/benchmark-scores.md) | NBS-51: benchmark scores in the model lists and minimum scores per kind of work (chat, agent work, missions), checked before anything is sent; threat model and controls |
| [configuration/bench-scores.md](configuration/bench-scores.md) | `bench-scores.json`: the benchmark files, this computer's class, the minimum scores and entries picked by hand, every key |
| [configuration/community-publish.md](configuration/community-publish.md) | `community-publish.json`: which `nexus-share` program the Publish tab uses |
| [features/nexus-node-status.md](features/nexus-node-status.md) | HX-14/HX-15: read-only peer-swarm and network-training status of the local NEXUS Runtime; threat model and controls |
| [features/context-ring.md](features/context-ring.md) | HX-13: Chat context ring (window from /api/show, usage estimate); threat model and limits |
| [features/explain-folder.md](features/explain-folder.md) | HX-19: "Explain this folder" chat draft from a local overview; prompt-injection fencing |
| [features/settings-export.md](features/settings-export.md) | HX-16: export/import IDE settings as a file (no keys); threat model |
| [features/distribution-profile.md](features/distribution-profile.md) | I9/G-12: distribution profiles (build name, settings preset, links) for downstream builds such as the private master IDE |
| [files/ide-profile-v1.md](files/ide-profile-v1.md) | Format of `p2p-ide-profile/v1`, every key |
| [files/ide-settings-v1.md](files/ide-settings-v1.md) | Format of the IDE settings file `p2p-ide-settings/v1`, every key |
| [commands/settings-share-checks.md](commands/settings-share-checks.md) | Gateway and runtime check scripts: share-code relay e2e, envelope cross-check, project licence view e2e, NEXUS fit e2e, MCP tools e2e, minimum benchmark scores e2e |
| [user-guide.md](user-guide.md) | **The user guide, a screenshot tour**: every view of the IDE, what it does and how to use it |
| [commands/docs-screenshots.md](commands/docs-screenshots.md) | `app/tests/docs-shots.mjs`: retakes the screenshots in `docs/images/` |
| [CHANGELOG.md](CHANGELOG.md) | Every addition, change, fix and removal, newest first |
| [SECURITY-LOG.md](SECURITY-LOG.md) | Security fixes, hardening and accepted risks |
| [security-audit-2026-12-05.md](security-audit-2026-12-05.md) | Security and source audit of 2026-12-05: scanners, findings AUD-IDE-01..02, open checklist |
| [features/editor-shell.md](features/editor-shell.md) | Phase I1: open a folder, explorer, Monaco tabs, save with conflict check, search; threat model and controls |
| [features/gateways-and-chat.md](features/gateways-and-chat.md) | Phase I2a: saved gateways (local and manual), keys in the OS keychain, streamed chat, chat history; threat model and controls |
| [features/engine-routing.md](features/engine-routing.md) | I8a: optional engine policy and route per gateway (Ollama or NEXUS lanes, tier order), read-only status and refusals; threat model and controls |
| [features/transcript-secret-redactor.md](features/transcript-secret-redactor.md) | D05: `core::secret_redactor` masks secrets/API keys in saved chat transcripts and exports, and refuses them in boards and notes (ReDoS-free scanners); shapes table, threat model and controls |
| [features/activity-audit-chain.md](features/activity-audit-chain.md) | D02: tamper-evident SHA-256 hash chain for the IDE activity audit trail (`core::audit_chain`); fail-closed verification, threat model and controls |
| [features/workspace-lease.md](features/workspace-lease.md) | D01: per-workspace cross-window advisory lease (`core::workspace_lock`); O_EXCL claim, TTL takeover, fail-closed, threat model and controls |
| [features/agent-path-locks.md](features/agent-path-locks.md) | SHP-1: path-scoped advisory locks between agents (`core::agent_locks`): atomic claims, FIFO waiters, deadlock refusal, person-only force unlock |
| [features/turn-checkpoints.md](features/turn-checkpoints.md) | SHP-2: turn checkpoints as hidden Git refs (`core::checkpoints`): capture with a private index, likely secrets left out, list, diff, restore with a safety checkpoint that never touches unsaved files |
| [features/agent-worktrees.md](features/agent-worktrees.md) | SHP-3: one Git worktree and branch per agent in the app's data folder (`core::agent_worktrees`); checked removal; source control and checkpoints in linked worktrees |
| [features/repository-memory.md](features/repository-memory.md) | SHP-5: Markdown notes of a repository shared by all its worktrees (`core::repo_memory`); given to the chat assistant as labelled data within two separate budgets; the assistant may only propose a note |
| [features/overlap-reports.md](features/overlap-reports.md) | SHP-4: announced plans (path, symbol) shared by a repository's worktrees and a staged check before commit (`core::overlap`); hints only |
| [features/review-notes.md](features/review-notes.md) | SHP-6: line-anchored review notes sent to the agent as one prompt (`core::review_notes`): new/edited only, withdraw, never to an agent asking the person |
| [features/task-budgets.md](features/task-budgets.md) | SHP-14: task budgets of turns/tokens/seconds with one root ledger shared by helper agents (`core::budgets`) |
| [features/rewind-and-fork.md](features/rewind-and-fork.md) | SHP-9: rewind a stopped chat to before a prompt (files only through the turn's checkpoint, with typed confirmation) and fork from an answer into a new agent worktree with a reviewed text excerpt (`core::rewind_fork`) |
| [features/test-rail.md](features/test-rail.md) | SHP-8: test rail (`core::test_rail`): a side panel lists each test while a run is going; the exit status stays the verdict |
| [features/supply-chain-cve-gate.md](features/supply-chain-cve-gate.md) | D03/P08: supply-chain & CVE diff gate (`core::supply_chain_gate`); hardened download-pipe detection + SHA-256-verified advisory DB matcher, fail-closed, threat model and controls |
| [features/gitignore-file-index.md](features/gitignore-file-index.md) | D02: gitignore-aware fast file index for a workspace (`core::file_index`); regex-free glob matcher, bounded confined walk, threat model and controls |
| [features/precommit-secret-scan.md](features/precommit-secret-scan.md) | D02: pre-commit secret & private-key gate (`core::precommit_secret_scan`) that scans the staged diff and fails closed before a commit can leak a credential; threat model and controls |
| [features/per-hunk-accept-undo.md](features/per-hunk-accept-undo.md) | D03: per-hunk partial acceptance of an agent change and undo-after-accept snapshot restore (`core::edit_hunks`); lossless, version-checked, bounded; threat model and controls |
| [features/mission-snapshot-rollback.md](features/mission-snapshot-rollback.md) | D02: one-click mission snapshot rollback (`core::mission_snapshot`); capture pre-mission state and restore a whole mission's file changes, version-checked and bounded; threat model and controls |
| [features/command-risk-badges.md](features/command-risk-badges.md) | D04: advisory per-command risk classification (`core::command_risk`); low/medium/high badge + reasons for the run-approval UI, deny-by-default, ReDoS-free; threat model and controls |
| [features/extension-lockfile.md](features/extension-lockfile.md) | D08: reproducible, verifiable extension lockfile (`core::extension_lockfile`); pins version + SHA-256, pinned install plan, drift/tamper (`hash_mismatch`) detection; threat model and controls |
| [features/startup-integrity-check.md](features/startup-integrity-check.md) | D08: zero-trust startup integrity self-check (`core::startup_integrity`); Ed25519-signed baseline of critical files, fail-closed re-hash verify, symlink-safe & path-confined; threat model and controls |
| [features/slsa-provenance-sbom.md](features/slsa-provenance-sbom.md) | P12: CycloneDX 1.5 SBOM + signed SLSA/in-toto provenance (`core::sbom`); Ed25519-signed, embedded-key-pinned, subjects re-hashed, fail-closed verify; threat model and controls |
| [features/symbol-outline.md](features/symbol-outline.md) | D01/D09: dependency-free lexical symbol outline (`core::symbol_outline`) for Rust/JS/TS/Python/Go; comment & string blanking, no-regex, bounded; honest-scope (not a semantic AST); threat model and limitations |
| [features/signed-execution-receipts.md](features/signed-execution-receipts.md) | D04: signed, hash-chained, append-only execution receipt archive (`core::exec_receipt`); Ed25519 non-repudiation + SHA-256 tamper evidence, fail-closed verification, threat model and controls |
| [features/codex-local-sandbox.md](features/codex-local-sandbox.md) | PRC-F-25: macOS Seatbelt sandbox and "Codex sandbox on this computer" runner, remote Codex backend choice (opt-in); threat model and controls |
| [features/ide-dev-orchestrator.md](features/ide-dev-orchestrator.md) | PRC-F-23: Dev-Orchestrator sidecar, slot board, My sandboxes and setup pages (opt-in) |
| [features/ide-routing-pages.md](features/ide-routing-pages.md) | PRC-F-24: routing setup editing with the gateway's validation, presets, check, save and dry run |
| [features/long-runs.md](features/long-runs.md) | I8c/I8d: tool-lane check before an Autopilot mission (public-sandbox confirmation per mission) and the plan-and-log view that resumes after a disconnect |
| [features/agent-loop-contract.md](features/agent-loop-contract.md) | I8f: the agent-loop contract shared by the IDE, the VS Code extension, `p2pai` and the future NEXUS CLI |
| [features/embedding-contract.md](features/embedding-contract.md) | I8h: how the NEXUS desktop's IDE/ADE tab can host the IDE later (side-by-side first, in-process later) and what it must keep |
| [features/public-gateways.md](features/public-gateways.md) | Phase I2b: public gateway list from signed directory adverts, verified like the node; threat model and controls |
| [features/agent-tools.md](features/agent-tools.md) | Phase I3: chat tools on the open folder (list, read, search, propose edits) and the diff review; threat model and controls |
| [features/missions.md](features/missions.md) | Phase I4: send the folder to a gateway project, Autopilot and Auto Improve missions, approvals, proposals, review of returned work; threat model and controls |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Contributing: where tests may fake and where errors are logged (LTX-X3) |
| [features/log-mend.md](features/log-mend.md) | Mend log conflicts (LTX-I1): the Source Control button that keeps both sides' changelog and security-log entries after a merge |
| [features/source-control.md](features/source-control.md) | Phase I5a: the Source Control view (status, diff, stage, commit) through the installed git, with repository programs and hooks off; threat model and controls |
| [features/agent-commits.md](features/agent-commits.md) | Commit an agent's checkpoint (git_commit mode local) in your own repository after you approve it; patch checks and controls |
| [features/run-and-test.md](features/run-and-test.md) | Phase I5b: the Run and test view and the chat's runs with per-run approval, on the gateway sandbox; threat model and controls |
| [features/local-sandbox.md](features/local-sandbox.md) | Phase I5c: the local OS sandbox on this computer (Linux: namespaces, Landlock, seccomp), ported from TandemForge; threat model and controls |
| [features/container-runner.md](features/container-runner.md) | Phase I5d: the local container runner (Docker or Podman) with pinned Red Hat UBI images; threat model and controls |
| [features/extensions.md](features/extensions.md) | Phases I6a and I6b: the Extensions view, Open VSX search and verified install, themes, grammars and snippets, web extensions in a sandboxed worker; threat model and controls |
| [features/node-extensions-design.md](features/node-extensions-design.md) | Phase I6c: design for Node extensions (our own VS Code server build downloaded on first need, folder trust, local sidecar); done for Windows x64 and Linux x64 (Code Spell Checker runs in the desktop app); macOS waits for a builder; I6d optional Electron compatibility host |
| [files/jschardet-stub.md](files/jschardet-stub.md) | `app/stubs/jschardet`: the stand-in that keeps an unused LGPL library out of the installers |
| [files/app-data.md](files/app-data.md) | The IDE's own data files: `gateways.json`, `directories.json`, `links.json` and chat history, every key |
| [files/discovery-vectors.md](files/discovery-vectors.md) | The copy of the P2P-AI protocol's shared advert vectors used by the core tests, with provenance |
| [commands/app-scripts.md](commands/app-scripts.md) | The npm scripts and cargo commands used to build and test the app |
| [commands/live-gateway-e2e.md](commands/live-gateway-e2e.md) | The live check of missions and runs against a real P2P-AI gateway, node and sandbox (development only) |
| [commands/local-toolchains.md](commands/local-toolchains.md) | The live check of real toolchains (cargo, go, npm, make, unittest) inside the local sandbox (development only) |
| [commands/local-containers.md](commands/local-containers.md) | The live check of the container runner with a real engine, and every engine command and flag the IDE uses (development only) |
| [commands/electron-host-e2e.md](commands/electron-host-e2e.md) | `app/tests/electron-host-e2e.sh`: real server with and without the Electron compatibility host (I6d) |
| [commands/build-node-host.md](commands/build-node-host.md) | `scripts/build_node_host.py`: builds the Node extension host server from the editor's VS Code version |
| [commands/history-test.md](commands/history-test.md) | The test history recorder `scripts/history_test.py` (copied from the P2P-AI repository) |
| [commands/mend-conflicts.md](commands/mend-conflicts.md) | The conflict mender `scripts/mend_conflicts.py`: after a merge, keeps both sides' entries of `docs/CHANGELOG.md` and `docs/SECURITY-LOG.md`, rebuilds the HistoryTest index, refuses what it is not sure about; `--check` fails on leftover conflict markers (run in CI) |
| [commands/nexus-sbom.md](commands/nexus-sbom.md) | The `nexus-sbom` CLI: attest release artifacts with a signed SLSA provenance + CycloneDX SBOM, and verify against a pinned public key (audit #16) |
| [files/third-party-notices.md](files/third-party-notices.md) | `app/src-tauri/THIRD-PARTY-NOTICES.txt`: the licence texts shipped in the installers, how it is generated and checked |
| [features/vscode-extension.md](features/vscode-extension.md) | Side track X: the P2P-AI extension for VS Code and VSCodium (X1 chat and gateway picker, X2 agent tools with diff review, X3 missions), shared client and agent test cases with the IDE; threat model and controls |
| [commands/vscode-extension.md](commands/vscode-extension.md) | The extension's npm scripts: check, build, test, integration test in real VS Code, package; chat and Missions view smoke scripts |
| [features/account-sign-in.md](features/account-sign-in.md) | Phase A3: sign in to gateways with a P2P-AI account (system browser, loopback PKCE, refresh token in the OS keychain, 5-minute gateway tokens); threat model and controls |
| [commands/live-accounts-e2e.md](commands/live-accounts-e2e.md) | `scripts/live_accounts_e2e.mjs`: live check of account sign-in with the real account service, Go gateway and Chromium (development only) |
| [features/tandemforge-engine.md](features/tandemforge-engine.md) | Phase I7: use TandemForge on this computer as a model engine (pairing code, loopback only); threat model and controls |
| [features/nexus-engine.md](features/nexus-engine.md) | Use NEXUS Engine (`nexus-proxy` and `nexus-runtime`) on this computer without an API key (loopback only); threat model and controls |
| [commands/live-nexus-e2e.md](commands/live-nexus-e2e.md) | `scripts/live_nexus_e2e.py`: live end-to-end test against real `nexus-proxy` and `nexus-runtime` binaries (development only) |
| [features/installers.md](features/installers.md) | Windows and Linux installers and signed releases, built on the PC with the P2P-AI release script |
| [files/app-icons.md](files/app-icons.md) | The app icons: P2P-AI logo with the IDE badge, how they are built |
| [configuration/tauri-conf.md](configuration/tauri-conf.md) | `tauri.conf.json` (window, CSP) and `capabilities/default.json`, every key |
| [configuration/release-workflow.md](configuration/release-workflow.md) | `.github/workflows/release.yml` and `regenerate-roadmap-once.yml`: jobs, rights, what a tag publishes, why older alphas have no files |
| [configuration/release-signing.md](configuration/release-signing.md) | `PROVENANCE_SIGNING_SEED_B64` release-signing secret, the runtime key file, and publishing/pinning the provenance public key |
| [commands/npm-audit-gate.md](commands/npm-audit-gate.md) | The npm audit gate `scripts/npm_audit_gate.py`: shipped deps always strict, dated dev-only exceptions |
| [files/npm-audit-exceptions.md](files/npm-audit-exceptions.md) | `app/npm-audit-exceptions.json`: the dev-only advisory exceptions and why each is there |
| [files/advisory-db.md](files/advisory-db.md) | Operator-supplied advisory database for the CVE gate: JSON schema, every field, SHA-256 digest pinning, change rules and misconfiguration risks |
| [../HistoryTest/README.md](../HistoryTest/README.md) | The record of every test run |
