//! p2p-ide-core -- the P2P-AI IDE's Rust core (docs/features/editor-shell.md).
//!
//! Purpose: every operation on the user's files goes through this crate, so the Tauri shell stays a thin layer of
//! typed commands and the same checks later bind the local agent tools (phase I3).
//! Trust boundary: callers pass webview input straight in; the crate checks it (see workspace.rs for the controls).
//! Phase I2 adds the network side: saved gateways ([`gateways`]), the HTTPS client for models and streamed chat
//! ([`client`]), chat history ([`chats`]) and the small-file store they share ([`store`]). Phase I3 adds the chat
//! tools ([`agent`]); phase I4 the gateway project API ([`gwapi`]) and missions support ([`projects`]); phase I5
//! source control through the installed git ([`scm`]). Phase I7 finds a TandemForge running on this computer
//! ([`tandemforge`]) and uses it as a model engine.
//! Dependencies: serde, serde_json, sha2, ureq (see Cargo.toml).

/// A2A 1.0 client: send board items to allow-listed, signed A2A agents (opt-in, off in Offline Mode).
pub mod a2a;
pub mod accounts;
pub mod ade;
/// OMS-I4: spec-change cards of the board (proposal, tasks, change to the specification, numbered decisions).
pub mod ade_spec;
pub mod agent;
/// SHP-1: path-scoped advisory locks between agents in one checkout (FIFO waiters, deadlock refusal).
pub mod agent_locks;
/// One Agent chat turn with its budget and path locks around it (SHP-1, SHP-14).
pub mod agent_turn;
/// SHP-3: one Git worktree and branch per agent, under the app's data folder; checked removal.
pub mod agent_worktrees;
/// Tamper-evident SHA-256 hash chain for the IDE activity audit trail (NIST AU-9/AU-10).
pub mod audit_chain;
/// Bandwidth-over-capacity fit advisor (Video 26oVpZpUFmg).
pub mod bandwidth_fit_advisor;
/// NBS-51: benchmark scores for the model picker, and minimum scores per kind of work (chat, agent, missions).
pub mod bench_scores;
/// Black-Hole Whitepaper v5/v6 economics, ISP cap, MTTDL, MCP schema & CoT budget badge helpers.
pub mod black_hole_economics_hints;
/// SHP-14: task budgets (turns, tokens, seconds) with one root ledger shared by delegated child agents.
pub mod budgets;
/// Builder UX hints: anti-gear-buy parallel-agent guard & Smith Chart Möbius match metric.
pub mod builder_ux_hints;
pub mod chats;
/// OMS-I3: the checkers of structured files (`.nxs`, JSON, model files) for proposals, missions and board cards.
pub mod checkers;
/// SHP-2: turn checkpoints of the open repository as hidden Git refs (capture, list, diff, restore).
pub mod checkpoints;
pub mod client;
pub mod codexbox;
/// Pillar B.5: Full collaborative STUN session, shared terminal logs, merge approvals, invite auth & endpoint broker.
pub mod collab_session_engine;
/// D04: advisory per-command risk classification (low/medium/high + reasons) for the run-approval UI.
pub mod command_risk;
/// CSH-23 community sharing hub: browse, verify and install text packages into the workspace (community.rs).
pub mod community;
/// CSH-23: publish a folder or files of the workspace as a signed community package through `nexus-share`.
pub mod community_publish;
/// CSH-33: the scores shown on a community item (benchmarks, replays of packs, votes).
pub mod community_scores;
pub mod container;
pub mod context;
pub mod dev_orch;
/// FQK-42/FQK-8: the Agent workspace board in NEXUS Develop's file format, out and in.
pub mod develop_exchange;
pub mod discovery;
/// Curated ecosystem interop bridge & bidirectional decentralized/centralized gateway discovery.
pub mod ecosystem_and_discovery;
/// D03: per-hunk partial edit acceptance and undo-after-accept snapshot restore for the agent review flow.
pub mod edit_hunks;
pub mod electron_host;
pub mod embedding_contract;
/// D04: signed, hash-chained, append-only archival of command/test executions (non-repudiation + tamper evidence).
pub mod exec_receipt;
pub mod ext_detail;
pub mod ext_net;
/// D08: reproducible, verifiable extension lockfile (pins version + SHA-256; detects drift/tampering).
pub mod extension_lockfile;
pub mod extensions;
pub mod file_index;
pub mod folder_explain;
pub mod gateways;
pub mod guarded;
pub mod gwapi;
/// FQK-6/FQK-8: the project hand-off folder `nexus-handoff/v1`.
pub mod handoff;
/// FQK-41: one window per start, the running marker and the version flag.
pub mod instance;
/// Local JARVIS/OpenSky voice + live captions + Air-Touch & OpenBot/NuboBot staff slots.
pub mod jarvis_and_openbot_ide;
pub mod licence;
pub mod localbox;
/// MONO-TEMPLATE-03: pure dry-run context-saving monorepo scaffold planner and picker catalog.
pub mod log_mend;
pub mod long_run;
pub mod mcp_tools;
/// D02: one-click mission snapshot capture and version-checked rollback of a whole mission's file changes.
pub mod mission_snapshot;
pub mod monorepo_templates;
pub mod nexus;
pub mod nexus_node;
pub mod nexus_workflow;
pub mod node_host;
/// Pure recomputed effective-grant formation & non-blocking observer error settlement (Octopus-SI-OS audit).
pub mod octopus_grant_guard;
/// SHP-4: announced plans (path, optional symbol) of agents and the person, shared by a repository's worktrees; hints.
pub mod overlap;
/// BloodV2 / nexus-polycc companion descriptors, diagnostic line parser & domain-term chips.
pub mod polyglot_compiler_hints;
/// Polyglot zero-port-forwarding P2P, open-source LAN dev mesh & TandemForge Dreaming/Autopilot gate.
pub mod polyglot_lan_and_autopilot;
pub mod precommit_secret_scan;
pub mod profile;
pub mod projects;
pub mod real_path;
/// SHP-5: Markdown notes of a repository, shared by its worktrees; given to the chat assistant as labelled data within
/// two separate budgets (index note, per-turn recall); the assistant may only propose a note.
pub mod records;
pub mod repo_memory;
/// NXH-CON-08 & NXH-CON-07: read-only repo health/risk summary & zero-wallet-default DualLedger validator.
pub mod repo_wizard_and_ledger;
/// SHP-6: line-anchored review notes on an agent's changes, sent to the agent as one prompt (new or edited only).
pub mod review_notes;
/// SHP-9: rewind a stopped chat to before a prompt (files only through a SHP-2 checkpoint) and fork from a response
/// into a new agent worktree with a reviewed text excerpt.
pub mod rewind_fork;
/// Route C LRU daemon governor (R2, CCR-1/5), opaque cache-trigger guard (R3) & OS-aware TS checker (R5).
pub mod route_c_governor;
pub mod routing;
pub mod routing_pages;
/// Black-Hole Whitepaper v2 RS(k,m) storage overhead, roofline tok/s & energy J/token helpers.
pub mod rs_storage_hints;
pub mod runner;
pub mod sbom;
pub mod sbom_cli;
pub mod scm;
/// Masks secrets/API keys in text before a transcript is stored (roadmap D05, CWE-312/532).
pub mod secret_redactor;
pub mod settings_io;
pub mod settings_share;
/// OMS-I1, OMS-I2: `.nxs` sheets: what the editor and the Sheet panel show, grid edits and page previews.
pub mod sheets;
/// NXH-ENT-04 & NXH-OSS-08: monotonic `.nxbundle` revocation tombstones & cold/warm benchmark paired-CI validator.
pub mod sneakernet_and_leaderboard;
/// D08: zero-trust startup integrity self-check (signed baseline of critical files, fail-closed verify).
pub mod startup_integrity;
/// RSCode-inspired startup milestones & ignore-aware bounded file watcher planner (IDE-PERF-01..04).
pub mod startup_perf;
pub mod store;
/// Pillar B.5: Custom STUN collaborative IDE room protocol & merge-approval modes.
pub mod stun_collab;
/// UIDE-7: Pre-accept supply-chain & security diff gate (CWE-78/95/250/494/798).
pub mod supply_chain_gate;
/// UIDE-1: Multi-agent swarm split-diff arena & quorum ranker.
pub mod swarm_arena;
pub mod symbol_outline;
pub mod tandemforge;
pub mod test_rail;
pub mod testparse;
/// UIDE-3 & UIDE-6: Deterministic sandbox time-travel auto-bisector & zero-trust extension capability manifest.
pub mod time_travel_bisector;
/// Phase 1 opt-in Blood/FTLC toolchain catalog, dual-compiler gate, ignore-aware fast-loop planner & Anti-Goodhart guard.
pub mod toolchains_fastloop;
/// DST-11: which model taught a community adapter, and who measured it again, from signed training records.
pub mod training_lineage;
/// Granular UACL (User Administration Control Level) Master Gateway Opt-In Policy.
pub mod uacl_opt_in;
/// Native 622,200-goal Universal Expansion Matrix contract verifier (10K + 100K + 500K).
pub mod universal_matrix;
/// `nexus-blood` handoff verification, read-only Repo Wizard summary, `WaitDAG`, and `NTI-69` approval cards.
pub mod wait_dag_handoff;
/// Live session store, scoped command dispatcher, and loopback Runtime export client for `NXH-W7-02`.
pub mod wait_dag_live;
/// Wave N10: Dual-Lane `Blood >= 0.0.30` gate (`NXH-W9-01`) & token-compression/code-graph eval gate (`NXH-W9-05`).
pub mod wave_n10_dual_lane_compression_eval;
/// Wave N9: Route C handoff honesty (`NXH-W8-03`), hardware/KV advisor (`NXH-W9-02`) & starter-pack license gate (`NXH-W9-09`).
pub mod wave_n9_advisor_honesty_templates;
/// 7-step AI coding workflow, honest 4-bucket HorizonKV readout & OpenLife pause badges.
pub mod workflow_kv_hints;
pub mod workspace;
pub mod workspace_lock;

pub use workspace::{Entry, EntryKind, FileText, Listing, Match, SearchResult, Workspace, WsError};

/// Shared test cases with the VS Code extension's TypeScript client (core/tests/vectors/gateway_client.json).
#[cfg(test)]
mod gateway_vectors;
