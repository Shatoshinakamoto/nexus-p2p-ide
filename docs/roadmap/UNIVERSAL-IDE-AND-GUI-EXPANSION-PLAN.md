# Universal NEXUS P2P IDE Roadmap, Desktop GUI & Website Expansion Plan (`UIDE-*` / `GUI-IDE-*`)

Date: 2026-12-17. Synthesizes all `nexus-p2p-ide` goal streams (Phases `I1..I9`, `HX-1..HX-17`, `G-12`, `G-20` ADE boards, Monaco + Open VSX isolated Node host, diff-before-write review, per-run zero-egress sandboxes, OS keychain sealing, served-engine attribution, and `NXDB` store attachment) into universal primitives plus creative expansions for both the **NEXUS P2P IDE Desktop GUI** (`Tauri + React + Monaco`) and the **Vercel Documentation Site** (`nexus-p2p-ide-docs.vercel.app`).

---

## 1. Cross-Category Universal Unification Matrix

| Universal Primitive | Unifies Across `nexus-p2p-ide` | Shared Invariant |
|---|---|---|
| **U-IDE-1 · Universal Human-in-the-Loop Airlock** | File diffs (`Review.tsx`), command execution (`sandbox.rs`), `MCP-NX` tool calls (`HX-17`), `NXDB` writes, Missions (`I4`) | Zero silent disk writes, zero unapproved shell/tool executions, zero network egress inside sandboxes, and SHA-256 stale-disk detection before every commit. |
| **U-IDE-2 · Universal Provenance & Attribution Strip** | Desktop Agent Chat, VS Code companion (`I8a`), ADE Kanban (`G-20`), `HistoryTest` archiver | Every reply, proposed diff, and test pass records `served_model_engine`, gateway node ID, model format/quant (`NFL-1..15`), SPDX licence, and verifiable test receipt hashes. |
| **U-IDE-3 · Universal Confined Workspace & Keychain Plane** | `fs.rs`, `search.rs`, `git.rs`, `gateways.rs`, `NXE` share codes (`HX-16`), `I9` distro profiles | Canonical root confinement (CWE-22), OS keychain secret sealing (CWE-312), strict webview CSP (CWE-79), and zero-secret portable workspace sharing. |

---

## 2. Unrestricted Creative Universal Roadmap Expansions (`UIDE-1`..`UIDE-8`)

| ID | Capability | Scope & Value | Status |
|---|---|---|---|
| `UIDE-1` | **Multi-Agent Swarm Split-Diff Arena & Quorum Review** | Dispatch the same coding task to 2–3 heterogeneous models (e.g., local Ternary coder + P2P MoE + Mamba long-context reviewer) in isolated CoW drafts, run sandboxed tests on each, and compare passing diffs side-by-side in Monaco. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UIDE-2` | **Live `NXDB` Code-Graph, Embodied Trail & Guard Attachment** | Mount local `nxdb` stores directly in the IDE so agents query verified AST call graphs (`NXDB-58.3`), learn project-specific settle waits, and display live locked `child_safety` status pills from `/v1/nexus/nxdb/guards`. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UIDE-3` | **Deterministic Sandbox Time-Travel Replay & Auto-Bisector** | Record exact argv, env, stdin, and file-hash snapshots for every approved test run so failing tests can be replayed deterministically or auto-bisected across agent mission checkpoints. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UIDE-4` | **Mid-Prompt Interactive Steering Inside Agent Chat** | Wire `nexus-engine`'s `MPI` (`nexus_inject`) directly into IDE streaming chat so developers can redirect a long refactor mid-generation without cancelling and losing prompt cache. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UIDE-5` | **Multimodal & Voice Pair-Programming (`NFL-14` / `OGEC`)** | Drop UI screenshots, architecture diagrams, or local voice commands directly into Agent Chat (processed via local/P2P vision/audio models with zero cloud upload) to generate or debug UI components. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UIDE-6` | **Zero-Trust Capability-Scoped Extension Permissions** | Extend the isolated Open VSX Node host (`I6`) with per-extension capability manifests (filesystem read scopes, zero network by default, CPU/RAM ceilings) visible and revocable in one click. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UIDE-7` | **Cryptographic Supply-Chain & CVE Diff Gate** | Automatically scan proposed `Cargo.toml` / `package.json` / Dockerfile edits against local OSV/RustSec/npm advisories and CWE rules before the developer clicks **Accept and save**. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UIDE-8` | **Live Pair-Review over Authenticated P2P ADE Boards** | Share pending Monaco diff queues and verified sandbox test receipts with teammates over `G-20` ADE boards and `NXE` encrypted envelopes without pushing unfinished branches. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |

---

## 3. Creative Desktop GUI & Website Expansions (`GUI-IDE-1`..`GUI-IDE-6`)

| ID | Surface | Creative Feature |
|---|---|---|
| `GUI-IDE-1` | Desktop GUI (Monaco) | **Inline Live Code-Graph & Security Taint Lens**: Toggle an interactive call-graph & CWE-boundary overlay right inside Monaco showing callers, callees, trust boundaries, and `NXDB` focal citations without leaving the editor. |
| `GUI-IDE-2` | Desktop GUI | **Mission DAG & Checkpoint Rollback Timeline**: Visual flowchart of active Autopilot / Auto-Improve missions showing each plan, edit, diff approval, and sandbox test node with one-click snapshot rollback. |
| `GUI-IDE-3` | Desktop GUI | **Multi-Model Served-Engine & Fit-Card Status Bar**: Live bottom-bar HUD displaying active gateway, `served_model_engine`, SPDX licence badge, context token budget meter, and `NXDB` child-safety guard pill. |
| `GUI-IDE-4` | Desktop GUI | **Visual Sandbox & Keychain Security Airlock Drawer**: Dedicated slide-out security drawer displaying every OS keychain slot (masked), active sandbox backend (`Job Object` / `Docker --network=none` / `Gateway`), and live SHA-256 activity audit hash chain. |
| `GUI-IDE-5` | Desktop GUI | **Interactive Open VSX Inspector & Zero-Telemetry Network Monitor**: Live view of extension SHA-256 verification status, isolated Node host memory, and proof of zero unauthorized outbound connections. |
| `GUI-IDE-6` | Website (`nexus-p2p-ide-docs`) | **Interactive 60-Subsystem SVG Architecture Explorer + Live Stack Launcher**: Expand the 60 clickable 4-stage SVG architecture visualizers with interactive trust-boundary failure simulations and copy-paste local stack recipes linking all 5 NEXUS repositories. |
