# nexus-p2p-ide — Universal Roadmap Source-Code Traceability

Date: 2026-12-17. Maps every Universal Domain (`D01..D12`) directly to real compiled source files and verified unit/integration test commands on disk.

**Verification Command:** `cargo test -j 6 --manifest-path core/Cargo.toml --lib`

| Domain | Backing Source Files | Real Lines of Code |
|---|---|---:|
| D01 · Editor Shell, Workspace Confinement & SCM | `core/src/workspace.rs` (818 LOC), `core/src/scm.rs` (945 LOC), `core/src/store.rs` (209 LOC) | 1,972 |
| D02 · ADE & Develop Export Engine | `core/src/ade.rs` (849 LOC), `core/src/dev_orch.rs` (838 LOC), `core/src/projects.rs` (1016 LOC) | 2,703 |
| D03 · Custom STUN Collaborative Rooms & Merge Approvals | `core/src/stun_collab.rs` (84 LOC), `core/src/collab_session_engine.rs` (213 LOC) | 297 |
| D04 · Multi-Agent Swarm Split-Diff Arena | `core/src/swarm_arena.rs` (103 LOC), `core/src/agent.rs` (1180 LOC) | 1,283 |
| D05 · Pre-Accept Supply-Chain & Security Diff Gate | `core/src/supply_chain_gate.rs` (126 LOC), `core/src/licence.rs` (304 LOC) | 430 |
| D06 · Local/Container Sandbox Execution | `core/src/localbox.rs` (1522 LOC), `core/src/localbox_win.rs` (665 LOC), `core/src/container.rs` (554 LOC), `core/src/codexbox.rs` (930 LOC) | 3,671 |
| D07 · Gateway Client, Discovery & Routing | `core/src/client.rs` (1117 LOC), `core/src/gateways.rs` (825 LOC), `core/src/routing.rs` (355 LOC), `core/src/discovery.rs` (1055 LOC) | 3,352 |
| D08 · TandemForge & Nexus Local Engine Integration | `core/src/tandemforge.rs` (199 LOC), `core/src/nexus.rs` (478 LOC), `core/src/nexus_node.rs` (275 LOC) | 952 |
| D09 · MCP Tools & Context Budgeting | `core/src/mcp_tools.rs` (497 LOC), `core/src/context.rs` (158 LOC), `core/src/chats.rs` (382 LOC) | 1,037 |
| D10 · Extensions & Signed Declarative Packaging | `core/src/extensions.rs` (951 LOC), `core/src/ext_detail.rs` (286 LOC), `core/src/node_host.rs` (1013 LOC) | 2,250 |
| D11 · Accounts, Settings Sharing & Profiles | `core/src/accounts.rs` (1234 LOC), `core/src/settings_share.rs` (222 LOC), `core/src/profile.rs` (198 LOC) | 1,654 |
| D12 · Universal Verification & 622,200-Goal Matrix | `core/src/universal_matrix.rs` (93 LOC), `core/src/lib.rs` (64 LOC) | 157 |
| **Total Directly Mapped Core Files** | — | **19,758** |
