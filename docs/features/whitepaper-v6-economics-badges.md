# Black-Hole Whitepaper v5/v6 Economics & Durability Badges

Implements pure, zero-network, zero-polling `p2p-ide-core` badge evaluators and view-model structs aligned with `WHITEPAPER-BLACK-HOLE-PROBLEM-OF-LLMS-AND-DECENTRALIZED-STORAGE.md` (§§2.4, 2.14–2.16, 2.18):

- **`core/src/black_hole_economics_hints.rs`:**
  - `evaluate_mcp_schema_meter()` / `estimate_eager_mcp_tokens()` — compares eager MCP tool-schema tokens (e.g., `54 * 10 * 150 = 81,000` tok) against the deferred loading budget (`2,000` tok default), flagging `ok` / `warn` (`>1x`) / `critical` (`>5x`).
  - `evaluate_isp_cap()` / `IspCapTier` — visual cap picker presets (`ConservativeNexus120Gb`, `Metered500Gb`, `ResidentialCable1200Gb` = `1.2 TB/mo`, `Unlimited`, `CustomGb`) with `80%` soft-throttle and `95%` cap-risk thresholds (`CCR-3`).
  - `evaluate_mttdl_badge()` / `format_mttdl_years()` — independent-loss `RS(k, m)` whole-model `MTTDL` (`years`) in log space with `NaN`/zero/overflow safety and explicit correlated-failure caveat (`M_origin >= 2`).
  - `compute_c1m_usd()` / `compute_hhi_from_shares()` / `evaluate_fair_corridor()` — Two-Sided Viability Corridor checks (`fee_bps <= 1500`, `host_net >= 1.15x`, `consumer_price <= 1.50x`, `overage <= 115%`, `HHI < 1500 / 1500..2500 / >= 2500`, single-operator share `<= 33%`, `Always-Free Core`).
  - `evaluate_reasoning_budget()` / `ReasoningBudgetPreset` — CoT soft/hard cap presets (`Off`, `Low1024`, `Balanced4096`, `Deep16384`, `Custom`) with `Always-Free Core` transparency and `>=75%` turn-cost dominance warning.
  - `build_economics_sidebar_summary()` — deterministic `EconomicsSidebarSummary` + ordered 5-badge `BadgeDescriptor` list ready for Settings/Sidebar rendering.
- **UI/IPC wiring status:** Kept in `core/` (matching PRs `#84`–`#87`) to remain 100% disjoint from draft PR `#68` (`UIX-31`), which modifies `app/src-tauri/src/main.rs`, `app/src/ipc.ts`, `app/src/App.tsx`, `app/src/components/BudgetBar.tsx`, and `app/src/components/NetworkView.tsx`.
- **Security & CCR:** `CCR-1`, `CCR-2`, `CCR-3`, `CCR-5`; `CWE-20`, `CWE-190`, `CWE-369`, `CWE-754`; NIST SP 800-53 (SI-10, SC-5).
