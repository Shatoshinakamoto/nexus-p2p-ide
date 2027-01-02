# Monorepo Templates (`MONO-TEMPLATE-03`) & Whitepaper v7.0 Hints

Pure, zero-network, zero-polling, zero-filesystem-write `p2p-ide-core` helpers for context-saving monorepo scaffolding and Whitepaper v7.0 queueing/loop-scaling badges:

- **`core/src/monorepo_templates.rs`:**
  - `monorepo_template_catalog()` — deterministic picker catalog matching `templates/monorepo/templates-v1.json` (`python`, `typescript`, `go`, `rust`, `bloodv2`), exposing `settings_parity` keys (`CCR-2`, `CCR-3`), placeholder definitions, zero external dependencies, and the honest `BloodV2` v0.2 host-CLI pairing note (`needs []` only; no stdlib JSON/filesystem/subprocess IO yet).
  - Strict allow-list validators matching the `templates/monorepo/` security contract:
    - `validate_repo_id()` — `^[a-z0-9][a-z0-9_-]{0,63}$` (bounded `<= 64` bytes; no duplicates).
    - `validate_prefix()` — clean relative POSIX segments only (`CWE-22`: rejects `..`, `.`, leading/trailing `/`, `\`, `:`, null/control bytes, and whitespace).
    - `validate_repo_url()` — `https://` and `ssh://` only (rejects `file://`, `http://`, `git://`, `https://` userinfo, passworded or non-`git` `ssh://` userinfo, whitespace, control bytes, query/fragment, and invalid hosts/ports).
    - `validate_branch()` — rejects leading `-`, whitespace, `..`, `//`, `@{`, `.lock`, trailing `/`/`.`, control bytes, and git-ref-invalid characters (`CWE-88`).
    - Fail-closed write policy — `push_allowed` defaults to `false`; rejects `push_allowed: true` when `role` is `read-only`, `upstream` / `third-party-upstream`, or `archived`.
  - `plan_monorepo_scaffold()` — returns ordered dry-run `ScaffoldFilePlan` entries (`AGENTS.md`, `llms.txt`, `.gitignore`, `manifests/repositories.json`, selected variant control-plane files, optional `contracts/manifest_guard.bv2`, `UNITY-PERSPECTIVE-PROMPT.md`) with exact manifest JSON sizing, bounded byte estimates, and onboarding token budget checks (`< 800` tok `llms.txt`, `< 1,500` tok Unity prompt).
- **`core/src/black_hole_economics_hints.rs` (v7.0 additive extension, zero breaking changes):**
  - `evaluate_mg1_queue_wait(rho, mean_service_sec, squared_coeff_var)` — Pollaczek–Khinchine `M/G/1` mean queue wait (`W_q = (rho * E[S] / (2 * (1 - rho))) * (1 + c_s^2)`): at `rho = 0.80, E[S] = 4.0 s`, yields `8.0 s` (`M/D/1`, `c_s^2 = 0.0`), `16.0 s` (`M/M/1`, `c_s^2 = 1.0`), and `48.48 s` (heavy-tail LLM FIFO, `c_s^2 = 5.06`); fails closed on `rho >= 1.0`, `NaN`/`Inf`, or negative inputs.
  - `evaluate_loop_scaled_c1m(base_c1m_usd, loop_count_k)` — `Dory 2.0` loop-depth `k`-scaled active parameters (`3.7B + (k - 1) * 1.5B`; `8.2B` at `k = 4`, `~2.22x` baseline; prose whitepaper rounds to `8.3B`) and homogeneous `k`-pool isolation flag (`k > 1`).
- **UI/IPC wiring status:** Kept in `core/` (matching PRs `#84`–`#88`) to stay 100% disjoint from draft PR `#68` (`UIX-31`).
- **Security & CCR:** `CCR-1`, `CCR-2`, `CCR-3`, `CCR-5`; `CWE-20`, `CWE-22`, `CWE-88`, `CWE-754`; NIST SP 800-53 (`SI-10`, `SC-5`).
