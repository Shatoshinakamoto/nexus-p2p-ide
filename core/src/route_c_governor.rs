//! route_c_governor -- Route C LRU Daemon Governor (R2, CCR-1/CCR-5),
//! opaque incremental-cache trigger detector (R3), and OS-aware TS checker
//! selector (R5) for NEXUS P2P IDE.
//!
//! Security & Performance controls:
//!   * Caps resident check-daemon RAM at `free_os_ram_mib / 4` (never crowds out
//!     the OS RAM floor; Black-Hole Whitepaper v7.1 §2.24 & `CCR-5`).
//!   * Evicts oldest-idle daemons past `DEFAULT_IDLE_TTL_SECS` (300 s) or over
//!     the RAM budget; returns 0 active slots during active UI input bursts (`CCR-1`).
//!   * Flags opaque build-graph inputs (`build.rs`, `proc-macro`, `#cgo`, `.svh`,
//!     `build.gradle.kts`, `.tsbuildinfo`) so callers force conservative re-checks
//!     instead of trusting stale caches (`R3`, NIST SI-7).
//!   * Pure computation only; zero subprocesses, zero new deps (`CWE-78`).

use serde::{Deserialize, Serialize};

/// Default idle reaper timeout in seconds (`CCR-5`).
pub const DEFAULT_IDLE_TTL_SECS: u64 = 300;
/// Maximum fraction of free OS RAM assignable to check daemons (`25%`).
pub const MAX_DAEMON_RAM_DIVISOR: u64 = 4;
/// Minimum free OS RAM floor kept untouched (MiB), matching `NXR-21` / `FLM-05`.
pub const MIN_FREE_OS_RAM_MIB: u64 = 1024;
/// Hard ceiling on simultaneously active check daemons (`M/G/1` rho < 0.75).
pub const MAX_CONCURRENT_DAEMONS: usize = 3;

/// One resident language/check daemon tracked by the governor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonEntry {
    pub id: String,
    pub rss_mib: u64,
    pub last_used_sec: u64,
    pub pinned_for_active_turn: bool,
}

/// Eviction plan computed by [`plan_daemon_evictions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionPlan {
    pub budget_mib: u64,
    pub kept_rss_mib: u64,
    pub evict_ids: Vec<String>,
    pub over_budget_after_evict: bool,
}

/// Maximum RAM budget allowed for check daemons given `free_os_ram_mib`.
/// Returns `0` when free RAM is at or below [`MIN_FREE_OS_RAM_MIB`].
pub fn daemon_ram_budget_mib(free_os_ram_mib: u64) -> u64 {
    if free_os_ram_mib <= MIN_FREE_OS_RAM_MIB {
        return 0;
    }
    free_os_ram_mib / MAX_DAEMON_RAM_DIVISOR
}

/// Allowed background check-daemon slots respecting `CCR-1` focus/input yield.
pub fn allowed_daemon_slots(free_os_ram_mib: u64, ui_input_active: bool, window_focused: bool) -> usize {
    if ui_input_active || daemon_ram_budget_mib(free_os_ram_mib) == 0 {
        return 0;
    }
    if window_focused {
        return 1;
    }
    MAX_CONCURRENT_DAEMONS
}

/// Selects idle and over-budget daemons to shut down in LRU order (`last_used_sec` ascending).
/// Never evicts daemons currently marked `pinned_for_active_turn`.
pub fn plan_daemon_evictions(
    entries: &[DaemonEntry],
    now_sec: u64,
    idle_ttl_secs: u64,
    free_os_ram_mib: u64,
) -> EvictionPlan {
    let budget_mib = daemon_ram_budget_mib(free_os_ram_mib);
    let mut evict_ids = Vec::new();
    let mut survivors: Vec<&DaemonEntry> = Vec::with_capacity(entries.len());

    // Pass 1: reap unpinned daemons past idle TTL (`CCR-5`).
    for e in entries {
        let idle = now_sec.saturating_sub(e.last_used_sec);
        if !e.pinned_for_active_turn && idle >= idle_ttl_secs {
            evict_ids.push(e.id.clone());
        } else {
            survivors.push(e);
        }
    }

    // Pass 2: evict oldest-used unpinned survivors until kept RSS fits `budget_mib`.
    let mut kept_rss_mib: u64 = survivors.iter().map(|e| e.rss_mib).fold(0u64, u64::saturating_add);
    survivors.sort_by_key(|e| (e.pinned_for_active_turn, e.last_used_sec));
    for e in survivors {
        if kept_rss_mib <= budget_mib {
            break;
        }
        if !e.pinned_for_active_turn {
            evict_ids.push(e.id.clone());
            kept_rss_mib = kept_rss_mib.saturating_sub(e.rss_mib);
        }
    }

    EvictionPlan { budget_mib, kept_rss_mib, evict_ids, over_budget_after_evict: kept_rss_mib > budget_mib }
}

/// Detects files/contents that invalidate naive incremental caches (Route C `R3`).
/// Returns a short static reason if conservative full-leaf re-check is required.
pub fn opaque_cache_trigger_reason(rel_path: &str, content_sample: &str) -> Option<&'static str> {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let fname = p.rsplit('/').next().unwrap_or(&p);
    if fname == "build.rs" {
        return Some("rust_build_rs_implicit_inputs");
    }
    if fname == "build.gradle" || fname == "build.gradle.kts" {
        return Some("gradle_imperative_config");
    }
    if fname.ends_with(".tsbuildinfo") {
        return Some("tsbuildinfo_branch_desync");
    }
    if fname.ends_with(".svh") {
        return Some("hdl_global_macro_header");
    }
    if content_sample.contains("#cgo") {
        return Some("go_cgo_opaque_c_dep");
    }
    if content_sample.contains("#[proc_macro") {
        return Some("rust_proc_macro_opaque");
    }
    if content_sample.contains("TemplateHaskell") {
        return Some("haskell_th_compile_io");
    }
    if content_sample.contains("[Generator]") || content_sample.contains("IIncrementalGenerator") {
        return Some("roslyn_source_generator");
    }
    None
}

/// OS-aware fast TypeScript checker command (`Route C` Q4 / `R5`).
/// `ftl-ts` ships no native Windows binary, so Windows defaults to `tsc --noEmit --incremental`.
pub fn recommended_ts_checker(target_os: &str) -> (&'static str, bool) {
    if target_os.eq_ignore_ascii_case("windows") {
        ("npx tsc --noEmit --incremental", false)
    } else {
        ("ftl-ts --noEmit --incremental", true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn governor_respects_ram_floor_idle_ttl_and_ccr1_yield() {
        assert_eq!(daemon_ram_budget_mib(1024), 0);
        assert_eq!(allowed_daemon_slots(1024, false, false), 0);
        assert_eq!(allowed_daemon_slots(4096, true, false), 0);
        assert_eq!(allowed_daemon_slots(4096, false, true), 1);
        assert_eq!(allowed_daemon_slots(4096, false, false), MAX_CONCURRENT_DAEMONS);

        let entries = vec![
            DaemonEntry { id: "gradle".into(), rss_mib: 600, last_used_sec: 100, pinned_for_active_turn: false },
            DaemonEntry { id: "rust-ra".into(), rss_mib: 500, last_used_sec: 450, pinned_for_active_turn: false },
            DaemonEntry { id: "lean-lsp".into(), rss_mib: 700, last_used_sec: 480, pinned_for_active_turn: true },
        ];
        // free=4096 -> budget=1024 MiB; gradle idle 400s>=300s evicted; rust-ra+lean=1200>1024 -> evict rust-ra too.
        let plan = plan_daemon_evictions(&entries, 500, DEFAULT_IDLE_TTL_SECS, 4096);
        assert_eq!(plan.evict_ids, vec!["gradle", "rust-ra"]);
        assert_eq!(plan.kept_rss_mib, 700);
        assert!(!plan.over_budget_after_evict);
    }

    #[test]
    fn detects_opaque_cache_triggers_and_os_ts_checker() {
        assert_eq!(opaque_cache_trigger_reason("crates/x/build.rs", ""), Some("rust_build_rs_implicit_inputs"));
        assert_eq!(opaque_cache_trigger_reason("pkg/foo.go", "// #cgo LDFLAGS: -lm"), Some("go_cgo_opaque_c_dep"));
        assert_eq!(opaque_cache_trigger_reason("rtl/defs.svh", ""), Some("hdl_global_macro_header"));
        assert_eq!(
            opaque_cache_trigger_reason("src/lib.rs", "#[proc_macro_derive(Foo)]"),
            Some("rust_proc_macro_opaque")
        );
        assert_eq!(opaque_cache_trigger_reason("src/pure.rs", "pub fn add(a: i32) -> i32 { a }"), None);
        assert_eq!(recommended_ts_checker("windows"), ("npx tsc --noEmit --incremental", false));
        assert_eq!(recommended_ts_checker("linux"), ("ftl-ts --noEmit --incremental", true));
    }
}
