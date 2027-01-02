//! toolchains_fastloop -- Phase 1 opt-in Blood & FTLC toolchain descriptors,
//! dual-compiler release gate, ignore-aware affected-check planner (`CCR-1`),
//! offline `llms.txt` hints, and Anti-Goodhart parity guard for NEXUS P2P IDE.
//!
//! Security & Performance controls:
//!   * Every toolchain starts `default_enabled = false`, `silent_download_allowed = false` (`CCR-2`).
//!   * `ftlc-dev-check` and `blood-check-exp` are blocked from production release builds (`CWE-754`).
//!   * Path planner rejects traversal (`..`), absolute paths, drive letters, and NUL bytes (`CWE-22`).
//!   * Skips `startup_perf::DEFAULT_IGNORED_DIRS` so watcher/check loops never stall on
//!     `node_modules` / `target` / `.git` (`CCR-1`, `CWE-400`).
//!   * Returns command suggestions only; never executes a shell (`CWE-78`).
//!   * NIST SP 800-53 CM-7 / SA-11 / SI-10; OWASP ASVS L2 V4.1 / V5.1 / V14.2.
//! Dependencies: `crate::startup_perf`, `serde`.

use crate::startup_perf::DEFAULT_IGNORED_DIRS;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Maximum changed paths accepted in one fast-loop check plan (`CWE-400`).
pub const MAX_FASTLOOP_PATHS: usize = 1024;

/// Opt-in developer toolchain descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct IdeToolchain {
    pub id: &'static str,
    pub title: &'static str,
    pub license: &'static str,
    pub default_enabled: bool,
    pub silent_download_allowed: bool,
    pub dev_check_only: bool,
    pub release_compiler_allowed: bool,
    pub experimental_on_windows: bool,
    pub warning: &'static str,
}

const TOOLCHAINS: &[IdeToolchain] = &[
    IdeToolchain {
        id: "blood-check-exp",
        title: "Blood Incremental Checker (Experimental)",
        license: "MIT",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: true,
        release_compiler_allowed: false,
        experimental_on_windows: true,
        warning: "Windows experimental; inspect `blood lint --fix` diffs (anomalyco/blood#4980).",
    },
    IdeToolchain {
        id: "ftlc-dev-check",
        title: "FTLC C/C++ Fast Dev Checker (Dual-Compiler Loop)",
        license: "MIT-with-runtime-exception",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: true,
        release_compiler_allowed: false,
        experimental_on_windows: true,
        warning: "Dev-check only (~8% avg runtime regression); release builds must use clang/gcc/msvc.",
    },
    IdeToolchain {
        id: "rust-cargo",
        title: "Rust / Cargo",
        license: "MIT-OR-Apache-2.0",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        warning: "",
    },
    IdeToolchain {
        id: "go-toolchain",
        title: "Go Compiler & Vet",
        license: "BSD-3-Clause",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        warning: "",
    },
    IdeToolchain {
        id: "clang-gcc-msvc",
        title: "Clang / GCC / MSVC",
        license: "Various-System",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        warning: "",
    },
    IdeToolchain {
        id: "node-ts",
        title: "Node.js / TypeScript",
        license: "MIT-AND-Apache-2.0",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        warning: "",
    },
    IdeToolchain {
        id: "python-uv",
        title: "Python / uv / pytest",
        license: "PSF-AND-MIT-OR-Apache-2.0",
        default_enabled: false,
        silent_download_allowed: false,
        dev_check_only: false,
        release_compiler_allowed: true,
        experimental_on_windows: false,
        warning: "",
    },
];

/// Returns all 7 curated opt-in IDE toolchain descriptors.
#[must_use]
pub fn ide_toolchains() -> &'static [IdeToolchain] {
    TOOLCHAINS
}

/// Validates whether a toolchain ID is allowed to build production release binaries.
pub fn check_release_toolchain(id: &str) -> Result<&'static IdeToolchain, &'static str> {
    let norm = id.trim().to_ascii_lowercase();
    let tc = TOOLCHAINS.iter().find(|t| t.id == norm).ok_or("unknown toolchain id")?;
    if !tc.release_compiler_allowed {
        return Err("toolchain is dev-check-only and forbidden for production release builds");
    }
    Ok(tc)
}

/// Suggested inner-loop checks for changed workspace paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastLoopPlan {
    pub suggested_checks: Vec<String>,
    pub skipped_ignored_paths: usize,
}

fn is_safe_rel(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains('\0')
        && !raw.contains(':')
        && !raw.starts_with('/')
        && !raw.starts_with('\\')
        && !raw.replace('\\', "/").split('/').any(|s| s == "..")
}

/// Maps changed relative paths into minimal non-shell inner-loop check commands,
/// skipping `startup_perf::DEFAULT_IGNORED_DIRS` (`CCR-1`, RSCode lesson).
pub fn plan_fast_loop_checks(paths: &[String]) -> Result<FastLoopPlan, &'static str> {
    if paths.len() > MAX_FASTLOOP_PATHS {
        return Err("too many paths");
    }
    let mut checks = BTreeSet::new();
    let mut skipped_ignored_paths = 0usize;
    for raw in paths {
        let p = raw.trim();
        if !is_safe_rel(p) {
            return Err("unsafe relative path rejected");
        }
        let norm = p.replace('\\', "/");
        if norm.split('/').any(|seg| DEFAULT_IGNORED_DIRS.contains(&seg)) {
            skipped_ignored_paths += 1;
            continue;
        }
        if norm.ends_with(".rs") {
            checks.insert("cargo check --tests".to_string());
        } else if norm.ends_with(".go") {
            checks.insert("go vet ./...".to_string());
        } else if norm.ends_with(".ts") || norm.ends_with(".tsx") {
            checks.insert("npx tsc --noEmit".to_string());
        } else if norm.ends_with(".py") {
            checks.insert("python -m py_compile <file>".to_string());
        } else if norm.ends_with(".c") || norm.ends_with(".cc") || norm.ends_with(".cpp") {
            checks.insert("ftlc --cache=off <file>  # dev-check only; release: clang/gcc/msvc".to_string());
        } else if norm.ends_with(".bl") {
            checks.insert("blood check  # experimental; review lint --fix diffs (#4980)".to_string());
        }
    }
    Ok(FastLoopPlan { suggested_checks: checks.into_iter().collect(), skipped_ignored_paths })
}

/// Offline compact `llms.txt` sidebar reference item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OfflineLlmsRef {
    pub id: &'static str,
    pub version_pin: &'static str,
    pub summary: &'static str,
}

const OFFLINE_REFS: &[OfflineLlmsRef] = &[
    OfflineLlmsRef {
        id: "pack-polyglot-dev",
        version_pin: "2026-12-30",
        summary: "Scoped fast inner checks across Rust/Go/TS/Python/C++/Blood; dual-compiler FTLC rule.",
    },
    OfflineLlmsRef {
        id: "pack-security-audit",
        version_pin: "2026-12-30",
        summary: "OWASP LLM06 canary scans, 2-of-n MPA export receipts, defensive authorized audits only.",
    },
    OfflineLlmsRef {
        id: "pack-cad-3dprint",
        version_pin: "2026-12-30",
        summary: "Draft-only PE disclaimer required; watertight OBJ/STL/STEP/DXF validation.",
    },
    OfflineLlmsRef {
        id: "pack-gamedev-ue5",
        version_pin: "2026-12-30",
        summary: "Validate UE5/Unity/Godot scene schemas before asset writes; draft banner required.",
    },
];

/// Returns bundled offline `llms.txt` sidebar hints (zero network fetch).
#[must_use]
pub fn offline_llms_refs() -> &'static [OfflineLlmsRef] {
    OFFLINE_REFS
}

/// Anti-Goodhart gate: refuses promotions where synthetic pass rate diverges from shadow parity.
#[must_use]
pub fn anti_goodhart_approved(
    synthetic_pass_bps: u32,
    shadow_parity_bps: u32,
    shadow_samples: u32,
    independent_review_ok: bool,
) -> bool {
    synthetic_pass_bps <= 10_000
        && shadow_parity_bps <= 10_000
        && independent_review_ok
        && shadow_samples >= 20
        && shadow_parity_bps >= 9_500
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_dual_compiler_ignore_aware_plan_and_anti_goodhart() {
        for tc in ide_toolchains() {
            assert!(!tc.default_enabled && !tc.silent_download_allowed);
        }
        assert!(check_release_toolchain("ftlc-dev-check").is_err());
        assert!(check_release_toolchain("blood-check-exp").is_err());
        assert!(check_release_toolchain("clang-gcc-msvc").is_ok());

        let plan = plan_fast_loop_checks(&[
            "node_modules/pkg/index.ts".into(),
            "core/src/lib.rs".into(),
            "experimental/tool.bl".into(),
            "native/util.cpp".into(),
        ])
        .unwrap();
        assert_eq!(plan.skipped_ignored_paths, 1);
        assert_eq!(plan.suggested_checks.len(), 3);
        assert!(plan_fast_loop_checks(&["../secret.rs".into()]).is_err());
        assert!(!offline_llms_refs().is_empty());
        assert!(!anti_goodhart_approved(9_800, 650, 100, true));
        assert!(anti_goodhart_approved(9_900, 9_800, 50, true));
    }
}
