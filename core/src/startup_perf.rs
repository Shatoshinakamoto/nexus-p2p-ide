//! startup_perf -- RSCode-inspired startup milestones, ignore-aware lazy workspace walker,
//! and bounded watcher registration (IDE-PERF-01..04).
//!
//! Security & Performance controls:
//!   * Never registers OS file watchers recursively inside ignored/dependency trees (`node_modules`,
//!     `.git`, `target`, `dist`, `build`, nested git repos, or symlinks) before first usable editor
//!     (CWE-400, CWE-59).
//!   * Hard bounds on discovered directories and active watcher handles prevent monorepo startup stalls.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Default directories skipped before registering any file watcher or deep index scan.
pub const DEFAULT_IGNORED_DIRS: &[&str] =
    &[".git", "node_modules", "target", "dist", "build", ".next", ".cache", "__pycache__"];

/// Hard upper bound on watcher registrations per workspace open (CWE-400).
pub const MAX_WATCHER_DIRS: usize = 4096;

/// Six measurable startup milestones from process launch through settled background CPU.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupMilestones {
    pub process_launch_ms: u64,
    pub first_usable_editor_ms: u64,
    pub workspace_discovery_ms: u64,
    pub watcher_ready_ms: u64,
    pub extensions_ready_ms: u64,
    pub background_cpu_settled_ms: u64,
}

impl StartupMilestones {
    /// True when the editor painted before background indexing/watching blocked the UI thread.
    pub fn ui_painted_before_indexing(&self) -> bool {
        self.first_usable_editor_ms > 0
            && self.first_usable_editor_ms <= self.workspace_discovery_ms
            && self.first_usable_editor_ms <= self.watcher_ready_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkspaceProfileKind {
    FreshClone,
    DirtyMonorepo,
}

/// Summary of an ignore-aware lazy directory walk & bounded watcher plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatcherPlan {
    pub profile: WorkspaceProfileKind,
    pub watched_dirs: Vec<PathBuf>,
    pub skipped_ignored_dirs: usize,
    pub skipped_symlinks: usize,
    pub skipped_nested_repos: usize,
    pub capped_by_budget: bool,
}

/// Plans bounded, ignore-aware watcher directories without recursing into ignored trees,
/// symlinks (CWE-59), or nested git repositories.
pub fn plan_ignore_aware_watchers(
    root: &Path,
    profile: WorkspaceProfileKind,
    extra_ignores: &[&str],
    max_watchers: usize,
) -> std::io::Result<WatcherPlan> {
    let budget = max_watchers.min(MAX_WATCHER_DIRS);
    let mut ignore_set: BTreeSet<String> = DEFAULT_IGNORED_DIRS.iter().map(|s| (*s).to_string()).collect();
    for x in extra_ignores {
        let t = x.trim();
        if !t.is_empty() {
            ignore_set.insert(t.to_string());
        }
    }

    let mut plan = WatcherPlan {
        profile,
        watched_dirs: Vec::new(),
        skipped_ignored_dirs: 0,
        skipped_symlinks: 0,
        skipped_nested_repos: 0,
        capped_by_budget: false,
    };

    let canon_root = std::fs::canonicalize(root)?;
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((canon_root, 0usize));

    while let Some((dir, depth)) = queue.pop_front() {
        if plan.watched_dirs.len() >= budget {
            plan.capped_by_budget = true;
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            plan.watched_dirs.push(dir);
            continue;
        };
        // Detect nested `.git` while iterating `read_dir` (no extra `stat` syscall, HWOPT-08).
        let mut is_nested_repo = false;
        let mut subdirs: Vec<PathBuf> = Vec::new();
        let mut local_ignored = 0usize;
        let mut local_symlinks = 0usize;
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            if depth > 0 && name_os == ".git" {
                is_nested_repo = true;
                break;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                local_symlinks += 1;
                continue;
            }
            if !ft.is_dir() {
                continue;
            }
            let name = name_os.to_string_lossy().into_owned();
            if ignore_set.contains(&name) {
                local_ignored += 1;
                continue;
            }
            subdirs.push(entry.path());
        }
        if is_nested_repo {
            plan.skipped_nested_repos += 1;
            continue;
        }
        plan.watched_dirs.push(dir);
        plan.skipped_ignored_dirs += local_ignored;
        plan.skipped_symlinks += local_symlinks;
        for sub in subdirs {
            queue.push_back((sub, depth + 1));
        }
    }

    Ok(plan)
}

/// Measured startup run sample for FreshClone vs DirtyMonorepo (Cold vs Warm) regressions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupSample {
    pub milestones: StartupMilestones,
    pub peak_ram_mb: u64,
    pub peak_cpu_pct: u32,
}

/// Aggregated p50 / p95 benchmark summary with regression budget status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupBenchmarkSummary {
    pub profile: WorkspaceProfileKind,
    pub cold_start: bool,
    pub sample_count: usize,
    pub p50_first_usable_ms: u64,
    pub p95_first_usable_ms: u64,
    pub p95_background_settled_ms: u64,
    pub peak_ram_mb: u64,
    pub peak_cpu_pct: u32,
    pub within_budget: bool,
}

fn percentile_u64(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Summarizes cold or warm IDE startup samples against RSCode-inspired responsiveness budgets.
pub fn summarize_startup_benchmarks(
    profile: WorkspaceProfileKind,
    cold_start: bool,
    samples: &[StartupSample],
    max_p95_first_usable_ms: u64,
    max_peak_ram_mb: u64,
) -> Result<StartupBenchmarkSummary, String> {
    if samples.is_empty() {
        return Err("at least one startup sample is required".into());
    }
    let mut usable: Vec<u64> = samples.iter().map(|s| s.milestones.first_usable_editor_ms).collect();
    let mut settled: Vec<u64> = samples.iter().map(|s| s.milestones.background_cpu_settled_ms).collect();
    usable.sort_unstable();
    settled.sort_unstable();

    let p50_first_usable_ms = percentile_u64(&usable, 0.50);
    let p95_first_usable_ms = percentile_u64(&usable, 0.95);
    let p95_background_settled_ms = percentile_u64(&settled, 0.95);
    let peak_ram_mb = samples.iter().map(|s| s.peak_ram_mb).max().unwrap_or(0);
    let peak_cpu_pct = samples.iter().map(|s| s.peak_cpu_pct).max().unwrap_or(0);
    let all_nonblocking = samples.iter().all(|s| s.milestones.ui_painted_before_indexing());
    let within_budget =
        all_nonblocking && p95_first_usable_ms <= max_p95_first_usable_ms && peak_ram_mb <= max_peak_ram_mb;

    Ok(StartupBenchmarkSummary {
        profile,
        cold_start,
        sample_count: samples.len(),
        p50_first_usable_ms,
        p95_first_usable_ms,
        p95_background_settled_ms,
        peak_ram_mb,
        peak_cpu_pct,
        within_budget,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_perf_skips_node_modules_nested_repos_and_enforces_watcher_budget() {
        let root = std::env::temp_dir().join(format!("ide_perf_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src/components")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/heavy-pkg/sub")).unwrap();
        std::fs::create_dir_all(root.join(".git/objects")).unwrap();
        std::fs::create_dir_all(root.join("vendor/nested-repo/.git")).unwrap();
        std::fs::create_dir_all(root.join("target/debug")).unwrap();

        let dirty = plan_ignore_aware_watchers(&root, WorkspaceProfileKind::DirtyMonorepo, &["generated"], 64)
            .expect("plan dirty");
        assert!(dirty.skipped_ignored_dirs >= 3); // node_modules, .git, target
        assert_eq!(dirty.skipped_nested_repos, 1); // vendor/nested-repo
        assert!(!dirty.watched_dirs.iter().any(|p| p.to_string_lossy().contains("node_modules")));
        assert!(!dirty.watched_dirs.iter().any(|p| p.to_string_lossy().contains("nested-repo")));

        let capped = plan_ignore_aware_watchers(&root, WorkspaceProfileKind::FreshClone, &[], 2).unwrap();
        assert_eq!(capped.watched_dirs.len(), 2);
        assert!(capped.capped_by_budget);

        let ms = StartupMilestones {
            process_launch_ms: 0,
            first_usable_editor_ms: 85,
            workspace_discovery_ms: 210,
            watcher_ready_ms: 260,
            extensions_ready_ms: 340,
            background_cpu_settled_ms: 520,
        };
        assert!(ms.ui_painted_before_indexing());

        let summary = summarize_startup_benchmarks(
            WorkspaceProfileKind::DirtyMonorepo,
            true,
            &[
                StartupSample { milestones: ms.clone(), peak_ram_mb: 310, peak_cpu_pct: 42 },
                StartupSample {
                    milestones: StartupMilestones { first_usable_editor_ms: 110, background_cpu_settled_ms: 680, ..ms },
                    peak_ram_mb: 340,
                    peak_cpu_pct: 55,
                },
            ],
            150,
            512,
        )
        .expect("benchmark summary");
        assert!(summary.within_budget);
        assert_eq!(summary.p95_first_usable_ms, 110);
        assert_eq!(summary.peak_ram_mb, 340);

        let _ = std::fs::remove_dir_all(&root);
    }
}
