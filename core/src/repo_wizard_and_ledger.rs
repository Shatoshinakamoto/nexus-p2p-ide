//! `repo_wizard_and_ledger.rs` --
//!   - `NXH-CON-08`: strictly read-only repository health/risk summary model
//!     (`0` file writes, `symlink_metadata` / `CWE-59` symlink refusal, `CWE-22`
//!     traversal refusal, bounded entry count `CWE-400`).
//!   - `NXH-CON-07`: zero-wallet-default `DualLedger` view-model validator
//!     (free-by-default uses `0` wallets; `u128` exact atomic split validation;
//!     explicit opt-in wallet mode checks).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Default entry scan cap for `summarize_repo_readonly` (`CWE-400`).
pub const DEFAULT_MAX_SCAN_ENTRIES: usize = 10_000;
/// Hard ceiling for `max_entries` accepted from callers (`CWE-400`).
pub const MAX_ALLOWED_SCAN_ENTRIES: usize = 50_000;
/// Maximum directory recursion depth (`CWE-400`).
pub const MAX_SCAN_DEPTH: usize = 32;
/// File size threshold (10 MiB) that raises a `LargeFileDetected` risk chip.
pub const LARGE_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum wallet bindings permitted in an opt-in paid ledger.
pub const MAX_WALLET_BINDINGS: usize = 16;
/// Basis-point denominator (100.00%).
pub const BPS_DENOMINATOR: u128 = 10_000;

const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", ".cache"];

/// Errors returned by the read-only repo health/risk scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoHealthError {
    EmptyPath,
    TraversalRefused,
    AbsoluteSubpathRefused,
    SymlinkRefused,
    NotADirectory,
    IoFailed(String),
}

/// Risk indicators surfaced as read-only chips in the Repo Wizard UI (`CCR-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoRiskFlag {
    MissingReadme,
    MissingLicense,
    MissingCi,
    SymlinksPresent,
    LargeFileDetected,
    ScanTruncated,
}

/// Coarse repository health risk tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoRiskLevel {
    Low,
    Medium,
    High,
}

/// Read-only repository health and risk summary (`0` mutations guaranteed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoHealthSummary {
    pub scanned_entries: usize,
    pub file_count: usize,
    pub dir_count: usize,
    pub symlink_entries_skipped: usize,
    pub large_file_count: usize,
    pub total_bytes: u64,
    pub has_readme: bool,
    pub has_license: bool,
    pub has_manifest: bool,
    pub has_ci_config: bool,
    pub truncated: bool,
    /// Always `false`: structurally read-only.
    pub mutates_workspace: bool,
    /// Always `0`: zero file writes performed.
    pub files_written: u32,
    pub risk_level: RepoRiskLevel,
    pub risk_flags: Vec<RepoRiskFlag>,
    /// Plain-text line suitable for React text nodes (no raw HTML, `CWE-79`).
    pub summary_line: String,
}

/// Validates a caller-provided relative subpath against `CWE-22` traversal attacks.
pub fn validate_relative_subpath(subpath: &str) -> Result<PathBuf, RepoHealthError> {
    if subpath.contains('\0') {
        return Err(RepoHealthError::TraversalRefused);
    }
    if subpath.is_empty() || subpath == "." {
        return Ok(PathBuf::new());
    }
    if subpath.starts_with('/') || subpath.starts_with('\\') {
        return Err(RepoHealthError::AbsoluteSubpathRefused);
    }
    // Reject Windows drive-prefixed paths even when running on non-Windows hosts.
    let bytes = subpath.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(RepoHealthError::AbsoluteSubpathRefused);
    }
    let normalized = subpath.replace('\\', "/");
    let mut out = PathBuf::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(RepoHealthError::TraversalRefused);
        }
        out.push(segment);
    }
    for comp in out.components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir => return Err(RepoHealthError::TraversalRefused),
            _ => return Err(RepoHealthError::AbsoluteSubpathRefused),
        }
    }
    Ok(out)
}

/// Scans `root[/subpath]` read-only using `symlink_metadata` (`CWE-59`), rejecting traversal
/// (`CWE-22`) and capping visited entries (`CWE-400`).
pub fn summarize_repo_readonly(
    root: &Path,
    subpath: Option<&str>,
    max_entries: usize,
) -> Result<RepoHealthSummary, RepoHealthError> {
    if root.as_os_str().is_empty() {
        return Err(RepoHealthError::EmptyPath);
    }
    let root_meta = fs::symlink_metadata(root).map_err(|e| RepoHealthError::IoFailed(e.kind().to_string()))?;
    if root_meta.file_type().is_symlink() {
        return Err(RepoHealthError::SymlinkRefused);
    }
    if !root_meta.is_dir() {
        return Err(RepoHealthError::NotADirectory);
    }

    let mut target = root.to_path_buf();
    if let Some(rel) = subpath {
        let checked = validate_relative_subpath(rel)?;
        for comp in checked.components() {
            target.push(comp);
            let meta = fs::symlink_metadata(&target).map_err(|e| RepoHealthError::IoFailed(e.kind().to_string()))?;
            if meta.file_type().is_symlink() {
                return Err(RepoHealthError::SymlinkRefused);
            }
        }
    }
    let target_meta = fs::symlink_metadata(&target).map_err(|e| RepoHealthError::IoFailed(e.kind().to_string()))?;
    if target_meta.file_type().is_symlink() {
        return Err(RepoHealthError::SymlinkRefused);
    }
    if !target_meta.is_dir() {
        return Err(RepoHealthError::NotADirectory);
    }

    let cap = if max_entries == 0 { DEFAULT_MAX_SCAN_ENTRIES } else { max_entries.min(MAX_ALLOWED_SCAN_ENTRIES) };

    let mut scanned_entries = 0usize;
    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut symlink_entries_skipped = 0usize;
    let mut large_file_count = 0usize;
    let mut total_bytes = 0u64;
    let mut has_readme = false;
    let mut has_license = false;
    let mut has_manifest = false;
    let mut has_ci_config = false;
    let mut truncated = false;

    let mut stack: Vec<(PathBuf, usize)> = vec![(target, 0)];
    while let Some((dir, depth)) = stack.pop() {
        if scanned_entries >= cap {
            truncated = true;
            break;
        }
        let read = fs::read_dir(&dir).map_err(|e| RepoHealthError::IoFailed(e.kind().to_string()))?;
        let mut children: Vec<PathBuf> = Vec::new();
        for item in read {
            let entry = item.map_err(|e| RepoHealthError::IoFailed(e.kind().to_string()))?;
            children.push(entry.path());
        }
        children.sort();

        for child in children {
            if scanned_entries >= cap {
                truncated = true;
                break;
            }
            scanned_entries += 1;
            let meta = fs::symlink_metadata(&child).map_err(|e| RepoHealthError::IoFailed(e.kind().to_string()))?;
            let name = child.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let lower = name.to_ascii_lowercase();

            if meta.file_type().is_symlink() {
                symlink_entries_skipped += 1;
                continue;
            }

            if meta.is_dir() {
                dir_count += 1;
                if depth == 0 && name == ".github" {
                    let wf = child.join("workflows");
                    if let Ok(wf_meta) = fs::symlink_metadata(&wf) {
                        if !wf_meta.file_type().is_symlink() && wf_meta.is_dir() {
                            has_ci_config = true;
                        }
                    }
                }
                if depth < MAX_SCAN_DEPTH && !SKIPPED_DIRS.contains(&name) {
                    stack.push((child, depth + 1));
                }
                continue;
            }

            if meta.is_file() {
                file_count += 1;
                let len = meta.len();
                total_bytes = total_bytes.saturating_add(len);
                if len > LARGE_FILE_BYTES {
                    large_file_count += 1;
                }
                if depth == 0 {
                    if lower.starts_with("readme") {
                        has_readme = true;
                    }
                    if lower.starts_with("license") || lower.starts_with("licence") {
                        has_license = true;
                    }
                    if matches!(name, "Cargo.toml" | "package.json" | "pyproject.toml" | "go.mod") {
                        has_manifest = true;
                    }
                }
            }
        }
    }

    let mut flags = BTreeSet::new();
    if !has_readme {
        flags.insert(RepoRiskFlag::MissingReadme);
    }
    if !has_license {
        flags.insert(RepoRiskFlag::MissingLicense);
    }
    if !has_ci_config {
        flags.insert(RepoRiskFlag::MissingCi);
    }
    if symlink_entries_skipped > 0 {
        flags.insert(RepoRiskFlag::SymlinksPresent);
    }
    if large_file_count > 0 {
        flags.insert(RepoRiskFlag::LargeFileDetected);
    }
    if truncated {
        flags.insert(RepoRiskFlag::ScanTruncated);
    }

    let risk_flags: Vec<RepoRiskFlag> = flags.into_iter().collect();
    let risk_level = if symlink_entries_skipped > 0 || truncated {
        RepoRiskLevel::High
    } else if large_file_count > 0 || (!has_license && !has_ci_config) {
        RepoRiskLevel::Medium
    } else {
        RepoRiskLevel::Low
    };
    let summary_line = format!(
        "Read-only scan: {file_count} files, {dir_count} dirs, {symlink_entries_skipped} symlinks skipped, 0 writes"
    );

    Ok(RepoHealthSummary {
        scanned_entries,
        file_count,
        dir_count,
        symlink_entries_skipped,
        large_file_count,
        total_bytes,
        has_readme,
        has_license,
        has_manifest,
        has_ci_config,
        truncated,
        mutates_workspace: false,
        files_written: 0,
        risk_level,
        risk_flags,
        summary_line,
    })
}

/// Mode of the `DualLedger` view model (`NXH-CON-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerMode {
    /// Zero-wallet, zero-fee free local default.
    #[default]
    FreeLocal,
    /// Explicit opt-in wallet settlement mode with exact `u128` splits.
    OptInPaid,
}

/// One opt-in wallet binding (never populated in `FreeLocal` mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletBinding {
    pub wallet_id: String,
    pub chain_id: String,
}

/// Exact integer split (`u128`, BigInt-equivalent) with zero floating-point drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExactSplit {
    pub total_units: u128,
    pub creator_units: u128,
    pub platform_units: u128,
    pub peer_units: u128,
}

/// `DualLedger` view model presented to the IDE UI (`NXH-CON-07`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DualLedgerView {
    pub mode: LedgerMode,
    pub opt_in_acknowledged: bool,
    pub wallets: Vec<WalletBinding>,
    pub split: ExactSplit,
}

/// Validation errors for `DualLedgerView`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DualLedgerError {
    WalletForbiddenInFreeMode,
    NonZeroSplitInFreeMode,
    OptInAcknowledgementRequired,
    TooManyWallets,
    InvalidWalletBinding,
    DuplicateWalletId,
    MissingWalletForPaidSplit,
    ArithmeticOverflow,
    SplitSumMismatch,
    InvalidBasisPoints,
}

/// Validated summary returned by `validate_dual_ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedDualLedger {
    pub mode: LedgerMode,
    pub wallet_count: usize,
    pub requires_wallet: bool,
    pub split: ExactSplit,
}

/// Returns the default zero-wallet, zero-fee `DualLedgerView`.
#[must_use]
pub fn default_dual_ledger_view() -> DualLedgerView {
    DualLedgerView::default()
}

/// Computes an exact `u128` split from integer basis points summing to `10_000`.
pub fn compute_exact_split(
    total_units: u128,
    creator_bps: u128,
    platform_bps: u128,
    peer_bps: u128,
) -> Result<ExactSplit, DualLedgerError> {
    let bps_sum = creator_bps
        .checked_add(platform_bps)
        .and_then(|v| v.checked_add(peer_bps))
        .ok_or(DualLedgerError::ArithmeticOverflow)?;
    if bps_sum != BPS_DENOMINATOR {
        return Err(DualLedgerError::InvalidBasisPoints);
    }
    let creator_units =
        total_units.checked_mul(creator_bps).ok_or(DualLedgerError::ArithmeticOverflow)? / BPS_DENOMINATOR;
    let platform_units =
        total_units.checked_mul(platform_bps).ok_or(DualLedgerError::ArithmeticOverflow)? / BPS_DENOMINATOR;
    // Assign any integer division remainder to peer_units so total is conserved with 0 dust lost.
    let partial = creator_units.checked_add(platform_units).ok_or(DualLedgerError::ArithmeticOverflow)?;
    let peer_units = total_units.checked_sub(partial).ok_or(DualLedgerError::SplitSumMismatch)?;
    Ok(ExactSplit { total_units, creator_units, platform_units, peer_units })
}

/// Validates a `DualLedgerView` under zero-wallet-default and exact `u128` split invariants.
pub fn validate_dual_ledger(view: &DualLedgerView) -> Result<ValidatedDualLedger, DualLedgerError> {
    let split_sum = view
        .split
        .creator_units
        .checked_add(view.split.platform_units)
        .and_then(|v| v.checked_add(view.split.peer_units))
        .ok_or(DualLedgerError::ArithmeticOverflow)?;
    if split_sum != view.split.total_units {
        return Err(DualLedgerError::SplitSumMismatch);
    }

    match view.mode {
        LedgerMode::FreeLocal => {
            if !view.wallets.is_empty() {
                return Err(DualLedgerError::WalletForbiddenInFreeMode);
            }
            if view.split.total_units != 0 {
                return Err(DualLedgerError::NonZeroSplitInFreeMode);
            }
            Ok(ValidatedDualLedger {
                mode: LedgerMode::FreeLocal,
                wallet_count: 0,
                requires_wallet: false,
                split: view.split,
            })
        }
        LedgerMode::OptInPaid => {
            if !view.opt_in_acknowledged {
                return Err(DualLedgerError::OptInAcknowledgementRequired);
            }
            if view.wallets.len() > MAX_WALLET_BINDINGS {
                return Err(DualLedgerError::TooManyWallets);
            }
            if view.split.total_units > 0 && view.wallets.is_empty() {
                return Err(DualLedgerError::MissingWalletForPaidSplit);
            }
            let mut seen = BTreeSet::new();
            for binding in &view.wallets {
                let id_ok = !binding.wallet_id.is_empty()
                    && binding.wallet_id.len() <= 128
                    && binding.wallet_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
                let chain_ok = !binding.chain_id.is_empty()
                    && binding.chain_id.len() <= 64
                    && binding.chain_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'));
                if !id_ok || !chain_ok {
                    return Err(DualLedgerError::InvalidWalletBinding);
                }
                if !seen.insert(binding.wallet_id.as_str()) {
                    return Err(DualLedgerError::DuplicateWalletId);
                }
            }
            Ok(ValidatedDualLedger {
                mode: LedgerMode::OptInPaid,
                wallet_count: view.wallets.len(),
                requires_wallet: true,
                split: view.split,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("p2p-ide-repo-wizard-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn repo_health_is_readonly_and_enforces_bounds_and_traversal() {
        let root = scratch_dir("scan");
        fs::write(root.join("README.md"), "# Demo\n").unwrap();
        fs::write(root.join("LICENSE"), "Apache-2.0\n").unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::create_dir_all(root.join(".github").join("workflows")).unwrap();
        fs::write(root.join(".github").join("workflows").join("ci.yml"), "name: ci\n").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src").join("lib.rs"), "pub fn ok() {}\n").unwrap();

        let summary = summarize_repo_readonly(&root, None, 100).unwrap();
        assert!(!summary.mutates_workspace);
        assert_eq!(summary.files_written, 0);
        assert!(summary.has_readme && summary.has_license && summary.has_manifest && summary.has_ci_config);
        assert_eq!(summary.risk_level, RepoRiskLevel::Low);
        assert!(summary.risk_flags.is_empty());

        // CWE-400 bounded scan truncates cleanly.
        let capped = summarize_repo_readonly(&root, None, 2).unwrap();
        assert!(capped.truncated);
        assert!(capped.risk_flags.contains(&RepoRiskFlag::ScanTruncated));
        assert_eq!(capped.risk_level, RepoRiskLevel::High);

        // CWE-22 traversal and absolute paths are refused.
        for bad in ["../escape", "src/../../escape", "/etc", "C:\\Windows", "a\0b"] {
            assert!(summarize_repo_readonly(&root, Some(bad), 100).is_err(), "{bad}");
        }

        // CWE-59 root symlink refusal (when OS permits creating symlinks).
        #[cfg(unix)]
        {
            let link = root.join("root_link");
            std::os::unix::fs::symlink(&root, &link).unwrap();
            assert_eq!(summarize_repo_readonly(&link, None, 100), Err(RepoHealthError::SymlinkRefused));
        }
        #[cfg(windows)]
        {
            let link = root.join("dir_link");
            if std::os::windows::fs::symlink_dir(root.join("src"), &link).is_ok() {
                assert_eq!(summarize_repo_readonly(&link, None, 100), Err(RepoHealthError::SymlinkRefused));
            }
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dual_ledger_defaults_to_zero_wallets_and_checks_exact_u128_splits() {
        let def = default_dual_ledger_view();
        let valid_free = validate_dual_ledger(&def).unwrap();
        assert_eq!(valid_free.mode, LedgerMode::FreeLocal);
        assert_eq!(valid_free.wallet_count, 0);
        assert!(!valid_free.requires_wallet);
        assert_eq!(valid_free.split.total_units, 0);

        let mut bad_wallet = def.clone();
        bad_wallet.wallets.push(WalletBinding { wallet_id: "w1".into(), chain_id: "eip155:1".into() });
        assert_eq!(validate_dual_ledger(&bad_wallet), Err(DualLedgerError::WalletForbiddenInFreeMode));

        let mut bad_split = def;
        bad_split.split.total_units = 1;
        bad_split.split.creator_units = 1;
        assert_eq!(validate_dual_ledger(&bad_split), Err(DualLedgerError::NonZeroSplitInFreeMode));

        // Opt-in paid mode requires acknowledgement, valid wallets, and exact u128 sum.
        let total: u128 = 1_000_000_000_000_000_000_000_003;
        let split = compute_exact_split(total, 8_000, 1_000, 1_000).unwrap();
        assert_eq!(split.creator_units + split.platform_units + split.peer_units, total);
        assert_eq!(compute_exact_split(100, 5_000, 5_000, 1), Err(DualLedgerError::InvalidBasisPoints));

        let paid = DualLedgerView {
            mode: LedgerMode::OptInPaid,
            opt_in_acknowledged: false,
            wallets: vec![WalletBinding { wallet_id: "creator-1".into(), chain_id: "eip155:1".into() }],
            split,
        };
        assert_eq!(validate_dual_ledger(&paid), Err(DualLedgerError::OptInAcknowledgementRequired));

        let paid_ok = DualLedgerView { opt_in_acknowledged: true, ..paid };
        let validated = validate_dual_ledger(&paid_ok).unwrap();
        assert_eq!(validated.mode, LedgerMode::OptInPaid);
        assert_eq!(validated.wallet_count, 1);
        assert!(validated.requires_wallet);

        let mut drift = paid_ok.clone();
        drift.split.peer_units += 1;
        assert_eq!(validate_dual_ledger(&drift), Err(DualLedgerError::SplitSumMismatch));

        let mut dup = paid_ok;
        dup.wallets.push(WalletBinding { wallet_id: "creator-1".into(), chain_id: "eip155:1".into() });
        assert_eq!(validate_dual_ledger(&dup), Err(DualLedgerError::DuplicateWalletId));
    }
}
