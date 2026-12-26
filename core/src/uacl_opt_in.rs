//! Granular UACL (User Administration Control Level) Master Gateway Opt-In Policy
//! for `nexus-p2p-ide` (MCP toolkits, sandbox, out-of-sandbox, model architectures,
//! decentralized public diagnostics scraping, fine-grained per-service/per-metric
//! selectors, and Master Gateway admin scopes), persisted atomically via `crate::store`.
//!
//! Security Controls:
//! - CWE-276 / CWE-59 / CWE-362: persisted via `store::write_atomic` (`0600` owner-only
//!   on Unix, `create_new` temp file + fsync + rename).
//! - CWE-400: file reads bounded to `256 KiB` via `store::read_capped`; fine-grained rules
//!   capped and validated (`CWE-20`).

use crate::store::{self, StoreError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const UACL_STORE_FILE: &str = "uacl_policy.json";
const MAX_UACL_FILE_BYTES: u64 = 256 << 10;

pub const OPT_IN_ALL_WARNING: &str = "WARNING (NOT RECOMMENDED): Opt-In All grants Master Gateway access to out-of-sandbox host operations, sandbox network egress, and master_admin_apply. Prefer enabling individual UACL scopes.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum UaclScope {
    McpToolkitRead,
    McpToolkitExec,
    SandboxExec,
    SandboxFsRead,
    SandboxFsWrite,
    SandboxNetEgress,
    OutOfSandboxFsRead,
    OutOfSandboxFsWrite,
    OutOfSandboxProcessExec,
    ModelInference,
    ModelWeightsMetadata,
    ModelArchTernary,
    ModelArchMamba,
    ModelArchMoe,
    ModelArchDiffusion,
    ModelArchOmni,
    DiagnosticsTelemetryPublic,
    DiagnosticsBenchmarksPublic,
    DiagnosticsDebugRedactedPublic,
    MasterAdminObserve,
    MasterAdminPropose,
    MasterAdminApply,
}

impl UaclScope {
    pub const ALL: &'static [UaclScope] = &[
        Self::McpToolkitRead,
        Self::McpToolkitExec,
        Self::SandboxExec,
        Self::SandboxFsRead,
        Self::SandboxFsWrite,
        Self::SandboxNetEgress,
        Self::OutOfSandboxFsRead,
        Self::OutOfSandboxFsWrite,
        Self::OutOfSandboxProcessExec,
        Self::ModelInference,
        Self::ModelWeightsMetadata,
        Self::ModelArchTernary,
        Self::ModelArchMamba,
        Self::ModelArchMoe,
        Self::ModelArchDiffusion,
        Self::ModelArchOmni,
        Self::DiagnosticsTelemetryPublic,
        Self::DiagnosticsBenchmarksPublic,
        Self::DiagnosticsDebugRedactedPublic,
        Self::MasterAdminObserve,
        Self::MasterAdminPropose,
        Self::MasterAdminApply,
    ];
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UaclOptInPolicy {
    pub granted: BTreeSet<UaclScope>,
    pub fine_grained: BTreeMap<UaclScope, BTreeSet<String>>,
    pub warnings: Vec<String>,
}

impl UaclOptInPolicy {
    pub fn grant(&mut self, scope: UaclScope) {
        self.granted.insert(scope);
    }

    pub fn revoke(&mut self, scope: UaclScope) {
        self.granted.remove(&scope);
        self.fine_grained.remove(&scope);
    }

    /// Limits a grant to one service and feature. False when a word is not allowed: then nothing was granted.
    ///
    /// Security: only letters, digits and `-_.*/`, because the words are shown in the confirmation (CWE-20, CWE-451).
    #[must_use]
    pub fn grant_resource(&mut self, scope: UaclScope, service: &str, metric_or_feature: &str) -> bool {
        let (svc, feat) = (service.trim(), metric_or_feature.trim());
        let ok = |s: &str| {
            (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.*/".contains(&b))
        };
        if !ok(svc) || !ok(feat) {
            return false;
        }
        self.granted.insert(scope);
        self.fine_grained.entry(scope).or_default().insert(format!("{svc}:{feat}"));
        true
    }

    pub fn is_allowed(&self, scope: UaclScope) -> bool {
        self.granted.contains(&scope)
    }

    pub fn is_resource_allowed(&self, scope: UaclScope, service: &str, metric_or_feature: &str) -> bool {
        if !self.is_allowed(scope) {
            return false;
        }
        let Some(rules) = self.fine_grained.get(&scope) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        rules.contains(&format!("{service}:{metric_or_feature}"))
            || rules.contains(&format!("{service}:*"))
            || rules.contains(&format!("*:{metric_or_feature}"))
    }

    pub fn opt_in_all_not_recommended() -> Self {
        Self {
            granted: UaclScope::ALL.iter().copied().collect(),
            fine_grained: BTreeMap::new(),
            warnings: vec![OPT_IN_ALL_WARNING.to_string()],
        }
    }

    /// Load persisted UACL policy from the IDE's OS app-data folder, or default (deny-all) if absent.
    pub fn load_or_default(app_dir: &Path) -> Result<Self, StoreError> {
        let p = app_dir.join(UACL_STORE_FILE);
        match store::read_capped(&p, MAX_UACL_FILE_BYTES) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| StoreError::Bad),
            Err(StoreError::Missing) => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Persist UACL policy atomically inside the IDE's OS app-data folder.
    pub fn save_atomic(&self, app_dir: &Path) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| StoreError::Bad)?;
        store::write_atomic(&app_dir.join(UACL_STORE_FILE), &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_uacl_granular_opt_in_all_warning_and_atomic_store_persistence() {
        let dir = std::env::temp_dir().join(format!("p2p_ide_uacl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut p = UaclOptInPolicy::load_or_default(&dir).unwrap();
        assert!(!p.is_allowed(UaclScope::MasterAdminApply));
        assert!(p.grant_resource(UaclScope::McpToolkitRead, "nexus-p2p-ide", "read_file"));
        assert!(!p.grant_resource(UaclScope::MasterAdminApply, "a\nb", "x"));
        assert!(!p.is_allowed(UaclScope::MasterAdminApply), "a refused word grants nothing");
        p.save_atomic(&dir).unwrap();

        let mut reloaded = UaclOptInPolicy::load_or_default(&dir).unwrap();
        assert!(reloaded.is_resource_allowed(UaclScope::McpToolkitRead, "nexus-p2p-ide", "read_file"));
        assert!(!reloaded.is_resource_allowed(UaclScope::McpToolkitRead, "nexus-p2p-ide", "run_shell"));
        assert!(!reloaded.is_allowed(UaclScope::OutOfSandboxFsWrite));

        reloaded.revoke(UaclScope::McpToolkitRead);
        reloaded.save_atomic(&dir).unwrap();
        let reloaded2 = UaclOptInPolicy::load_or_default(&dir).unwrap();
        assert!(!reloaded2.is_allowed(UaclScope::McpToolkitRead));

        let all = UaclOptInPolicy::opt_in_all_not_recommended();
        assert_eq!(all.granted.len(), UaclScope::ALL.len());
        assert!(all.warnings[0].contains("NOT RECOMMENDED"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
