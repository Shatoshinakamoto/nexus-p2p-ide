//! UIDE-3 (Deterministic Sandbox Time-Travel Replay & Auto-Bisector) and
//! UIDE-6 (Zero-Trust Capability-Scoped Extension Permissions).
//!
//! Security:
//! - CWE-22 (Path Traversal): extension filesystem scopes reject `..` and enforce prefix confinement.
//! - CWE-250 (Least Privilege): extensions are denied filesystem, network, and shell access unless
//!   explicitly declared in their signed capability manifest.

#[derive(Debug, Clone)]
pub struct RecordedSandboxRun {
    pub run_id: u64,
    pub commit_hash: String,
    pub argv: Vec<String>,
    pub passed: bool,
}

/// Binary-search auto-bisector over deterministic recorded sandbox runs (UIDE-3).
/// Assumes `runs` is ordered chronologically from oldest (passing) to newest (failing).
/// Returns the first failing `RecordedSandboxRun` in O(log N) probes.
pub fn autobisect_first_regression(runs: &[RecordedSandboxRun]) -> Option<&RecordedSandboxRun> {
    if runs.is_empty() || runs.last().map(|r| r.passed).unwrap_or(true) {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = runs.len() - 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if runs[mid].passed {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Some(&runs[lo])
}

#[derive(Debug, Clone)]
pub struct ExtensionCapabilityManifest {
    pub extension_id: String,
    pub allowed_read_prefixes: Vec<String>,
    pub allow_network_hosts: Vec<String>,
    pub allow_shell: bool,
}

impl ExtensionCapabilityManifest {
    pub fn can_read_path(&self, rel_path: &str) -> bool {
        if rel_path.is_empty()
            || rel_path.starts_with('/')
            || rel_path.starts_with('\\')
            || rel_path.contains("..")
            || rel_path.contains(':')
        {
            return false;
        }
        self.allowed_read_prefixes
            .iter()
            .any(|prefix| rel_path.starts_with(prefix))
    }

    pub fn can_contact_host(&self, host: &str) -> bool {
        self.allow_network_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uide3_autobisect_and_uide6_zero_trust_extension_manifest() {
        let runs: Vec<RecordedSandboxRun> = (0..10)
            .map(|i| RecordedSandboxRun {
                run_id: i,
                commit_hash: format!("c{:02}", i),
                argv: vec!["cargo".into(), "test".into()],
                passed: i < 6,
            })
            .collect();
        let culprit = autobisect_first_regression(&runs).unwrap();
        assert_eq!(culprit.run_id, 6);
        assert_eq!(culprit.commit_hash, "c06");

        let manifest = ExtensionCapabilityManifest {
            extension_id: "nexus.rust-analyzer-lite".into(),
            allowed_read_prefixes: vec!["src/".into(), "Cargo.toml".into()],
            allow_network_hosts: vec!["127.0.0.1".into()],
            allow_shell: false,
        };
        assert!(manifest.can_read_path("src/lib.rs"));
        assert!(!manifest.can_read_path("../etc/passwd"));
        assert!(!manifest.can_read_path(".env"));
        assert!(manifest.can_contact_host("127.0.0.1"));
        assert!(!manifest.can_contact_host("evil.example.com"));
        assert!(!manifest.allow_shell);
    }
}
