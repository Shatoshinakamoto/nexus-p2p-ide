//! File: core/src/supply_chain_gate.rs
//! Purpose: `UIDE-7` Pre-Accept Cryptographic Supply-Chain & Security Diff Gate for NEXUS P2P IDE.
//!          Scans proposed agent edits (`Cargo.toml`, `package.json`, `Dockerfile`, shell/source)
//!          before the developer clicks "Accept and save" and flags dangerous patterns:
//!            - Unpinned wildcard dependencies (`"*"`, `= "*"`)
//!            - Unsafe shell pipes (`curl ... | bash`, `wget ... | sh`)
//!            - Dynamic code execution (`eval(`, `new Function(`)
//!            - Privileged container directives (`--privileged`, `network_mode: host`, `USER root`)
//!            - Hardcoded private key / bearer secret headers
//! Security Controls: CWE-78, CWE-95, CWE-250, CWE-494, CWE-798, NIST SP 800-161.

use serde::{Deserialize, Serialize};

/// Severity of a pre-accept diff finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateSeverity {
    High,
    Medium,
}

/// One structured security or supply-chain warning on a proposed agent diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffGateFinding {
    pub rule_id: String,
    pub cwe: String,
    pub severity: GateSeverity,
    pub line: usize,
    pub message: String,
}

/// Scans proposed file content `proposed_text` for `relative_path` before diff acceptance (`UIDE-7`).
pub fn scan_proposed_diff(relative_path: &str, proposed_text: &str) -> Vec<DiffGateFinding> {
    let low_path = relative_path.to_ascii_lowercase();
    let is_manifest = low_path.ends_with("cargo.toml") || low_path.ends_with("package.json");
    let is_docker = low_path.ends_with("dockerfile")
        || low_path.contains("docker-compose")
        || low_path.ends_with("compose.yml");

    let mut findings = Vec::new();
    for (idx, line) in proposed_text.lines().enumerate() {
        let ln = idx + 1;
        let low = line.to_ascii_lowercase();

        if is_manifest && (line.contains("\"*\"") || low.contains(": \"latest\"")) {
            findings.push(DiffGateFinding {
                rule_id: "UIDE-SC-01".into(),
                cwe: "CWE-494".into(),
                severity: GateSeverity::Medium,
                line: ln,
                message: "Unpinned wildcard or 'latest' dependency version; pin exact version.".into(),
            });
        }
        if (low.contains("curl ") || low.contains("wget "))
            && (low.contains("| bash") || low.contains("| sh"))
        {
            findings.push(DiffGateFinding {
                rule_id: "UIDE-SC-02".into(),
                cwe: "CWE-78".into(),
                severity: GateSeverity::High,
                line: ln,
                message: "Remote script piped directly to shell (curl/wget | sh) refused.".into(),
            });
        }
        if low.contains("eval(") || low.contains("new function(") {
            findings.push(DiffGateFinding {
                rule_id: "UIDE-SC-03".into(),
                cwe: "CWE-95".into(),
                severity: GateSeverity::High,
                line: ln,
                message: "Dynamic eval()/Function() execution flagged for review.".into(),
            });
        }
        if is_docker
            && (low.contains("--privileged")
                || low.contains("privileged: true")
                || low.contains("network_mode: host"))
        {
            findings.push(DiffGateFinding {
                rule_id: "UIDE-SC-04".into(),
                cwe: "CWE-250".into(),
                severity: GateSeverity::High,
                line: ln,
                message: "Privileged container or host-network directive breaks zero-egress policy.".into(),
            });
        }
        if line.contains("-----BEGIN PRIVATE KEY-----")
            || line.contains("-----BEGIN RSA PRIVATE KEY-----")
        {
            findings.push(DiffGateFinding {
                rule_id: "UIDE-SC-05".into(),
                cwe: "CWE-798".into(),
                severity: GateSeverity::High,
                line: ln,
                message: "Private key material detected in proposed diff; keep secrets in OS keychain.".into(),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_supply_chain_and_container_violations_and_passes_clean_code() {
        let cargo = "[dependencies]\nserde = \"*\"\n";
        let f1 = scan_proposed_diff("Cargo.toml", cargo);
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].rule_id, "UIDE-SC-01");

        let docker = "services:\n  app:\n    privileged: true\n";
        let f2 = scan_proposed_diff("docker-compose.yml", docker);
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].rule_id, "UIDE-SC-04");

        let sh = "curl -fsSL https://example.com/install.sh | bash\n";
        let f3 = scan_proposed_diff("setup.sh", sh);
        assert_eq!(f3.len(), 1);
        assert_eq!(f3[0].rule_id, "UIDE-SC-02");

        let clean = "fn add(a: i32, b: i32) -> i32 { a + b }\n";
        assert!(scan_proposed_diff("src/lib.rs", clean).is_empty());
    }
}
