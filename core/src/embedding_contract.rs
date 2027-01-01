//! Embedding contract validator (HX-20 / I8h) and picker-first workspace
//! auto-setup hook for `nexus-blood` `workspace_setup` schema (CCR-3).

use serde::{Deserialize, Serialize};

/// Supported IDE embedding modes in NEXUS Desktop (G-22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddingMode {
    SideBySide,
    InProcess,
}

/// Host contract descriptor validated before mounting the IDE/ADE tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingHostContract {
    pub mode: EmbeddingMode,
    pub contract_version: String,
    pub csp: String,
    pub commands: Vec<String>,
    pub data_subfolder: String,
    pub single_agent_loop: bool,
    pub keychain_isolated: bool,
}

/// Structured violation returned when a host contract fails validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingViolation {
    pub rule: String,
    pub message: String,
}

/// Validation report returned on success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingValidationReport {
    pub mode: EmbeddingMode,
    pub contract_version: String,
    pub command_count: usize,
    pub valid: bool,
}

const FORBIDDEN_HOST_COMMANDS: &[&str] = &[
    "eval",
    "exec_raw",
    "shell_exec",
    "fetch_raw_url",
    "open_raw_path",
];

/// Validate a NEXUS Desktop host's embedding contract against `docs/features/embedding-contract.md`.
pub fn validate_embedding_contract(
    contract: &EmbeddingHostContract,
) -> Result<EmbeddingValidationReport, Vec<EmbeddingViolation>> {
    let mut violations = Vec::new();
    let expected_version = env!("CARGO_PKG_VERSION");

    if contract.contract_version.trim() != expected_version {
        violations.push(EmbeddingViolation {
            rule: "versioning".to_string(),
            message: format!(
                "contract_version '{}' does not match core version '{}'",
                contract.contract_version, expected_version
            ),
        });
    }

    let csp_lower = contract.csp.to_ascii_lowercase();
    if !csp_lower.contains("object-src 'none'") {
        violations.push(EmbeddingViolation {
            rule: "csp_object_src".to_string(),
            message: "CSP must include \"object-src 'none'\"".to_string(),
        });
    }
    if !csp_lower.contains("frame-ancestors 'self'") {
        violations.push(EmbeddingViolation {
            rule: "csp_frame_ancestors".to_string(),
            message: "CSP must include \"frame-ancestors 'self'\"".to_string(),
        });
    }
    if csp_lower.contains("'unsafe-eval'") {
        violations.push(EmbeddingViolation {
            rule: "csp_no_unsafe_eval".to_string(),
            message: "CSP must not allow 'unsafe-eval'".to_string(),
        });
    }

    let sub = contract.data_subfolder.trim();
    if sub.is_empty()
        || sub.contains("..")
        || (sub != "ide" && !sub.ends_with("/ide") && !sub.ends_with("\\ide"))
    {
        violations.push(EmbeddingViolation {
            rule: "data_subfolder".to_string(),
            message: "data_subfolder must be 'ide' or end with '/ide' without '..'".to_string(),
        });
    }

    if !contract.single_agent_loop {
        violations.push(EmbeddingViolation {
            rule: "single_agent_loop".to_string(),
            message: "host must not run a second agent loop".to_string(),
        });
    }

    if !contract.keychain_isolated {
        violations.push(EmbeddingViolation {
            rule: "keychain_isolated".to_string(),
            message: "host must keep gateway keys isolated in the IDE keychain".to_string(),
        });
    }

    if contract.mode == EmbeddingMode::InProcess && contract.commands.is_empty() {
        violations.push(EmbeddingViolation {
            rule: "commands_required".to_string(),
            message: "in_process mode must register the IDE command surface".to_string(),
        });
    }

    for cmd in &contract.commands {
        let normalized = cmd.trim().to_ascii_lowercase();
        if FORBIDDEN_HOST_COMMANDS.contains(&normalized.as_str()) {
            violations.push(EmbeddingViolation {
                rule: "forbidden_command".to_string(),
                message: format!("forbidden raw command '{}' in host surface", cmd),
            });
        }
    }

    if violations.is_empty() {
        Ok(EmbeddingValidationReport {
            mode: contract.mode,
            contract_version: contract.contract_version.clone(),
            command_count: contract.commands.len(),
            valid: true,
        })
    } else {
        Err(violations)
    }
}

/// Picker-first workspace preset (CCR-3: pickers before text boxes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceSetupPreset {
    RustCargo,
    TypeScriptNode,
    GoModule,
    PythonUv,
    BloodExperimental,
    Custom,
}

/// Input for the `nexus-blood` `workspace_setup` schema hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSetupRequest {
    pub preset: WorkspaceSetupPreset,
    pub workspace_id: String,
    pub auto_detect: bool,
    pub enable_blood_check: bool,
    pub confirm_overwrite: bool,
}

/// Validated payload sent to `nexus-blood` `workspace_setup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSetupPayload {
    pub schema: String,
    pub preset: WorkspaceSetupPreset,
    pub workspace_id: String,
    pub auto_detect: bool,
    pub enable_blood_check: bool,
    pub confirm_overwrite: bool,
}

/// Build and validate a `nexus-blood` `workspace_setup` payload.
pub fn build_workspace_setup_payload(
    req: &WorkspaceSetupRequest,
) -> Result<WorkspaceSetupPayload, String> {
    let id = req.workspace_id.trim();
    if id.is_empty() || id.len() > 128 {
        return Err("workspace_id must be 1..=128 characters".to_string());
    }
    if id.contains("..")
        || id.chars().any(|c| {
            !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        })
    {
        return Err("workspace_id contains disallowed characters".to_string());
    }

    Ok(WorkspaceSetupPayload {
        schema: "nexus-blood.workspace_setup.v1".to_string(),
        preset: req.preset,
        workspace_id: id.to_string(),
        auto_detect: req.auto_detect,
        enable_blood_check: req.enable_blood_check,
        confirm_overwrite: req.confirm_overwrite,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_contract() -> EmbeddingHostContract {
        EmbeddingHostContract {
            mode: EmbeddingMode::InProcess,
            contract_version: env!("CARGO_PKG_VERSION").to_string(),
            csp: "default-src 'self'; object-src 'none'; frame-ancestors 'self'".to_string(),
            commands: vec!["open_workspace".to_string(), "run_check".to_string()],
            data_subfolder: "ide".to_string(),
            single_agent_loop: true,
            keychain_isolated: true,
        }
    }

    #[test]
    fn accepts_valid_in_process_contract() {
        let report = validate_embedding_contract(&valid_contract()).expect("valid contract");
        assert!(report.valid);
        assert_eq!(report.command_count, 2);
    }

    #[test]
    fn rejects_looser_csp_and_forbidden_commands() {
        let mut c = valid_contract();
        c.csp = "default-src 'self' 'unsafe-eval'".to_string();
        c.commands.push("shell_exec".to_string());
        let errs = validate_embedding_contract(&c).unwrap_err();
        let rules: Vec<&str> = errs.iter().map(|e| e.rule.as_str()).collect();
        assert!(rules.contains(&"csp_object_src"));
        assert!(rules.contains(&"csp_frame_ancestors"));
        assert!(rules.contains(&"csp_no_unsafe_eval"));
        assert!(rules.contains(&"forbidden_command"));
    }

    #[test]
    fn rejects_traversal_in_data_subfolder_and_workspace_id() {
        let mut c = valid_contract();
        c.data_subfolder = "../ide".to_string();
        assert!(validate_embedding_contract(&c).is_err());

        let bad_ws = WorkspaceSetupRequest {
            preset: WorkspaceSetupPreset::RustCargo,
            workspace_id: "../escape".to_string(),
            auto_detect: true,
            enable_blood_check: false,
            confirm_overwrite: false,
        };
        assert!(build_workspace_setup_payload(&bad_ws).is_err());
    }

    #[test]
    fn builds_picker_first_workspace_setup_payload() {
        let req = WorkspaceSetupRequest {
            preset: WorkspaceSetupPreset::RustCargo,
            workspace_id: "nexus-p2p-ide".to_string(),
            auto_detect: true,
            enable_blood_check: false,
            confirm_overwrite: false,
        };
        let payload = build_workspace_setup_payload(&req).expect("valid payload");
        assert_eq!(payload.schema, "nexus-blood.workspace_setup.v1");
        assert_eq!(payload.preset, WorkspaceSetupPreset::RustCargo);
    }
}
