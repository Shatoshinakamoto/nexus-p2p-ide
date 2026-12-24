//! nexus_workflow -- read-only NEXUS workflow-v1 discovery/status & bounded artifact client (I10).
//!
//! Purpose: after WFR-4, lets the IDE query local NEXUS Engine `workflow-v1` status and event replay
//! endpoints and verify/save bounded artifacts using scoped tenant credentials without ever exposing
//! raw tokens to the renderer or extension hosts. Remote execution stays fail-closed until explicitly
//! enabled after WFR-5/WFR-6/WFR-8.
//!
//! Security controls:
//!   * Loopback-only base URLs (`crate::nexus::is_engine_url`, NIST SC-7, CWE-918).
//!   * Scoped credentials (`ScopedWorkflowCredential`): token is private, omitted from `Serialize`, and
//!     redacted in `Debug` and any returned text/events (`CWE-200`, `CWE-532`).
//!   * Cross-tenant denial: responses whose `tenant_id` differs from the scoped credential fail closed.
//!   * Bounded artifact retrieval (`<= 16 MiB`), SHA-256 digest verification (`CWE-345`), and strict
//!     filename + canonical root confinement (`CWE-22`, `CWE-59`).
//!   * Approval binding invalidation when `tenant_id`, `job_id`, `task_id`, `contract_sha256`, or
//!     `inputs_sha256` changes (`CWE-345`).

use crate::nexus::{is_engine_url, probe_agent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maximum workflow JSON status/events response size (2 MiB, CWE-400).
pub const MAX_WORKFLOW_JSON_BYTES: u64 = 2 << 20;
/// Maximum workflow artifact size (16 MiB, matching WFR-7 `MAX_WORKFLOW_ARTIFACT_BYTES`).
pub const MAX_WORKFLOW_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum identifier length for `tenant_id`, `job_id`, `task_id`, and `filename`.
pub const MAX_ID_LEN: usize = 128;
/// Maximum event replay page size.
pub const MAX_EVENT_LIMIT: u64 = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowClientError {
    InvalidBaseUrl,
    InvalidIdentifier(&'static str),
    InvalidCredential,
    Unauthorized,
    Forbidden,
    CrossTenantDenied,
    NotFound,
    Network,
    BadResponse,
    TooLarge,
    DigestMismatch,
    UnsafePath,
    ApprovalInvalidated,
    RemoteExecutionDisabled,
    Io,
}

impl fmt::Display for WorkflowClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidBaseUrl => "NEXUS workflow-v1 URL must be http://127.0.0.1:<port>",
            Self::InvalidIdentifier(field) => return write!(f, "invalid workflow {field}"),
            Self::InvalidCredential => "missing or invalid scoped workflow credential",
            Self::Unauthorized => "NEXUS workflow-v1 refused the scoped credential (401)",
            Self::Forbidden => "NEXUS workflow-v1 denied access for this tenant or principal (403)",
            Self::CrossTenantDenied => "workflow response tenant_id does not match scoped credential",
            Self::NotFound => "workflow job or artifact not found",
            Self::Network => "NEXUS workflow-v1 endpoint is unreachable",
            Self::BadResponse => "NEXUS workflow-v1 returned an invalid response",
            Self::TooLarge => "workflow response or artifact exceeded the size cap",
            Self::DigestMismatch => "workflow artifact SHA-256 digest verification failed",
            Self::UnsafePath => "workflow artifact filename or target path failed confinement",
            Self::ApprovalInvalidated => "workflow approval invalidated by contract or input change",
            Self::RemoteExecutionDisabled => {
                "remote workflow execution is disabled until explicitly enabled after WFR-5/6/8"
            }
            Self::Io => "failed to write verified workflow artifact",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for WorkflowClientError {}

/// Validates an identifier (`tenant_id`, `job_id`, `task_id`) against traversal and URL injection.
pub fn validate_identifier(value: &str, field: &'static str) -> Result<(), WorkflowClientError> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(WorkflowClientError::InvalidIdentifier(field));
    }
    if value.contains("..") || !value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
        return Err(WorkflowClientError::InvalidIdentifier(field));
    }
    Ok(())
}

/// Validates a single-segment artifact filename against path traversal, drive prefixes, and control chars.
pub fn validate_safe_artifact_filename(name: &str) -> Result<(), WorkflowClientError> {
    if name.is_empty() || name.len() > MAX_ID_LEN {
        return Err(WorkflowClientError::UnsafePath);
    }
    if name.starts_with('.')
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(WorkflowClientError::UnsafePath);
    }
    Ok(())
}

/// Scoped tenant credential kept inside `p2p-ide-core` and never serialized to renderer/extension hosts.
#[derive(Clone, PartialEq, Eq)]
pub struct ScopedWorkflowCredential {
    tenant_id: String,
    token: String,
}

impl ScopedWorkflowCredential {
    pub fn new(tenant_id: &str, token: &str) -> Result<Self, WorkflowClientError> {
        validate_identifier(tenant_id, "tenant_id")?;
        if token.trim().is_empty() || token.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(WorkflowClientError::InvalidCredential);
        }
        Ok(Self { tenant_id: tenant_id.to_string(), token: token.to_string() })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub(crate) fn bearer_header(&self) -> String {
        format!("Bearer {}", self.token)
    }

    /// Redacts the credential token from any diagnostic string before returning to UI/logs.
    pub fn redact(&self, text: &str) -> String {
        redact_secret(text, &self.token)
    }
}

impl fmt::Debug for ScopedWorkflowCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedWorkflowCredential")
            .field("tenant_id", &self.tenant_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Redacts a secret token (and `Bearer <token>`) from text so no credential reaches renderer/extension hosts.
pub fn redact_secret(text: &str, token: &str) -> String {
    if token.is_empty() {
        return text.to_string();
    }
    let bearer = format!("Bearer {token}");
    text.replace(&bearer, "Bearer [REDACTED]").replace(token, "[REDACTED]")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowJobStatus {
    pub job_id: String,
    pub tenant_id: String,
    pub status: String,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowEventRecord {
    pub sequence: u64,
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub event_type: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowEventPage {
    pub job_id: String,
    pub tenant_id: String,
    pub events: Vec<WorkflowEventRecord>,
    pub next_after_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowArtifactMeta {
    pub artifact_id: String,
    pub tenant_id: String,
    pub job_id: String,
    pub filename: String,
    pub expected_sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowApprovalBinding {
    pub tenant_id: String,
    pub job_id: String,
    pub task_id: String,
    pub contract_sha256: String,
    pub inputs_sha256: String,
}

/// Verifies that an operator approval still matches the exact tenant, job, task, contract, and inputs.
pub fn verify_approval_valid(
    approved: &WorkflowApprovalBinding,
    current: &WorkflowApprovalBinding,
) -> Result<(), WorkflowClientError> {
    if approved.tenant_id != current.tenant_id {
        return Err(WorkflowClientError::CrossTenantDenied);
    }
    if approved.job_id != current.job_id
        || approved.task_id != current.task_id
        || approved.contract_sha256 != current.contract_sha256
        || approved.inputs_sha256 != current.inputs_sha256
    {
        return Err(WorkflowClientError::ApprovalInvalidated);
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verifies tenant ownership, size cap, SHA-256 digest, and path confinement before writing an artifact.
pub fn verify_and_store_artifact(
    dest_root: &Path,
    cred: &ScopedWorkflowCredential,
    meta: &WorkflowArtifactMeta,
    bytes: &[u8],
) -> Result<PathBuf, WorkflowClientError> {
    if meta.tenant_id != cred.tenant_id() {
        return Err(WorkflowClientError::CrossTenantDenied);
    }
    validate_identifier(&meta.artifact_id, "artifact_id")?;
    validate_identifier(&meta.job_id, "job_id")?;
    validate_safe_artifact_filename(&meta.filename)?;
    if bytes.len() > MAX_WORKFLOW_ARTIFACT_BYTES {
        return Err(WorkflowClientError::TooLarge);
    }
    if !is_valid_sha256_hex(&meta.expected_sha256_hex) {
        return Err(WorkflowClientError::DigestMismatch);
    }
    let actual_hex = format!("{:x}", Sha256::digest(bytes));
    if !actual_hex.eq_ignore_ascii_case(&meta.expected_sha256_hex) {
        return Err(WorkflowClientError::DigestMismatch);
    }

    let canon_root = std::fs::canonicalize(dest_root).map_err(|_| WorkflowClientError::UnsafePath)?;
    if !canon_root.is_dir() {
        return Err(WorkflowClientError::UnsafePath);
    }
    let target = canon_root.join(&meta.filename);
    if target.parent() != Some(canon_root.as_path()) {
        return Err(WorkflowClientError::UnsafePath);
    }
    if let Ok(existing_meta) = std::fs::symlink_metadata(&target) {
        if existing_meta.file_type().is_symlink() {
            return Err(WorkflowClientError::UnsafePath);
        }
    }
    std::fs::write(&target, bytes).map_err(|_| WorkflowClientError::Io)?;
    Ok(target)
}

/// Read-only `workflow-v1` client (discovery/status/events + bounded artifact verification).
pub struct WorkflowClient {
    remote_execution_enabled: bool,
}

impl Default for WorkflowClient {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkflowClient {
    pub fn new() -> Self {
        Self { remote_execution_enabled: false }
    }

    /// Enables remote execution only when explicitly opted in after WFR-5/WFR-6/WFR-8.
    pub fn with_remote_execution(mut self, enabled: bool) -> Self {
        self.remote_execution_enabled = enabled;
        self
    }

    pub fn is_remote_execution_enabled(&self) -> bool {
        self.remote_execution_enabled
    }

    pub fn get_status(
        &self,
        base_url: &str,
        cred: &ScopedWorkflowCredential,
        job_id: &str,
    ) -> Result<WorkflowJobStatus, WorkflowClientError> {
        if !is_engine_url(base_url) {
            return Err(WorkflowClientError::InvalidBaseUrl);
        }
        validate_identifier(job_id, "job_id")?;
        let url = format!("{base_url}/v1/nexus/workflows/{job_id}?tenant_id={}", cred.tenant_id());
        let val = get_authed_json(&url, cred)?;
        let parsed: WorkflowJobStatus = serde_json::from_value(val).map_err(|_| WorkflowClientError::BadResponse)?;
        if parsed.tenant_id != cred.tenant_id() || parsed.job_id != job_id {
            return Err(WorkflowClientError::CrossTenantDenied);
        }
        Ok(WorkflowJobStatus {
            job_id: parsed.job_id,
            tenant_id: parsed.tenant_id,
            status: cred.redact(&parsed.status),
            version: parsed.version,
        })
    }

    pub fn list_events(
        &self,
        base_url: &str,
        cred: &ScopedWorkflowCredential,
        job_id: &str,
        after_sequence: u64,
        limit: u64,
    ) -> Result<WorkflowEventPage, WorkflowClientError> {
        if !is_engine_url(base_url) {
            return Err(WorkflowClientError::InvalidBaseUrl);
        }
        validate_identifier(job_id, "job_id")?;
        let bounded_limit = limit.clamp(1, MAX_EVENT_LIMIT);
        let url = format!(
            "{base_url}/v1/nexus/workflows/{job_id}/events?tenant_id={}&after_sequence={after_sequence}&limit={bounded_limit}",
            cred.tenant_id()
        );
        let val = get_authed_json(&url, cred)?;
        let mut parsed: WorkflowEventPage =
            serde_json::from_value(val).map_err(|_| WorkflowClientError::BadResponse)?;
        if parsed.tenant_id != cred.tenant_id() || parsed.job_id != job_id {
            return Err(WorkflowClientError::CrossTenantDenied);
        }
        for ev in &mut parsed.events {
            if let Some(t) = ev.tenant_id.as_deref() {
                if t != cred.tenant_id() {
                    return Err(WorkflowClientError::CrossTenantDenied);
                }
            }
            ev.event_type = cred.redact(&ev.event_type);
            if let Some(s) = ev.summary.as_mut() {
                *s = cred.redact(s);
            }
        }
        Ok(parsed)
    }

    /// Guards remote execution behind explicit WFR-5/6/8 enablement and a matching approval binding.
    pub fn authorize_remote_execution(
        &self,
        cred: &ScopedWorkflowCredential,
        approved: &WorkflowApprovalBinding,
        current: &WorkflowApprovalBinding,
    ) -> Result<(), WorkflowClientError> {
        if !self.remote_execution_enabled {
            return Err(WorkflowClientError::RemoteExecutionDisabled);
        }
        if approved.tenant_id != cred.tenant_id() {
            return Err(WorkflowClientError::CrossTenantDenied);
        }
        verify_approval_valid(approved, current)
    }
}

fn get_authed_json(url: &str, cred: &ScopedWorkflowCredential) -> Result<Value, WorkflowClientError> {
    let agent = probe_agent();
    let resp = agent
        .get(url)
        .header("Authorization", &cred.bearer_header())
        .call()
        .map_err(|_| WorkflowClientError::Network)?;
    let status = resp.status().as_u16();
    match status {
        401 => return Err(WorkflowClientError::Unauthorized),
        403 => return Err(WorkflowClientError::Forbidden),
        404 => return Err(WorkflowClientError::NotFound),
        s if !(200..300).contains(&s) => return Err(WorkflowClientError::BadResponse),
        _ => {}
    }
    let mut buf = Vec::new();
    resp.into_body()
        .into_reader()
        .take(MAX_WORKFLOW_JSON_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| WorkflowClientError::BadResponse)?;
    if buf.len() as u64 > MAX_WORKFLOW_JSON_BYTES {
        return Err(WorkflowClientError::TooLarge);
    }
    serde_json::from_slice(&buf).map_err(|_| WorkflowClientError::BadResponse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn spawn_one_shot_http(status: u16, body: String) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]).to_string();
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            req
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    #[test]
    fn i10_credential_redacted_in_debug_and_text() {
        let cred = ScopedWorkflowCredential::new("tenant-alpha", "secret-token-xyz").expect("valid cred");
        let dbg = format!("{cred:?}");
        assert!(!dbg.contains("secret-token-xyz"));
        assert!(dbg.contains("[REDACTED]"));
        let cleaned = cred.redact("Authorization: Bearer secret-token-xyz failed");
        assert!(!cleaned.contains("secret-token-xyz"));
    }

    #[test]
    fn i10_cross_tenant_status_and_events_denied() {
        let cred = ScopedWorkflowCredential::new("tenant-a", "tok-a").expect("cred");
        let client = WorkflowClient::new();

        let (base_url, handle) = spawn_one_shot_http(
            200,
            r#"{"job_id":"job-1","tenant_id":"tenant-b","status":"running","version":1}"#.to_string(),
        );
        let err = client.get_status(&base_url, &cred, "job-1").expect_err("must deny cross-tenant");
        let req = handle.join().expect("join");
        assert!(req.contains("Authorization: Bearer tok-a") || req.contains("authorization: Bearer tok-a"));
        assert_eq!(err, WorkflowClientError::CrossTenantDenied);

        let (ev_url, ev_handle) = spawn_one_shot_http(
            200,
            r#"{"job_id":"job-1","tenant_id":"tenant-a","events":[{"sequence":1,"tenant_id":"tenant-b","event_type":"leaked"}],"next_after_sequence":1}"#
                .to_string(),
        );
        let err = client.list_events(&ev_url, &cred, "job-1", 0, 10).expect_err("must deny cross-tenant event");
        let _ = ev_handle.join();
        assert_eq!(err, WorkflowClientError::CrossTenantDenied);
    }

    #[test]
    fn i10_status_and_events_redact_leaked_token() {
        let cred = ScopedWorkflowCredential::new("tenant-a", "super-secret-99").expect("cred");
        let client = WorkflowClient::new();
        let (base_url, handle) = spawn_one_shot_http(
            200,
            r#"{"job_id":"job-7","tenant_id":"tenant-a","events":[{"sequence":2,"tenant_id":"tenant-a","event_type":"step_done","summary":"Bearer super-secret-99"}],"next_after_sequence":2}"#
                .to_string(),
        );
        let page = client.list_events(&base_url, &cred, "job-7", 0, 50).expect("ok");
        let _ = handle.join();
        assert_eq!(page.events.len(), 1);
        let summary = page.events[0].summary.as_deref().unwrap_or("");
        assert!(!summary.contains("super-secret-99"));
        assert!(summary.contains("[REDACTED]"));
    }

    #[test]
    fn i10_artifact_digest_and_path_confinement() {
        let dir = std::env::temp_dir().join(format!("nexus_i10_art_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cred = ScopedWorkflowCredential::new("tenant-a", "tok-1").expect("cred");
        let payload = b"hello artifact".to_vec();
        let good_hex = format!("{:x}", Sha256::digest(&payload));

        let bad_digest_meta = WorkflowArtifactMeta {
            artifact_id: "art-1".into(),
            tenant_id: "tenant-a".into(),
            job_id: "job-1".into(),
            filename: "report.json".into(),
            expected_sha256_hex: "0".repeat(64),
        };
        assert_eq!(
            verify_and_store_artifact(&dir, &cred, &bad_digest_meta, &payload),
            Err(WorkflowClientError::DigestMismatch)
        );

        let traversal_meta = WorkflowArtifactMeta {
            artifact_id: "art-1".into(),
            tenant_id: "tenant-a".into(),
            job_id: "job-1".into(),
            filename: "../escape.json".into(),
            expected_sha256_hex: good_hex.clone(),
        };
        assert_eq!(
            verify_and_store_artifact(&dir, &cred, &traversal_meta, &payload),
            Err(WorkflowClientError::UnsafePath)
        );

        let good_meta = WorkflowArtifactMeta {
            artifact_id: "art-1".into(),
            tenant_id: "tenant-a".into(),
            job_id: "job-1".into(),
            filename: "report.json".into(),
            expected_sha256_hex: good_hex,
        };
        let saved = verify_and_store_artifact(&dir, &cred, &good_meta, &payload).expect("save");
        assert_eq!(std::fs::read(&saved).expect("read"), payload);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn i10_approval_invalidation_and_remote_exec_gate() {
        let cred = ScopedWorkflowCredential::new("tenant-a", "tok-1").expect("cred");
        let approved = WorkflowApprovalBinding {
            tenant_id: "tenant-a".into(),
            job_id: "job-1".into(),
            task_id: "task-1".into(),
            contract_sha256: "aaa".into(),
            inputs_sha256: "bbb".into(),
        };
        let mutated_inputs = WorkflowApprovalBinding { inputs_sha256: "ccc".into(), ..approved.clone() };

        let read_only_client = WorkflowClient::new();
        assert_eq!(
            read_only_client.authorize_remote_execution(&cred, &approved, &approved),
            Err(WorkflowClientError::RemoteExecutionDisabled)
        );

        let exec_client = WorkflowClient::new().with_remote_execution(true);
        assert!(exec_client.authorize_remote_execution(&cred, &approved, &approved).is_ok());
        assert_eq!(
            exec_client.authorize_remote_execution(&cred, &approved, &mutated_inputs),
            Err(WorkflowClientError::ApprovalInvalidated)
        );
    }
}
