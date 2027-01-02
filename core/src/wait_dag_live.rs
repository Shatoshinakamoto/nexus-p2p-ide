//! `wait_dag_live.rs` -- Live session store, scoped command dispatcher, read-only Repo Wizard
//! integration, and loopback Runtime export client for `NXH-W7-02` (`nexus.wait_state.v1`).
//!
//! Security controls:
//! - Strict `owner_scope` isolation derived in Rust from the active workspace key (never trusted
//!   from the webview, `CWE-639`). Missing sessions and sessions owned by another scope return the
//!   exact same uniform `WaitDagLiveError::NotFound` (`"Not found"`) to avoid existence oracles.
//! - Atomic, capped persistence (`<= 64` sessions, `<= 512 KiB`) using [`crate::store`] which
//!   refuses symlinks (`CWE-59`) and enforces strict file sizes (`CWE-400`).
//! - Loopback-only Runtime fetches (`http://127.0.0.1:<port>`, ports `1024..=65535`, no redirects,
//!   no env proxy, `CWE-918`) with HTTP `404` mapped to uniform `NotFound`.
//! - Pure read-only workspace scanning (`0` writes, `CWE-22`, `CWE-59`) and fail-closed
//!   `verification-handoff.json` validation (`sandbox_verified_only` never promoted to native).
//! - Constant-time SHA-256 comparison (`CWE-208`) for `NTI-69` approval decisions, with a `900 s`
//!   maximum card lifetime (`CWE-613`), a bounded persisted single-use nonce ledger (`CWE-294`,
//!   `CWE-400`), and zero shell execution (`CWE-78`).
//! - Fixed person-facing error strings containing no file paths, URLs, or tenant IDs (`CWE-209`).

use crate::nexus;
use crate::repo_wizard_and_ledger::{self, DualLedgerView, LedgerMode, RepoHealthSummary, DEFAULT_MAX_SCAN_ENTRIES};
use crate::store;
use crate::wait_dag_handoff::{
    self, ApprovalCard, ApprovalCardError, ApprovalCardInput, RepoWizardSummary, VerificationHandoff, WaitDagSelection,
    WaitDagState, WaitSubtask, WaitTimer, APPROVAL_NTI69_SCHEMA, MAX_HANDOFF_JSON_BYTES, MAX_PARALLEL_TIMERS,
    MAX_TIMER_SECS, UNTRUSTED_MODEL_SUMMARY_LABEL,
};
use crate::workspace::Workspace;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

/// Maximum number of stored `WaitDAG` sessions across all scopes (`CWE-400`).
pub const MAX_STORED_SESSIONS: usize = 64;
/// Maximum serialized store size on disk (`512 KiB`, `CWE-400`).
pub const MAX_STORE_BYTES: u64 = 512 * 1024;
/// Maximum serialized import/export payload size (`64 KiB`, `CWE-400`).
pub const MAX_EXPORT_JSON_BYTES: usize = 64 * 1024;
/// Maximum `session_id` length in bytes.
pub const MAX_SESSION_ID_LEN: usize = 96;
/// Maximum `owner_scope` length in bytes.
pub const MAX_OWNER_SCOPE_LEN: usize = 64;
/// Maximum `wake_event` length in bytes.
pub const MAX_WAKE_EVENT_LEN: usize = 64;
/// Maximum allowed `NTI-69` approval card lifetime (15 minutes = `900 s`, `CWE-613`).
pub const MAX_APPROVAL_TTL_SECS: i64 = 900;
/// Maximum byte length allowed for an `NTI-69` approval nonce (`CWE-400`).
pub const MAX_APPROVAL_NONCE_BYTES: usize = 128;
/// Maximum consumed `NTI-69` nonces remembered in the persisted replay ledger (`CWE-294`, `CWE-400`).
pub const MAX_CONSUMED_NONCES: usize = 4_096;
/// Share of [`MAX_STORE_BYTES`] the used-nonce list may take, so the file can always be saved (`CWE-400`).
pub const MAX_CONSUMED_NONCE_BYTES: usize = 256 * 1024;
/// Default local scope when no workspace folder is open.
pub const DEFAULT_OWNER_SCOPE: &str = "local";
/// Fixed filename looked up read-only inside an open workspace folder.
pub const HANDOFF_FILENAME: &str = "verification-handoff.json";
/// Fixed app-data subdirectory holding persisted sessions.
pub const STORE_DIR: &str = "wait_dag";
/// Fixed app-data filename holding persisted sessions.
pub const STORE_FILE: &str = "sessions.json";
/// Safe preset wake-event names surfaced as picker chips (`CCR-3`).
pub const PRESET_WAKE_EVENTS: &[&str] = &["ci_build_done", "scrape_ready", "user_abort"];

/// Fixed, non-leaking errors returned by live `WaitDAG` operations (`CWE-209`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitDagLiveError {
    /// Uniform response for missing sessions, cross-tenant access, and runtime HTTP `404`.
    NotFound,
    InvalidSessionId,
    InvalidOwnerScope,
    InvalidWakeEvent,
    InvalidPayload,
    PayloadTooLarge,
    StoreLimitExceeded,
    InvalidApprovalDecision,
    ApprovalNotPending,
    ApprovalExpired,
    ApprovalLifetimeExceeded,
    ApprovalReplayed,
    ApprovalNonceCacheFull,
    ApprovalMismatch,
    LoopbackOnly,
    RuntimeUnavailable,
    UnsafePath,
    Io,
}

impl WaitDagLiveError {
    /// Fixed person-facing message with zero paths, URLs, or tenant info (`CWE-209`).
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotFound => "Not found",
            Self::InvalidSessionId => "session id must be 1-96 ASCII letters, digits, '.', '_', or '-'",
            Self::InvalidOwnerScope => "owner scope is invalid",
            Self::InvalidWakeEvent => "wake event must be 1-64 ASCII letters, digits, '.', '_', or '-'",
            Self::InvalidPayload => "wait DAG payload failed validation",
            Self::PayloadTooLarge => "wait DAG payload exceeds 64 KiB",
            Self::StoreLimitExceeded => "maximum of 64 stored wait DAG sessions reached",
            Self::InvalidApprovalDecision => "approval decision must be approve or reject",
            Self::ApprovalNotPending => "no pending approval card for this session",
            Self::ApprovalExpired => "approval card has expired",
            Self::ApprovalLifetimeExceeded => "approval card lifetime exceeds 900 seconds",
            Self::ApprovalReplayed => "approval card nonce has already been used",
            Self::ApprovalNonceCacheFull => "approval nonce ledger is full; wait for active approvals to expire",
            Self::ApprovalMismatch => "approval nonce or digest did not match",
            Self::LoopbackOnly => "runtime address must be http://127.0.0.1:<port> with no path",
            Self::RuntimeUnavailable => "NEXUS Runtime is not responding on that local port",
            Self::UnsafePath => "checkpoint path is not allowed",
            Self::Io => "could not read or write wait DAG state",
        }
    }
}

/// Validates an untrusted `session_id` (allow-list ASCII, no traversal).
pub fn validate_session_id(raw: &str) -> Result<&str, WaitDagLiveError> {
    if raw.is_empty() || raw.len() > MAX_SESSION_ID_LEN || raw.contains("..") {
        return Err(WaitDagLiveError::InvalidSessionId);
    }
    if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(WaitDagLiveError::InvalidSessionId);
    }
    Ok(raw)
}

/// Validates an `owner_scope` key (derived server-side from workspace key or `"local"`).
pub fn validate_owner_scope(raw: &str) -> Result<&str, WaitDagLiveError> {
    if raw.is_empty() || raw.len() > MAX_OWNER_SCOPE_LEN || raw.contains("..") {
        return Err(WaitDagLiveError::InvalidOwnerScope);
    }
    if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')) {
        return Err(WaitDagLiveError::InvalidOwnerScope);
    }
    Ok(raw)
}

/// Validates an untrusted wake-event identifier.
pub fn validate_wake_event(raw: &str) -> Result<&str, WaitDagLiveError> {
    if raw.is_empty() || raw.len() > MAX_WAKE_EVENT_LEN {
        return Err(WaitDagLiveError::InvalidWakeEvent);
    }
    if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(WaitDagLiveError::InvalidWakeEvent);
    }
    Ok(raw)
}

fn decode_sha256_hex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// UI-safe `DualLedger` badge state (defaults to `free_local`, 0 wallets, `"0"` units).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualLedgerBadgeState {
    pub mode: LedgerMode,
    pub wallet_count: usize,
    pub total_units_decimal: String,
}

impl Default for DualLedgerBadgeState {
    fn default() -> Self {
        let view = repo_wizard_and_ledger::default_dual_ledger_view();
        Self::from_view(&view)
    }
}

impl DualLedgerBadgeState {
    /// Builds a validated badge state from a [`DualLedgerView`], failing back to zero-wallet free mode.
    #[must_use]
    pub fn from_view(view: &DualLedgerView) -> Self {
        match repo_wizard_and_ledger::validate_dual_ledger(view) {
            Ok(v) => Self {
                mode: v.mode,
                wallet_count: v.wallet_count,
                total_units_decimal: v.split.total_units.to_string(),
            },
            Err(_) => Self { mode: LedgerMode::FreeLocal, wallet_count: 0, total_units_decimal: "0".to_string() },
        }
    }
}

/// Owned-string serialized form of an `NTI-69` approval card persisted on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredApprovalCard {
    pub schema: String,
    pub raw_action_first: bool,
    pub primary_display_raw_action: String,
    pub untrusted_model_summary_label: String,
    pub untrusted_model_summary: String,
    pub action_sha256: String,
    pub nonce: String,
    #[serde(default)]
    pub issued_at_epoch_s: Option<i64>,
    pub expires_at_epoch_s: i64,
}

impl StoredApprovalCard {
    fn from_card(card: &ApprovalCard, issued_at_epoch_s: i64) -> Self {
        Self {
            schema: card.schema.to_string(),
            raw_action_first: card.raw_action_first,
            primary_display_raw_action: card.primary_display_raw_action.clone(),
            untrusted_model_summary_label: card.untrusted_model_summary_label.to_string(),
            untrusted_model_summary: card.untrusted_model_summary.clone(),
            action_sha256: card.action_sha256.clone(),
            nonce: card.nonce.clone(),
            issued_at_epoch_s: Some(issued_at_epoch_s),
            expires_at_epoch_s: card.expires_at_epoch_s,
        }
    }

    fn to_card(&self) -> Result<ApprovalCard, WaitDagLiveError> {
        if self.schema != APPROVAL_NTI69_SCHEMA
            || !self.raw_action_first
            || self.untrusted_model_summary_label != UNTRUSTED_MODEL_SUMMARY_LABEL
            || self.primary_display_raw_action.trim().is_empty()
            || self.nonce.trim().is_empty()
            || self.nonce.len() > MAX_APPROVAL_NONCE_BYTES
            || decode_sha256_hex(&self.action_sha256).is_none()
        {
            return Err(WaitDagLiveError::InvalidPayload);
        }
        Ok(ApprovalCard {
            schema: APPROVAL_NTI69_SCHEMA,
            raw_action_first: true,
            primary_display_raw_action: self.primary_display_raw_action.clone(),
            untrusted_model_summary_label: UNTRUSTED_MODEL_SUMMARY_LABEL,
            untrusted_model_summary: self.untrusted_model_summary.clone(),
            action_sha256: self.action_sha256.to_ascii_lowercase(),
            nonce: self.nonce.clone(),
            expires_at_epoch_s: self.expires_at_epoch_s,
        })
    }
}

/// Validates an approval card's lifetime (`<= 900 s`) and optional expiry fail-closed (`CWE-613`).
fn validate_approval_lifetime(
    card: &StoredApprovalCard,
    require_unexpired: bool,
    now_epoch_s: i64,
) -> Result<(), WaitDagLiveError> {
    if card.expires_at_epoch_s < 0 || now_epoch_s < 0 {
        return Err(WaitDagLiveError::InvalidPayload);
    }
    if let Some(issued_at) = card.issued_at_epoch_s {
        if issued_at < 0 || issued_at > now_epoch_s {
            return Err(WaitDagLiveError::InvalidPayload);
        }
        let issued_ttl = card.expires_at_epoch_s.checked_sub(issued_at).ok_or(WaitDagLiveError::InvalidPayload)?;
        if issued_ttl <= 0 {
            return Err(WaitDagLiveError::InvalidPayload);
        }
        if issued_ttl > MAX_APPROVAL_TTL_SECS {
            return Err(WaitDagLiveError::ApprovalLifetimeExceeded);
        }
    }
    if require_unexpired && card.expires_at_epoch_s <= now_epoch_s {
        return Err(WaitDagLiveError::ApprovalExpired);
    }
    if card.expires_at_epoch_s > now_epoch_s {
        let remaining_ttl = card.expires_at_epoch_s.checked_sub(now_epoch_s).ok_or(WaitDagLiveError::InvalidPayload)?;
        if remaining_ttl > MAX_APPROVAL_TTL_SECS {
            return Err(WaitDagLiveError::ApprovalLifetimeExceeded);
        }
    }
    Ok(())
}

/// Upper bound of one used-nonce entry in the saved file: both texts as JSON strings, the expiry and brackets.
fn ledger_entry_bytes(key: &(String, String)) -> usize {
    let json_len = |v: &str| serde_json::to_string(v).map_or(v.len() * 6 + 2, |j| j.len());
    json_len(&key.0) + json_len(&key.1) + 24
}

/// Persisted record for a single scoped `WaitDAG` session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitDagSessionRecord {
    pub session_id: String,
    pub owner_scope: String,
    pub state: WaitDagState,
    #[serde(default)]
    pub handoff: Option<VerificationHandoff>,
    #[serde(default)]
    pub pending_approval: Option<StoredApprovalCard>,
    #[serde(default)]
    pub last_approval_decision: Option<String>,
    #[serde(default)]
    pub ledger: DualLedgerBadgeState,
    #[serde(default)]
    pub updated_at_epoch_s: i64,
}

/// Summary row shown in the IDE's session picker (`CCR-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitDagSessionListItem {
    pub session_id: String,
    pub active_timer_count: usize,
    pub subtask_count: usize,
    pub has_pending_approval: bool,
    pub verification_badge: Option<String>,
    pub updated_at_epoch_s: i64,
}

/// Complete read-only view snapshot rendered by `WaitDagWizardLedgerPanel.tsx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaitDagSnapshotView {
    pub session_id: String,
    pub active_timers: usize,
    pub timer_cap: usize,
    pub max_timer_secs: u64,
    pub timers: Vec<WaitTimer>,
    pub subtasks: Vec<WaitSubtask>,
    pub selection: WaitDagSelection,
    pub summaries: Vec<RepoWizardSummary>,
    pub approval_card: Option<ApprovalCard>,
    pub last_approval_decision: Option<String>,
    pub ledger: DualLedgerBadgeState,
    pub repo_health: Option<RepoHealthSummary>,
    pub wake_event_presets: Vec<String>,
    pub updated_at_epoch_s: i64,
}

/// Result returned when importing or restoring a `nexus.wait_state.v1` checkpoint.
///
/// Guarantees idempotency accounting: re-importing an identical state yields
/// `transitions_applied == 0` and `idempotent_noop == true` with zero duplicate transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaitDagRestoreReport {
    pub snapshot: WaitDagSnapshotView,
    pub transitions_applied: usize,
    pub idempotent_noop: bool,
    pub active_timer_count: usize,
    pub woken_timer_count: usize,
}

/// Counts exact timer and subtask transitions between an optional previous state and `next`.
///
/// Returns `0` only when `prev` already matches `next` identically. On initial creation of an
/// empty session (`prev.is_none()` and no timers/subtasks), returns `1` so `idempotent_noop`
/// stays strictly equivalent to `transitions_applied == 0`.
fn count_state_transitions(prev: Option<&WaitDagState>, next: &WaitDagState) -> usize {
    let Some(prev) = prev else {
        let count = next.timers.len() + next.subtasks.len();
        return count.max(1);
    };
    if prev == next {
        return 0;
    }
    let prev_timers: BTreeMap<&str, &WaitTimer> = prev.timers.iter().map(|t| (t.timer_id.as_str(), t)).collect();
    let next_timers: BTreeMap<&str, &WaitTimer> = next.timers.iter().map(|t| (t.timer_id.as_str(), t)).collect();
    let mut transitions = 0usize;
    for (id, t) in &next_timers {
        if prev_timers.get(id) != Some(t) {
            transitions += 1;
        }
    }
    for id in prev_timers.keys() {
        if !next_timers.contains_key(id) {
            transitions += 1;
        }
    }

    let prev_subs: BTreeMap<&str, &WaitSubtask> = prev.subtasks.iter().map(|s| (s.subtask_id.as_str(), s)).collect();
    let next_subs: BTreeMap<&str, &WaitSubtask> = next.subtasks.iter().map(|s| (s.subtask_id.as_str(), s)).collect();
    for (id, s) in &next_subs {
        if prev_subs.get(id) != Some(s) {
            transitions += 1;
        }
    }
    for id in prev_subs.keys() {
        if !next_subs.contains_key(id) {
            transitions += 1;
        }
    }
    // Preserve non-zero transition count even if only vector ordering differed.
    transitions.max(1)
}

/// Validates a checkpoint file path before reading or atomically writing (`CWE-22`, `CWE-59`).
///
/// Rejects relative paths, `..` traversal components, missing file names, symlink parents, and
/// (when `allowed_root` is provided) any parent directory outside the canonical root.
fn validate_checkpoint_path(allowed_root: Option<&Path>, path: &Path) -> Result<(PathBuf, OsString), WaitDagLiveError> {
    if !path.is_absolute() {
        return Err(WaitDagLiveError::UnsafePath);
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(WaitDagLiveError::UnsafePath);
    }
    let file_name = path.file_name().filter(|n| !n.is_empty()).ok_or(WaitDagLiveError::UnsafePath)?.to_os_string();
    let parent = path.parent().ok_or(WaitDagLiveError::UnsafePath)?;
    // SECURITY: refuse symlinked parent directory before canonicalization (CWE-59).
    let parent_meta = fs::symlink_metadata(parent).map_err(|_| WaitDagLiveError::UnsafePath)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(WaitDagLiveError::UnsafePath);
    }
    let canon_parent = fs::canonicalize(parent).map_err(|_| WaitDagLiveError::UnsafePath)?;
    if let Some(root) = allowed_root {
        let root_meta = fs::symlink_metadata(root).map_err(|_| WaitDagLiveError::UnsafePath)?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(WaitDagLiveError::UnsafePath);
        }
        let canon_root = fs::canonicalize(root).map_err(|_| WaitDagLiveError::UnsafePath)?;
        // SECURITY: confine file access inside the canonical allowed directory (CWE-22).
        if !canon_parent.starts_with(&canon_root) {
            return Err(WaitDagLiveError::UnsafePath);
        }
    }
    Ok((canon_parent, file_name))
}

/// Snapshot returned by the read-only Repo Wizard command (`0` mutations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoWizardSnapshot {
    pub health: Option<RepoHealthSummary>,
    pub workspace_handoff: Option<RepoWizardSummary>,
    pub ledger: DualLedgerBadgeState,
}

/// Structured command enum for testable IPC dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WaitDagCommand {
    ListSessions,
    GetSnapshot { session_id: String },
    ImportDagJson { raw_json: String },
    ExportDagJson { session_id: String },
    WakeEvent { session_id: String, event: String },
    SelectNext { session_id: String },
    DecideApproval { session_id: String, nonce: String, action_sha256: String, decision: String, now_epoch_s: i64 },
    DeleteSession { session_id: String },
}

/// Structured response enum returned by [`WaitDagSessionStore::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WaitDagCommandResponse {
    Sessions { sessions: Vec<WaitDagSessionListItem> },
    Snapshot { snapshot: Box<WaitDagSnapshotView> },
    ExportedJson { session_id: String, raw_json: String },
    Deleted { session_id: String },
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedSessions {
    version: u32,
    sessions: Vec<WaitDagSessionRecord>,
    /// Compact `(owner_scope, nonce, expires_at_epoch_s)` entries keeping replay protection across restarts.
    #[serde(default)]
    consumed_nonces: Vec<(String, String, i64)>,
}

/// Bounded, scope-isolated store of `WaitDAG` sessions (`<= 64` sessions).
#[derive(Debug, Default, Clone)]
pub struct WaitDagSessionStore {
    sessions: BTreeMap<String, WaitDagSessionRecord>,
    /// Scope-isolated single-use nonce ledger (`(owner_scope, nonce) -> expires_at_epoch_s`, `<= 4_096`).
    consumed_nonces: BTreeMap<(String, String), i64>,
}

impl WaitDagSessionStore {
    /// Creates an empty in-memory store.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Loads persisted sessions from `<data_dir>/wait_dag/sessions.json` (refuses symlinks, `CWE-59`).
    pub fn load(data_dir: &Path) -> Result<Self, WaitDagLiveError> {
        let path = data_dir.join(STORE_DIR).join(STORE_FILE);
        let bytes = match store::read_capped(&path, MAX_STORE_BYTES) {
            Ok(b) => b,
            Err(store::StoreError::Missing) => return Ok(Self::default()),
            Err(_) => return Err(WaitDagLiveError::Io),
        };
        let persisted: PersistedSessions =
            serde_json::from_slice(&bytes).map_err(|_| WaitDagLiveError::InvalidPayload)?;
        if persisted.version != 1
            || persisted.sessions.len() > MAX_STORED_SESSIONS
            || persisted.consumed_nonces.len() > MAX_CONSUMED_NONCES
        {
            return Err(WaitDagLiveError::InvalidPayload);
        }
        let mut sessions = BTreeMap::new();
        for rec in persisted.sessions {
            validate_session_id(&rec.session_id)?;
            validate_owner_scope(&rec.owner_scope)?;
            if rec.state.session_id != rec.session_id {
                return Err(WaitDagLiveError::InvalidPayload);
            }
            wait_dag_handoff::validate_wait_dag(&rec.state).map_err(|_| WaitDagLiveError::InvalidPayload)?;
            if sessions.contains_key(&rec.session_id) {
                return Err(WaitDagLiveError::InvalidPayload);
            }
            if let Some(card) = &rec.pending_approval {
                card.to_card()?;
            }
            sessions.insert(rec.session_id.clone(), rec);
        }
        let mut consumed_nonces = BTreeMap::new();
        for (owner_scope, nonce, expires_at_epoch_s) in persisted.consumed_nonces {
            validate_owner_scope(&owner_scope)?;
            if nonce.trim().is_empty() || nonce.len() > MAX_APPROVAL_NONCE_BYTES || expires_at_epoch_s < 0 {
                return Err(WaitDagLiveError::InvalidPayload);
            }
            if consumed_nonces.insert((owner_scope, nonce), expires_at_epoch_s).is_some() {
                return Err(WaitDagLiveError::InvalidPayload);
            }
        }
        Ok(Self { sessions, consumed_nonces })
    }

    /// Atomically persists sessions to `<data_dir>/wait_dag/sessions.json` (`0600` on Unix).
    pub fn save(&self, data_dir: &Path) -> Result<(), WaitDagLiveError> {
        let consumed_nonces = self
            .consumed_nonces
            .iter()
            .map(|((scope, nonce), &expires_at)| (scope.clone(), nonce.clone(), expires_at))
            .collect();
        let persisted =
            PersistedSessions { version: 1, sessions: self.sessions.values().cloned().collect(), consumed_nonces };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| WaitDagLiveError::Io)?;
        if bytes.len() as u64 > MAX_STORE_BYTES {
            return Err(WaitDagLiveError::PayloadTooLarge);
        }
        let path = data_dir.join(STORE_DIR).join(STORE_FILE);
        store::write_atomic(&path, &bytes).map_err(|_| WaitDagLiveError::Io)
    }

    /// Lists only sessions belonging to `owner_scope`.
    pub fn list_for_scope(&self, owner_scope: &str) -> Result<Vec<WaitDagSessionListItem>, WaitDagLiveError> {
        let scope = validate_owner_scope(owner_scope)?;
        let out = self
            .sessions
            .values()
            .filter(|rec| rec.owner_scope == scope)
            .map(|rec| WaitDagSessionListItem {
                session_id: rec.session_id.clone(),
                active_timer_count: rec.state.timers.iter().filter(|t| t.active).count(),
                subtask_count: rec.state.subtasks.len(),
                has_pending_approval: rec.pending_approval.is_some(),
                verification_badge: rec.handoff.as_ref().map(|h| h.status.as_str().to_string()),
                updated_at_epoch_s: rec.updated_at_epoch_s,
            })
            .collect();
        Ok(out)
    }

    fn owned_ref(&self, owner_scope: &str, session_id: &str) -> Result<&WaitDagSessionRecord, WaitDagLiveError> {
        let scope = validate_owner_scope(owner_scope)?;
        let sid = validate_session_id(session_id)?;
        match self.sessions.get(sid) {
            Some(rec) if rec.owner_scope == scope => Ok(rec),
            // SECURITY: uniform NotFound prevents cross-tenant/session existence leaks (CWE-639).
            _ => Err(WaitDagLiveError::NotFound),
        }
    }

    fn owned_mut(
        &mut self,
        owner_scope: &str,
        session_id: &str,
    ) -> Result<&mut WaitDagSessionRecord, WaitDagLiveError> {
        let scope = validate_owner_scope(owner_scope)?;
        let sid = validate_session_id(session_id)?;
        match self.sessions.get_mut(sid) {
            Some(rec) if rec.owner_scope == scope => Ok(rec),
            // SECURITY: uniform NotFound prevents cross-tenant/session existence leaks (CWE-639).
            _ => Err(WaitDagLiveError::NotFound),
        }
    }

    fn snapshot_from(
        rec: &WaitDagSessionRecord,
        repo_health: Option<RepoHealthSummary>,
    ) -> Result<WaitDagSnapshotView, WaitDagLiveError> {
        let selection =
            wait_dag_handoff::select_next_subtask(&rec.state).map_err(|_| WaitDagLiveError::InvalidPayload)?;
        let active_timers = rec.state.timers.iter().filter(|t| t.active).count();
        let mut summaries = Vec::new();
        if let Some(handoff) = &rec.handoff {
            let summary = wait_dag_handoff::build_repo_wizard_summary(handoff, Some(&rec.state))
                .map_err(|_| WaitDagLiveError::InvalidPayload)?;
            summaries.push(summary);
        }
        let mut wake_event_presets: Vec<String> = PRESET_WAKE_EVENTS.iter().map(|s| (*s).to_string()).collect();
        for timer in &rec.state.timers {
            for ev in &timer.wake_on {
                if validate_wake_event(ev).is_ok()
                    && !wake_event_presets.iter().any(|existing| existing == ev)
                    && wake_event_presets.len() < 16
                {
                    wake_event_presets.push(ev.clone());
                }
            }
        }
        let approval_card = match &rec.pending_approval {
            Some(stored) => Some(stored.to_card()?),
            None => None,
        };
        Ok(WaitDagSnapshotView {
            session_id: rec.session_id.clone(),
            active_timers,
            timer_cap: MAX_PARALLEL_TIMERS,
            max_timer_secs: MAX_TIMER_SECS,
            timers: rec.state.timers.clone(),
            subtasks: rec.state.subtasks.clone(),
            selection,
            summaries,
            approval_card,
            last_approval_decision: rec.last_approval_decision.clone(),
            ledger: rec.ledger.clone(),
            repo_health,
            wake_event_presets,
            updated_at_epoch_s: rec.updated_at_epoch_s,
        })
    }

    /// Returns a read-only snapshot for an owned session, or uniform `NotFound`.
    pub fn get_snapshot(
        &self,
        owner_scope: &str,
        session_id: &str,
        repo_health: Option<RepoHealthSummary>,
    ) -> Result<WaitDagSnapshotView, WaitDagLiveError> {
        let rec = self.owned_ref(owner_scope, session_id)?;
        Self::snapshot_from(rec, repo_health)
    }

    /// Validates and idempotently restores a `nexus.wait_state.v1` checkpoint JSON document into `owner_scope`.
    ///
    /// Refuses overwriting a session owned by a different scope with uniform `NotFound` (`CWE-639`).
    /// Re-importing an identical state is a strict no-op (`transitions_applied == 0`,
    /// `idempotent_noop == true`) and preserves the prior `updated_at_epoch_s`.
    pub fn restore_dag_json(
        &mut self,
        owner_scope: &str,
        raw_json: &str,
        now_epoch_s: i64,
    ) -> Result<WaitDagRestoreReport, WaitDagLiveError> {
        let scope = validate_owner_scope(owner_scope)?;
        if raw_json.len() > MAX_EXPORT_JSON_BYTES {
            return Err(WaitDagLiveError::PayloadTooLarge);
        }
        let state: WaitDagState = serde_json::from_str(raw_json).map_err(|_| WaitDagLiveError::InvalidPayload)?;
        wait_dag_handoff::validate_wait_dag(&state).map_err(|_| WaitDagLiveError::InvalidPayload)?;
        let sid = validate_session_id(&state.session_id)?.to_string();
        let active_timer_count = state.timers.iter().filter(|t| t.active).count();
        let woken_timer_count = state.timers.len() - active_timer_count;

        if let Some(existing) = self.sessions.get(&sid) {
            if existing.owner_scope != scope {
                // SECURITY: uniform NotFound prevents cross-tenant existence leaks (CWE-639, CWE-209).
                return Err(WaitDagLiveError::NotFound);
            }
            let transitions_applied = count_state_transitions(Some(&existing.state), &state);
            if transitions_applied == 0 {
                let snapshot = Self::snapshot_from(existing, None)?;
                return Ok(WaitDagRestoreReport {
                    snapshot,
                    transitions_applied: 0,
                    idempotent_noop: true,
                    active_timer_count,
                    woken_timer_count,
                });
            }
            let updated = WaitDagSessionRecord {
                session_id: sid.clone(),
                owner_scope: scope.to_string(),
                state,
                handoff: existing.handoff.clone(),
                pending_approval: existing.pending_approval.clone(),
                last_approval_decision: existing.last_approval_decision.clone(),
                ledger: existing.ledger.clone(),
                updated_at_epoch_s: now_epoch_s,
            };
            let snapshot = Self::snapshot_from(&updated, None)?;
            self.sessions.insert(sid, updated);
            return Ok(WaitDagRestoreReport {
                snapshot,
                transitions_applied,
                idempotent_noop: false,
                active_timer_count,
                woken_timer_count,
            });
        }

        if self.sessions.len() >= MAX_STORED_SESSIONS {
            return Err(WaitDagLiveError::StoreLimitExceeded);
        }
        let transitions_applied = count_state_transitions(None, &state);
        let rec = WaitDagSessionRecord {
            session_id: sid.clone(),
            owner_scope: scope.to_string(),
            state,
            handoff: None,
            pending_approval: None,
            last_approval_decision: None,
            ledger: DualLedgerBadgeState::default(),
            updated_at_epoch_s: now_epoch_s,
        };
        let snapshot = Self::snapshot_from(&rec, None)?;
        self.sessions.insert(sid, rec);
        Ok(WaitDagRestoreReport {
            snapshot,
            transitions_applied,
            idempotent_noop: false,
            active_timer_count,
            woken_timer_count,
        })
    }

    /// Validates and imports a `nexus.wait_state.v1` JSON document into `owner_scope`.
    ///
    /// Delegates to [`Self::restore_dag_json`] so imports enforce identical bounds and idempotency.
    pub fn import_dag_json(
        &mut self,
        owner_scope: &str,
        raw_json: &str,
        now_epoch_s: i64,
    ) -> Result<WaitDagSnapshotView, WaitDagLiveError> {
        self.restore_dag_json(owner_scope, raw_json, now_epoch_s).map(|report| report.snapshot)
    }

    /// Exports an owned session's validated `nexus.wait_state.v1` JSON string.
    pub fn export_dag_json(&self, owner_scope: &str, session_id: &str) -> Result<String, WaitDagLiveError> {
        let rec = self.owned_ref(owner_scope, session_id)?;
        wait_dag_handoff::validate_wait_dag(&rec.state).map_err(|_| WaitDagLiveError::InvalidPayload)?;
        let json = serde_json::to_string(&rec.state).map_err(|_| WaitDagLiveError::Io)?;
        if json.len() > MAX_EXPORT_JSON_BYTES {
            return Err(WaitDagLiveError::PayloadTooLarge);
        }
        Ok(json)
    }

    fn save_checkpoint_file_inner(
        &self,
        owner_scope: &str,
        session_id: &str,
        allowed_root: Option<&Path>,
        path: &Path,
    ) -> Result<(), WaitDagLiveError> {
        // Check ownership and schema bounds before touching the filesystem.
        let json = self.export_dag_json(owner_scope, session_id)?;
        let (canon_parent, file_name) = validate_checkpoint_path(allowed_root, path)?;
        let target = canon_parent.join(&file_name);
        // SECURITY: refuse replacing a symlink or non-regular file (CWE-59).
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(WaitDagLiveError::UnsafePath);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(WaitDagLiveError::Io),
        }
        // SECURITY: atomic create_new temp file + sync_all + rename (0600 on Unix, CWE-59, CWE-362).
        store::write_atomic(&target, json.as_bytes()).map_err(|_| WaitDagLiveError::Io)
    }

    /// Atomically saves an owned session's `nexus.wait_state.v1` checkpoint to an OS-picked path.
    ///
    /// Caller MUST obtain `path` from a trusted native dialog or server-side configuration, never
    /// from untrusted webview input (`CWE-22`, `CWE-73`). Refuses symlinks (`CWE-59`) and caps at 64 KiB.
    pub fn save_checkpoint_file(
        &self,
        owner_scope: &str,
        session_id: &str,
        path: &Path,
    ) -> Result<(), WaitDagLiveError> {
        self.save_checkpoint_file_inner(owner_scope, session_id, None, path)
    }

    /// Atomically saves an owned session's `nexus.wait_state.v1` checkpoint confined inside `allowed_root`.
    pub fn save_checkpoint_file_in_dir(
        &self,
        owner_scope: &str,
        session_id: &str,
        allowed_root: &Path,
        path: &Path,
    ) -> Result<(), WaitDagLiveError> {
        self.save_checkpoint_file_inner(owner_scope, session_id, Some(allowed_root), path)
    }

    fn restore_checkpoint_file_inner(
        &mut self,
        owner_scope: &str,
        allowed_root: Option<&Path>,
        path: &Path,
        now_epoch_s: i64,
    ) -> Result<WaitDagRestoreReport, WaitDagLiveError> {
        let scope = validate_owner_scope(owner_scope)?;
        let (canon_parent, file_name) = validate_checkpoint_path(allowed_root, path)?;
        // SECURITY: handle-based cap-std open refuses symlinks without TOCTOU races (CWE-59, CWE-367).
        let dir =
            Dir::open_ambient_dir(&canon_parent, ambient_authority()).map_err(|_| WaitDagLiveError::UnsafePath)?;
        let meta = match dir.symlink_metadata(&file_name) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(WaitDagLiveError::NotFound),
            Err(_) => return Err(WaitDagLiveError::Io),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(WaitDagLiveError::UnsafePath);
        }
        // SECURITY: enforce bounded checkpoint file size before allocating (CWE-400).
        if meta.len() > MAX_EXPORT_JSON_BYTES as u64 {
            return Err(WaitDagLiveError::PayloadTooLarge);
        }
        let file = dir.open(&file_name).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                WaitDagLiveError::NotFound
            } else {
                WaitDagLiveError::UnsafePath
            }
        })?;
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take((MAX_EXPORT_JSON_BYTES as u64) + 1).read_to_end(&mut bytes).map_err(|_| WaitDagLiveError::Io)?;
        if bytes.len() > MAX_EXPORT_JSON_BYTES {
            return Err(WaitDagLiveError::PayloadTooLarge);
        }
        let raw_json = String::from_utf8(bytes).map_err(|_| WaitDagLiveError::InvalidPayload)?;
        self.restore_dag_json(scope, &raw_json, now_epoch_s)
    }

    /// Reads and idempotently restores a `nexus.wait_state.v1` checkpoint from an OS-picked path.
    ///
    /// Caller MUST obtain `path` from a trusted native dialog or server-side configuration, never
    /// from untrusted webview input (`CWE-22`, `CWE-73`). Refuses symlinks (`CWE-59`) and files > 64 KiB.
    pub fn restore_checkpoint_file(
        &mut self,
        owner_scope: &str,
        path: &Path,
        now_epoch_s: i64,
    ) -> Result<WaitDagRestoreReport, WaitDagLiveError> {
        self.restore_checkpoint_file_inner(owner_scope, None, path, now_epoch_s)
    }

    /// Reads and idempotently restores a `nexus.wait_state.v1` checkpoint confined inside `allowed_root`.
    pub fn restore_checkpoint_file_in_dir(
        &mut self,
        owner_scope: &str,
        allowed_root: &Path,
        path: &Path,
        now_epoch_s: i64,
    ) -> Result<WaitDagRestoreReport, WaitDagLiveError> {
        self.restore_checkpoint_file_inner(owner_scope, Some(allowed_root), path, now_epoch_s)
    }

    /// Attaches a validated `verification-handoff.json` manifest to an owned session.
    pub fn attach_handoff_json(
        &mut self,
        owner_scope: &str,
        session_id: &str,
        raw_json: &str,
        require_native: bool,
    ) -> Result<WaitDagSnapshotView, WaitDagLiveError> {
        let handoff = wait_dag_handoff::validate_verification_handoff_json(raw_json, require_native)
            .map_err(|_| WaitDagLiveError::InvalidPayload)?;
        let rec = self.owned_mut(owner_scope, session_id)?;
        rec.handoff = Some(handoff);
        Self::snapshot_from(rec, None)
    }

    /// Attaches a validated `NTI-69` raw-action-first approval card to an owned session.
    ///
    /// SECURITY: `input.now_epoch_s` becomes the card's issue time. A command that builds `input` must set it
    /// from its own clock, never from the card's sender (`CWE-613`).
    pub fn attach_approval_card(
        &mut self,
        owner_scope: &str,
        session_id: &str,
        input: &ApprovalCardInput,
    ) -> Result<WaitDagSnapshotView, WaitDagLiveError> {
        let card = wait_dag_handoff::bind_nti69_approval_card(input).map_err(|e| match e {
            ApprovalCardError::ApprovalExpired => WaitDagLiveError::ApprovalExpired,
            _ => WaitDagLiveError::InvalidPayload,
        })?;
        let rec = self.owned_mut(owner_scope, session_id)?;
        rec.pending_approval = Some(StoredApprovalCard::from_card(&card, input.now_epoch_s));
        rec.last_approval_decision = None;
        Self::snapshot_from(rec, None)
    }

    /// Applies an early wake event to active timers matching `event` in an owned session.
    pub fn wake_event(
        &mut self,
        owner_scope: &str,
        session_id: &str,
        event: &str,
        now_epoch_s: i64,
    ) -> Result<WaitDagSnapshotView, WaitDagLiveError> {
        let ev = validate_wake_event(event)?.to_string();
        let rec = self.owned_mut(owner_scope, session_id)?;
        wait_dag_handoff::apply_wake_event(&mut rec.state, &ev);
        rec.updated_at_epoch_s = now_epoch_s;
        Self::snapshot_from(rec, None)
    }

    /// True while one more used nonce of `size` stored bytes fits both the count and the byte limit.
    fn ledger_has_room(&self, size: usize) -> bool {
        self.consumed_nonces.len() < MAX_CONSUMED_NONCES
            && self.consumed_nonces.keys().map(ledger_entry_bytes).sum::<usize>() + size <= MAX_CONSUMED_NONCE_BYTES
    }

    /// Records an `NTI-69` approval or rejection decision without executing any command (`CWE-78`).
    ///
    /// Enforces a `900 s` maximum approval card lifetime (`CWE-613`), expiry on approve, constant-time
    /// digest comparison (`CWE-208`), and a bounded scope-isolated single-use nonce replay ledger
    /// (`MAX_CONSUMED_NONCES = 4_096`, `CWE-294`, `CWE-400`).
    pub fn decide_approval(
        &mut self,
        owner_scope: &str,
        session_id: &str,
        nonce: &str,
        action_sha256: &str,
        decision: &str,
        now_epoch_s: i64,
    ) -> Result<WaitDagSnapshotView, WaitDagLiveError> {
        let outcome = match decision {
            "approve" => "approved",
            "reject" => "rejected",
            _ => return Err(WaitDagLiveError::InvalidApprovalDecision),
        };
        let actual_digest = decode_sha256_hex(action_sha256).ok_or(WaitDagLiveError::ApprovalMismatch)?;
        let scope = validate_owner_scope(owner_scope)?.to_string();
        let sid = validate_session_id(session_id)?.to_string();
        {
            let rec = match self.sessions.get(&sid) {
                Some(rec) if rec.owner_scope == scope => rec,
                // SECURITY: uniform NotFound prevents cross-tenant/session existence leaks (CWE-639).
                _ => return Err(WaitDagLiveError::NotFound),
            };
            let Some(card) = &rec.pending_approval else {
                return Err(WaitDagLiveError::ApprovalNotPending);
            };
            let expected_digest = decode_sha256_hex(&card.action_sha256).ok_or(WaitDagLiveError::ApprovalMismatch)?;
            if card.nonce != nonce || !ct_eq_32(&actual_digest, &expected_digest) {
                return Err(WaitDagLiveError::ApprovalMismatch);
            }
            if nonce.len() > MAX_APPROVAL_NONCE_BYTES {
                return Err(WaitDagLiveError::InvalidPayload);
            }
            // SECURITY: check replay ledger before consuming or pruning so re-attaching a used card
            // is refused even when the ledger is full (CWE-294).
            let nonce_key = (scope, nonce.to_string());
            if self.consumed_nonces.contains_key(&nonce_key) {
                return Err(WaitDagLiveError::ApprovalReplayed);
            }
            // SECURITY: enforce <= 900 s max lifetime (from issued_at when known, and remaining TTL)
            // plus expiry on approve fail-closed (CWE-613).
            validate_approval_lifetime(card, outcome == "approved", now_epoch_s)?;
            // Prune strictly expired entries only when the list is full, by count or by bytes, so used
            // nonces stay blocked as long as space permits. Unexpired ones are never dropped: a full list
            // refuses (CWE-294, CWE-400).
            let size = ledger_entry_bytes(&nonce_key);
            if !self.ledger_has_room(size) {
                self.consumed_nonces.retain(|_, exp| *exp > now_epoch_s);
            }
            if !self.ledger_has_room(size) {
                return Err(WaitDagLiveError::ApprovalNonceCacheFull);
            }
            self.consumed_nonces.insert(nonce_key, card.expires_at_epoch_s);
        }
        let rec = self.sessions.get_mut(&sid).ok_or(WaitDagLiveError::NotFound)?;
        rec.pending_approval = None;
        rec.last_approval_decision = Some(outcome.to_string());
        rec.updated_at_epoch_s = now_epoch_s;
        Self::snapshot_from(rec, None)
    }

    /// Deletes an owned session, or returns uniform `NotFound`.
    pub fn delete_session(&mut self, owner_scope: &str, session_id: &str) -> Result<String, WaitDagLiveError> {
        let scope = validate_owner_scope(owner_scope)?;
        let sid = validate_session_id(session_id)?;
        match self.sessions.get(sid) {
            Some(rec) if rec.owner_scope == scope => {
                self.sessions.remove(sid);
                Ok(sid.to_string())
            }
            _ => Err(WaitDagLiveError::NotFound),
        }
    }

    /// Unified command dispatcher covering list, snapshot, import, export, wake, select,
    /// approval decision, and delete operations with uniform scope isolation.
    pub fn dispatch(
        &mut self,
        owner_scope: &str,
        cmd: WaitDagCommand,
        repo_health: Option<RepoHealthSummary>,
        now_epoch_s: i64,
    ) -> Result<WaitDagCommandResponse, WaitDagLiveError> {
        match cmd {
            WaitDagCommand::ListSessions => {
                Ok(WaitDagCommandResponse::Sessions { sessions: self.list_for_scope(owner_scope)? })
            }
            WaitDagCommand::GetSnapshot { session_id } => Ok(WaitDagCommandResponse::Snapshot {
                snapshot: Box::new(self.get_snapshot(owner_scope, &session_id, repo_health)?),
            }),
            WaitDagCommand::ImportDagJson { raw_json } => Ok(WaitDagCommandResponse::Snapshot {
                snapshot: Box::new(self.import_dag_json(owner_scope, &raw_json, now_epoch_s)?),
            }),
            WaitDagCommand::ExportDagJson { session_id } => {
                let raw_json = self.export_dag_json(owner_scope, &session_id)?;
                Ok(WaitDagCommandResponse::ExportedJson { session_id, raw_json })
            }
            WaitDagCommand::WakeEvent { session_id, event } => Ok(WaitDagCommandResponse::Snapshot {
                snapshot: Box::new(self.wake_event(owner_scope, &session_id, &event, now_epoch_s)?),
            }),
            WaitDagCommand::SelectNext { session_id } => Ok(WaitDagCommandResponse::Snapshot {
                snapshot: Box::new(self.get_snapshot(owner_scope, &session_id, repo_health)?),
            }),
            WaitDagCommand::DecideApproval {
                session_id,
                nonce,
                action_sha256,
                decision,
                now_epoch_s: decision_now,
            } => Ok(WaitDagCommandResponse::Snapshot {
                snapshot: Box::new(self.decide_approval(
                    owner_scope,
                    &session_id,
                    &nonce,
                    &action_sha256,
                    &decision,
                    decision_now,
                )?),
            }),
            WaitDagCommand::DeleteSession { session_id } => {
                let deleted = self.delete_session(owner_scope, &session_id)?;
                Ok(WaitDagCommandResponse::Deleted { session_id: deleted })
            }
        }
    }
}

/// Scans an open workspace read-only (`0` writes, `CWE-59`, `CWE-22`, `CWE-400`).
pub fn scan_workspace_health_readonly(ws: &Workspace) -> Result<RepoHealthSummary, WaitDagLiveError> {
    repo_wizard_and_ledger::summarize_repo_readonly(ws.root(), None, DEFAULT_MAX_SCAN_ENTRIES)
        .map_err(|_| WaitDagLiveError::Io)
}

/// Reads and validates `<workspace>/verification-handoff.json` if present (read-only, fail-closed).
#[must_use]
pub fn load_workspace_handoff_readonly(ws: &Workspace) -> Option<RepoWizardSummary> {
    let file = ws.read_text(HANDOFF_FILENAME).ok()?;
    if file.text.len() > MAX_HANDOFF_JSON_BYTES {
        return None;
    }
    let handoff = wait_dag_handoff::validate_verification_handoff_json(&file.text, false).ok()?;
    wait_dag_handoff::build_repo_wizard_summary(&handoff, None).ok()
}

/// Fetches a `nexus.wait_state.v1` export from a local loopback NEXUS Runtime (`GET /v1/agent/waits/dag/export`).
///
/// Security: strictly enforces `http://127.0.0.1:<port>` (`CWE-918`), validates `session_id`,
/// disables redirects/proxies, caps body at `64 KiB` (`CWE-400`), and maps HTTP `404` to
/// uniform `WaitDagLiveError::NotFound`.
pub fn fetch_runtime_wait_dag_export(base_url: &str, session_id: &str) -> Result<String, WaitDagLiveError> {
    if !nexus::is_engine_url(base_url) {
        return Err(WaitDagLiveError::LoopbackOnly);
    }
    let sid = validate_session_id(session_id)?;
    let url = format!("{base_url}/v1/agent/waits/dag/export?session_id={sid}");
    let agent = nexus::probe_agent();
    let resp = agent.get(&url).call().map_err(|_| WaitDagLiveError::RuntimeUnavailable)?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Err(WaitDagLiveError::NotFound);
    }
    if !(200..300).contains(&status) {
        return Err(WaitDagLiveError::RuntimeUnavailable);
    }
    let mut bytes = Vec::new();
    resp.into_body()
        .into_reader()
        .take((MAX_EXPORT_JSON_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| WaitDagLiveError::RuntimeUnavailable)?;
    if bytes.len() > MAX_EXPORT_JSON_BYTES {
        return Err(WaitDagLiveError::PayloadTooLarge);
    }
    String::from_utf8(bytes).map_err(|_| WaitDagLiveError::InvalidPayload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait_dag_handoff::{compute_action_sha256, WAIT_STATE_SCHEMA};
    use std::fs;
    use std::io::Write;
    use std::net::TcpListener;
    use std::path::PathBuf;

    fn sample_wait_json(session_id: &str) -> String {
        let state = WaitDagState {
            schema: WAIT_STATE_SCHEMA.to_string(),
            session_id: session_id.to_string(),
            timers: vec![WaitTimer {
                timer_id: "t-ci-build".to_string(),
                duration_secs: 300,
                remaining_secs: 180,
                wake_on: vec!["ci_build_done".to_string()],
                active: true,
            }],
            subtasks: vec![
                WaitSubtask {
                    subtask_id: "sub-blocked-merge".to_string(),
                    kind: "p2p_map_merge".to_string(),
                    depends_on: vec![],
                    blocked_by_timers: vec!["t-ci-build".to_string()],
                    priority: 100,
                    interrupts_foreground: false,
                    completed: false,
                },
                WaitSubtask {
                    subtask_id: "sub-fg-noisy".to_string(),
                    kind: "dag_route".to_string(),
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 99,
                    interrupts_foreground: true,
                    completed: false,
                },
                WaitSubtask {
                    subtask_id: "sub-ready-docs".to_string(),
                    kind: "dag_route".to_string(),
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 50,
                    interrupts_foreground: false,
                    completed: false,
                },
            ],
        };
        serde_json::to_string(&state).unwrap()
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("p2p-ide-wait-dag-live-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn serve_once(status_line: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }

    #[test]
    fn validates_ids_scopes_and_wake_events() {
        assert!(validate_session_id("sess-alpha_01.v2").is_ok());
        for bad in ["", "../etc", "a/b", "a\\b", "a b", "a;b", "a\nb"] {
            assert_eq!(validate_session_id(bad), Err(WaitDagLiveError::InvalidSessionId), "{bad}");
        }
        assert_eq!(validate_session_id(&"a".repeat(MAX_SESSION_ID_LEN + 1)), Err(WaitDagLiveError::InvalidSessionId));

        assert!(validate_owner_scope("ws:a1b2c3d4").is_ok());
        for bad in ["", "../other", "a/b", "a b"] {
            assert_eq!(validate_owner_scope(bad), Err(WaitDagLiveError::InvalidOwnerScope), "{bad}");
        }

        assert!(validate_wake_event("ci_build_done").is_ok());
        for bad in ["", "a/b", "a b", "ev;drop"] {
            assert_eq!(validate_wake_event(bad), Err(WaitDagLiveError::InvalidWakeEvent), "{bad}");
        }
    }

    #[test]
    fn command_dispatch_enforces_scope_isolation_and_uniform_not_found() {
        let mut store = WaitDagSessionStore::in_memory();
        let raw = sample_wait_json("sess-alpha-01");

        let imported = store
            .dispatch("tenant-a", WaitDagCommand::ImportDagJson { raw_json: raw.clone() }, None, 1_800_000_000)
            .unwrap();
        let WaitDagCommandResponse::Snapshot { snapshot } = imported else {
            panic!("expected snapshot");
        };
        assert_eq!(snapshot.session_id, "sess-alpha-01");
        assert_eq!(snapshot.active_timers, 1);
        assert_eq!(snapshot.selection.selected_subtask_id.as_deref(), Some("sub-ready-docs"));
        assert_eq!(snapshot.selection.skipped_interrupting, 1);
        assert_eq!(snapshot.ledger.mode, LedgerMode::FreeLocal);
        assert_eq!(snapshot.ledger.wallet_count, 0);

        // Tenant B cannot list, read, wake, select, export, overwrite, or delete Tenant A's session.
        let WaitDagCommandResponse::Sessions { sessions } =
            store.dispatch("tenant-b", WaitDagCommand::ListSessions, None, 1_800_000_001).unwrap()
        else {
            panic!("expected sessions");
        };
        assert!(sessions.is_empty());

        let missing_err = store
            .dispatch(
                "tenant-b",
                WaitDagCommand::GetSnapshot { session_id: "does-not-exist".to_string() },
                None,
                1_800_000_001,
            )
            .unwrap_err();
        let cross_tenant_err = store
            .dispatch(
                "tenant-b",
                WaitDagCommand::GetSnapshot { session_id: "sess-alpha-01".to_string() },
                None,
                1_800_000_001,
            )
            .unwrap_err();
        assert_eq!(missing_err, WaitDagLiveError::NotFound);
        assert_eq!(cross_tenant_err, missing_err);
        assert_eq!(cross_tenant_err.message(), "Not found");

        for cmd in [
            WaitDagCommand::ExportDagJson { session_id: "sess-alpha-01".to_string() },
            WaitDagCommand::WakeEvent { session_id: "sess-alpha-01".to_string(), event: "ci_build_done".to_string() },
            WaitDagCommand::SelectNext { session_id: "sess-alpha-01".to_string() },
            WaitDagCommand::DeleteSession { session_id: "sess-alpha-01".to_string() },
            WaitDagCommand::ImportDagJson { raw_json: sample_wait_json("sess-alpha-01") },
            WaitDagCommand::DecideApproval {
                session_id: "sess-alpha-01".to_string(),
                nonce: "n-1".to_string(),
                action_sha256: "0".repeat(64),
                decision: "approve".to_string(),
                now_epoch_s: 1_800_000_001,
            },
        ] {
            let err = store.dispatch("tenant-b", cmd, None, 1_800_000_001).unwrap_err();
            assert_eq!(err, WaitDagLiveError::NotFound);
            assert_eq!(err.message(), "Not found");
        }

        // Tenant A wakes the timer and sees the unblocked non-interrupting subtask.
        let WaitDagCommandResponse::Snapshot { snapshot: woken } = store
            .dispatch(
                "tenant-a",
                WaitDagCommand::WakeEvent {
                    session_id: "sess-alpha-01".to_string(),
                    event: "ci_build_done".to_string(),
                },
                None,
                1_800_000_002,
            )
            .unwrap()
        else {
            panic!("expected snapshot");
        };
        assert_eq!(woken.active_timers, 0);
        assert_eq!(woken.selection.selected_subtask_id.as_deref(), Some("sub-blocked-merge"));

        let WaitDagCommandResponse::ExportedJson { raw_json, .. } = store
            .dispatch(
                "tenant-a",
                WaitDagCommand::ExportDagJson { session_id: "sess-alpha-01".to_string() },
                None,
                1_800_000_003,
            )
            .unwrap()
        else {
            panic!("expected exported json");
        };
        let exported: WaitDagState = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(exported.schema, WAIT_STATE_SCHEMA);
        assert_eq!(exported.session_id, "sess-alpha-01");
    }

    /// SECURITY: a used approval card must stay used (CWE-294). An imported or restored session carries only timers
    /// and subtasks, so no import path can put a decided card back.
    #[test]
    fn importing_a_saved_session_never_brings_a_used_approval_card_back() {
        let digest = compute_action_sha256("rm -rf ./tmp-build");
        let card = ApprovalCardInput {
            raw_action: "rm -rf ./tmp-build".to_string(),
            model_summary: "Removes temporary build output.".to_string(),
            raw_action_first: true,
            action_sha256: digest.clone(),
            expected_action_sha256: Some(digest.clone()),
            nonce: "n-used".to_string(),
            expires_at_epoch_s: 500,
            now_epoch_s: 100,
        };
        let mut store = WaitDagSessionStore::in_memory();
        store.import_dag_json("tenant-a", &sample_wait_json("sess-re-01"), 100).unwrap();
        store.attach_approval_card("tenant-a", "sess-re-01", &card).unwrap();
        // Saved while the card was still pending, then the card is used.
        let saved_while_pending = store.export_dag_json("tenant-a", "sess-re-01").unwrap();
        assert!(!saved_while_pending.contains("n-used"), "a saved session holds no card");
        store.decide_approval("tenant-a", "sess-re-01", "n-used", &digest, "approve", 200).unwrap();

        let mut changed: WaitDagState = serde_json::from_str(&saved_while_pending).unwrap();
        changed.timers[0].remaining_secs = 1;
        let changed = serde_json::to_string(&changed).unwrap();
        let replay = |store: &mut WaitDagSessionStore| {
            assert_eq!(
                store.decide_approval("tenant-a", "sess-re-01", "n-used", &digest, "approve", 201),
                Err(WaitDagLiveError::ApprovalNotPending)
            );
        };
        // Same file again, a changed file, and an import after the session was deleted.
        for json in [&saved_while_pending, &changed] {
            store.import_dag_json("tenant-a", json, 201).unwrap();
            replay(&mut store);
        }
        store.delete_session("tenant-a", "sess-re-01").unwrap();
        store.import_dag_json("tenant-a", &saved_while_pending, 201).unwrap();
        replay(&mut store);
    }

    #[test]
    fn nti69_approval_decision_and_session_cap_and_payload_limits() {
        let mut store = WaitDagSessionStore::in_memory();
        store.import_dag_json("tenant-a", &sample_wait_json("sess-ap-01"), 100).unwrap();

        let digest = compute_action_sha256("rm -rf ./tmp-build");
        store
            .attach_approval_card(
                "tenant-a",
                "sess-ap-01",
                &ApprovalCardInput {
                    raw_action: "rm -rf ./tmp-build".to_string(),
                    model_summary: "Removes temporary build output.".to_string(),
                    raw_action_first: true,
                    action_sha256: digest.clone(),
                    expected_action_sha256: Some(digest.clone()),
                    nonce: "n-1".to_string(),
                    expires_at_epoch_s: 500,
                    now_epoch_s: 100,
                },
            )
            .unwrap();

        assert_eq!(
            store.decide_approval("tenant-a", "sess-ap-01", "n-1", &digest, "maybe", 200),
            Err(WaitDagLiveError::InvalidApprovalDecision)
        );
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ap-01", "n-wrong", &digest, "approve", 200),
            Err(WaitDagLiveError::ApprovalMismatch)
        );
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ap-01", "n-1", &"1".repeat(64), "approve", 200),
            Err(WaitDagLiveError::ApprovalMismatch)
        );
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ap-01", "n-1", &digest, "approve", 500),
            Err(WaitDagLiveError::ApprovalExpired)
        );

        let approved = store.decide_approval("tenant-a", "sess-ap-01", "n-1", &digest, "approve", 200).unwrap();
        assert!(approved.approval_card.is_none());
        assert_eq!(approved.last_approval_decision.as_deref(), Some("approved"));

        // Payload limits and invalid schema/timers are refused.
        let huge = " ".repeat(MAX_EXPORT_JSON_BYTES + 1);
        assert_eq!(store.import_dag_json("tenant-a", &huge, 200), Err(WaitDagLiveError::PayloadTooLarge));
        assert_eq!(
            store.import_dag_json("tenant-a", r#"{"schema":"wrong","session_id":"s","timers":[],"subtasks":[]}"#, 200),
            Err(WaitDagLiveError::InvalidPayload)
        );

        // Enforce 64-session cap.
        for i in 1..MAX_STORED_SESSIONS {
            let sid = format!("sess-cap-{i:02}");
            store.import_dag_json("tenant-a", &sample_wait_json(&sid), 200).unwrap();
        }
        assert_eq!(
            store.import_dag_json("tenant-a", &sample_wait_json("sess-cap-overflow"), 200),
            Err(WaitDagLiveError::StoreLimitExceeded)
        );
    }

    #[test]
    fn persists_atomically_and_reads_workspace_readonly() {
        let dir = scratch_dir("persist");
        let mut store = WaitDagSessionStore::in_memory();
        store.import_dag_json("tenant-a", &sample_wait_json("sess-disk-01"), 123).unwrap();
        store.save(&dir).unwrap();

        let reloaded = WaitDagSessionStore::load(&dir).unwrap();
        assert_eq!(reloaded.list_for_scope("tenant-a").unwrap().len(), 1);
        assert!(reloaded.list_for_scope("tenant-b").unwrap().is_empty());

        // Read-only workspace health scan and handoff verification.
        let ws_dir = dir.join("repo");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::write(ws_dir.join("README.md"), "# Demo\n").unwrap();
        fs::write(
            ws_dir.join(HANDOFF_FILENAME),
            r#"{"schema":"nexus.blood.verification_handoff.v1","run_id":"r1","repo_name":"demo","status":"sandbox_verified_only","claimed_native":false,"passed_checks":["unit"]}"#,
        )
        .unwrap();
        let ws = Workspace::open(&ws_dir).unwrap();
        let health = scan_workspace_health_readonly(&ws).unwrap();
        assert!(!health.mutates_workspace);
        assert_eq!(health.files_written, 0);
        let summary = load_workspace_handoff_readonly(&ws).unwrap();
        assert_eq!(summary.verification_badge, "sandbox_verified_only");
        assert!(!summary.native_ready);
        assert_eq!(summary.mutation_count, 0);

        // Spoofed native promotion in handoff file is refused cleanly.
        fs::write(
            ws_dir.join(HANDOFF_FILENAME),
            r#"{"schema":"nexus.blood.verification_handoff.v1","run_id":"r2","repo_name":"demo","status":"sandbox_verified_only","claimed_native":true}"#,
        )
        .unwrap();
        assert!(load_workspace_handoff_readonly(&ws).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_loopback_fetch_checks_url_and_maps_404_uniformly() {
        assert_eq!(
            fetch_runtime_wait_dag_export("https://evil.example", "sess-1"),
            Err(WaitDagLiveError::LoopbackOnly)
        );
        assert_eq!(
            fetch_runtime_wait_dag_export("http://127.0.0.1:11436", "../escape"),
            Err(WaitDagLiveError::InvalidSessionId)
        );

        let body = sample_wait_json("sess-live-01");
        let url_ok = serve_once("200 OK", &body);
        let got = fetch_runtime_wait_dag_export(&url_ok, "sess-live-01").unwrap();
        let mut store = WaitDagSessionStore::in_memory();
        let snap = store.import_dag_json("ws-a", &got, 500).unwrap();
        assert_eq!(snap.session_id, "sess-live-01");

        let url_404 = serve_once("404 Not Found", r#"{"error":"other tenant"}"#);
        let err = fetch_runtime_wait_dag_export(&url_404, "sess-live-01").unwrap_err();
        assert_eq!(err, WaitDagLiveError::NotFound);
        assert_eq!(err.message(), "Not found");

        let big = format!("\"{}\"", "x".repeat(MAX_EXPORT_JSON_BYTES + 16));
        let url_big = serve_once("200 OK", &big);
        assert_eq!(fetch_runtime_wait_dag_export(&url_big, "sess-live-01"), Err(WaitDagLiveError::PayloadTooLarge));
    }

    fn canonical_parallel_wait_json() -> String {
        // Canonical golden vector matching docs/standards/fixtures/cross-language-contracts-v1.json.
        serde_json::to_string(&WaitDagState {
            schema: WAIT_STATE_SCHEMA.to_string(),
            session_id: "sess-alpha-01".to_string(),
            timers: vec![
                WaitTimer {
                    timer_id: "t-ci-build".to_string(),
                    duration_secs: 300,
                    remaining_secs: 180,
                    wake_on: vec!["ci_build_done".to_string()],
                    active: true,
                },
                WaitTimer {
                    timer_id: "t-mcp-scrape".to_string(),
                    duration_secs: 900,
                    remaining_secs: 840,
                    wake_on: vec!["scrape_ready".to_string(), "user_abort".to_string()],
                    active: true,
                },
            ],
            subtasks: vec![
                WaitSubtask {
                    subtask_id: "sub-blocked-merge".to_string(),
                    kind: "p2p_map_merge".to_string(),
                    depends_on: vec![],
                    blocked_by_timers: vec!["t-ci-build".to_string()],
                    priority: 100,
                    interrupts_foreground: false,
                    completed: false,
                },
                WaitSubtask {
                    subtask_id: "sub-fg-noisy".to_string(),
                    kind: "dag_route".to_string(),
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 99,
                    interrupts_foreground: true,
                    completed: false,
                },
                WaitSubtask {
                    subtask_id: "sub-ready-docs".to_string(),
                    kind: "dag_route".to_string(),
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 50,
                    interrupts_foreground: false,
                    completed: false,
                },
            ],
        })
        .unwrap()
    }

    fn try_create_file_symlink(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).unwrap();
            true
        }
        #[cfg(windows)]
        {
            match std::os::windows::fs::symlink_file(target, link) {
                Ok(()) => true,
                Err(e) if e.raw_os_error() == Some(1314) => false,
                Err(e) => panic!("unexpected symlink_file error: {e}"),
            }
        }
    }

    #[test]
    fn checkpoint_roundtrip_restart_survival_and_idempotency() {
        let dir = scratch_dir("ckpt-roundtrip");
        let ckpt = dir.join("wait-state.v1.json");

        // Start from canonical parallel WaitDAG vector: sibling dispatch skips interrupting subtask.
        let mut store1 = WaitDagSessionStore::in_memory();
        let initial = store1.restore_dag_json("tenant-a", &canonical_parallel_wait_json(), 1_800_000_000).unwrap();
        assert!(!initial.idempotent_noop);
        assert_eq!(initial.transitions_applied, 5);
        assert_eq!(initial.active_timer_count, 2);
        assert_eq!(initial.woken_timer_count, 0);
        assert_eq!(initial.snapshot.selection.selected_subtask_id.as_deref(), Some("sub-ready-docs"));
        assert_eq!(initial.snapshot.selection.skipped_interrupting, 1);

        // Early wake cancels only t-ci-build; t-mcp-scrape stays active and sub-blocked-merge unblocks.
        let woken = store1.wake_event("tenant-a", "sess-alpha-01", "ci_build_done", 1_800_000_010).unwrap();
        assert_eq!(woken.active_timers, 1);
        assert_eq!(woken.selection.selected_subtask_id.as_deref(), Some("sub-blocked-merge"));

        // Save atomically inside allowed root and verify no leftover temp files.
        store1.save_checkpoint_file_in_dir("tenant-a", "sess-alpha-01", &dir, &ckpt).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        // Cross-tenant save attempt fails closed with uniform NotFound.
        let forbidden = dir.join("stolen.json");
        assert_eq!(
            store1.save_checkpoint_file_in_dir("tenant-b", "sess-alpha-01", &dir, &forbidden),
            Err(WaitDagLiveError::NotFound)
        );
        assert!(!forbidden.exists());

        // Restore into a completely fresh store instance ("restart survival").
        let mut store2 = WaitDagSessionStore::in_memory();
        let restored = store2.restore_checkpoint_file_in_dir("tenant-a", &dir, &ckpt, 1_800_000_020).unwrap();
        assert!(!restored.idempotent_noop);
        assert_eq!(restored.active_timer_count, 1);
        assert_eq!(restored.woken_timer_count, 1);
        assert_eq!(restored.snapshot.selection.selected_subtask_id.as_deref(), Some("sub-blocked-merge"));
        assert_eq!(restored.snapshot.selection.skipped_interrupting, 1);
        assert_eq!(restored.snapshot.updated_at_epoch_s, 1_800_000_020);

        // Re-importing the exact same checkpoint is idempotent (0 duplicate transitions, timestamp unchanged).
        let replay = store2.restore_checkpoint_file_in_dir("tenant-a", &dir, &ckpt, 1_800_000_999).unwrap();
        assert!(replay.idempotent_noop);
        assert_eq!(replay.transitions_applied, 0);
        assert_eq!(replay.active_timer_count, 1);
        assert_eq!(replay.woken_timer_count, 1);
        assert_eq!(replay.snapshot.timers.len(), 2);
        assert_eq!(replay.snapshot.subtasks.len(), 3);
        assert_eq!(replay.snapshot.updated_at_epoch_s, 1_800_000_020);

        // Cross-tenant restore over an existing session fails closed with uniform NotFound.
        let denied = store2.restore_checkpoint_file_in_dir("tenant-b", &dir, &ckpt, 1_800_001_000).unwrap_err();
        assert_eq!(denied, WaitDagLiveError::NotFound);
        assert_eq!(denied.message(), "Not found");

        // Persist and reload sessions.json cleanly across store instances.
        store2.save(&dir).unwrap();
        let store3 = WaitDagSessionStore::load(&dir).unwrap();
        let snap3 = store3.get_snapshot("tenant-a", "sess-alpha-01", None).unwrap();
        assert_eq!(snap3.active_timers, 1);
        assert_eq!(snap3.selection.selected_subtask_id.as_deref(), Some("sub-blocked-merge"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_rejects_negative_vectors_traversal_oversize_and_symlinks() {
        let dir = scratch_dir("ckpt-neg");
        let outside = scratch_dir("ckpt-outside");
        let mut store = WaitDagSessionStore::in_memory();

        // Canonical negative vectors: 901s, 0s, 33 active timers, 129 subtasks, duplicate IDs.
        let over_900 = serde_json::to_string(&WaitDagState {
            schema: WAIT_STATE_SCHEMA.to_string(),
            session_id: "sess-901".to_string(),
            timers: vec![WaitTimer {
                timer_id: "t-too-long".to_string(),
                duration_secs: 901,
                remaining_secs: 901,
                wake_on: vec![],
                active: true,
            }],
            subtasks: vec![],
        })
        .unwrap();
        assert_eq!(store.restore_dag_json("tenant-a", &over_900, 100), Err(WaitDagLiveError::InvalidPayload));

        let zero_dur = serde_json::to_string(&WaitDagState {
            schema: WAIT_STATE_SCHEMA.to_string(),
            session_id: "sess-0".to_string(),
            timers: vec![WaitTimer {
                timer_id: "t-zero".to_string(),
                duration_secs: 0,
                remaining_secs: 0,
                wake_on: vec![],
                active: true,
            }],
            subtasks: vec![],
        })
        .unwrap();
        assert_eq!(store.restore_dag_json("tenant-a", &zero_dur, 100), Err(WaitDagLiveError::InvalidPayload));

        let timers_33 = serde_json::to_string(&WaitDagState {
            schema: WAIT_STATE_SCHEMA.to_string(),
            session_id: "sess-33".to_string(),
            timers: (0..33)
                .map(|i| WaitTimer {
                    timer_id: format!("t-{i}"),
                    duration_secs: 60,
                    remaining_secs: 60,
                    wake_on: vec![],
                    active: true,
                })
                .collect(),
            subtasks: vec![],
        })
        .unwrap();
        assert_eq!(store.restore_dag_json("tenant-a", &timers_33, 100), Err(WaitDagLiveError::InvalidPayload));

        let subtasks_129 = serde_json::to_string(&WaitDagState {
            schema: WAIT_STATE_SCHEMA.to_string(),
            session_id: "sess-129".to_string(),
            timers: vec![],
            subtasks: (0..129)
                .map(|i| WaitSubtask {
                    subtask_id: format!("s-{i}"),
                    kind: "dag_route".to_string(),
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 1,
                    interrupts_foreground: false,
                    completed: false,
                })
                .collect(),
        })
        .unwrap();
        assert_eq!(store.restore_dag_json("tenant-a", &subtasks_129, 100), Err(WaitDagLiveError::InvalidPayload));

        // Seed valid session for file-save negative checks.
        store.restore_dag_json("tenant-a", &canonical_parallel_wait_json(), 100).unwrap();

        // Relative path, parent-dir traversal, and out-of-root path are refused (CWE-22).
        assert_eq!(
            store.restore_checkpoint_file_in_dir("tenant-a", &dir, Path::new("relative.json"), 101),
            Err(WaitDagLiveError::UnsafePath)
        );
        let traversal = dir.join("..").join("escape.json");
        assert_eq!(
            store.restore_checkpoint_file_in_dir("tenant-a", &dir, &traversal, 101),
            Err(WaitDagLiveError::UnsafePath)
        );
        let outside_file = outside.join("outside.json");
        fs::write(&outside_file, canonical_parallel_wait_json()).unwrap();
        assert_eq!(
            store.restore_checkpoint_file_in_dir("tenant-a", &dir, &outside_file, 101),
            Err(WaitDagLiveError::UnsafePath)
        );

        // Oversized checkpoint file (> 64 KiB) is refused (CWE-400).
        let huge_file = dir.join("huge.json");
        fs::write(&huge_file, vec![b' '; MAX_EXPORT_JSON_BYTES + 1]).unwrap();
        assert_eq!(
            store.restore_checkpoint_file_in_dir("tenant-a", &dir, &huge_file, 101),
            Err(WaitDagLiveError::PayloadTooLarge)
        );

        // Symlink refusal on both restore and atomic save (CWE-59).
        let real_file = dir.join("real.json");
        fs::write(&real_file, canonical_parallel_wait_json()).unwrap();
        let link_file = dir.join("link.json");
        if try_create_file_symlink(&real_file, &link_file) {
            assert_eq!(
                store.restore_checkpoint_file_in_dir("tenant-a", &dir, &link_file, 101),
                Err(WaitDagLiveError::UnsafePath)
            );
            assert_eq!(
                store.save_checkpoint_file_in_dir("tenant-a", "sess-alpha-01", &dir, &link_file),
                Err(WaitDagLiveError::UnsafePath)
            );
        }

        // Duplicate session_id inside persisted sessions.json is refused on load.
        let store_subdir = dir.join(STORE_DIR);
        fs::create_dir_all(&store_subdir).unwrap();
        let valid_state: WaitDagState = serde_json::from_str(&canonical_parallel_wait_json()).unwrap();
        let rec = WaitDagSessionRecord {
            session_id: valid_state.session_id.clone(),
            owner_scope: "tenant-a".to_string(),
            state: valid_state,
            handoff: None,
            pending_approval: None,
            last_approval_decision: None,
            ledger: DualLedgerBadgeState::default(),
            updated_at_epoch_s: 100,
        };
        let dup_persisted = PersistedSessions { version: 1, sessions: vec![rec.clone(), rec], consumed_nonces: vec![] };
        fs::write(store_subdir.join(STORE_FILE), serde_json::to_vec(&dup_persisted).unwrap()).unwrap();
        assert_eq!(WaitDagSessionStore::load(&dir).unwrap_err(), WaitDagLiveError::InvalidPayload);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn decide_approval_enforces_900s_max_lifetime_and_legacy_missing_issued_at() {
        let digest = compute_action_sha256("echo hello");
        let make_card = |nonce: &str, issued_at: i64, expires_at: i64| ApprovalCardInput {
            raw_action: "echo hello".to_string(),
            model_summary: "Prints a greeting.".to_string(),
            raw_action_first: true,
            action_sha256: digest.clone(),
            expected_action_sha256: Some(digest.clone()),
            nonce: nonce.to_string(),
            expires_at_epoch_s: expires_at,
            now_epoch_s: issued_at,
        };

        let mut store = WaitDagSessionStore::in_memory();
        store.import_dag_json("tenant-a", &sample_wait_json("sess-ttl-01"), 100).unwrap();

        // 901 s lifetime is refused both immediately and later when remaining <= 900 s, for approve and reject.
        store.attach_approval_card("tenant-a", "sess-ttl-01", &make_card("n-901", 100, 1_001)).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ttl-01", "n-901", &digest, "approve", 100),
            Err(WaitDagLiveError::ApprovalLifetimeExceeded)
        );
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ttl-01", "n-901", &digest, "approve", 500),
            Err(WaitDagLiveError::ApprovalLifetimeExceeded)
        );
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ttl-01", "n-901", &digest, "reject", 500),
            Err(WaitDagLiveError::ApprovalLifetimeExceeded)
        );

        // 1095-day lifetime is refused fail-closed.
        store
            .attach_approval_card("tenant-a", "sess-ttl-01", &make_card("n-1095d", 100, 100 + 1_095 * 86_400))
            .unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ttl-01", "n-1095d", &digest, "approve", 100),
            Err(WaitDagLiveError::ApprovalLifetimeExceeded)
        );

        // Future issued_at (> now) is refused fail-closed.
        store.attach_approval_card("tenant-a", "sess-ttl-01", &make_card("n-future", 200, 500)).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ttl-01", "n-future", &digest, "approve", 100),
            Err(WaitDagLiveError::InvalidPayload)
        );

        // Exact 900 s boundary is accepted once; expired boundary (now == expires_at) is refused.
        store.attach_approval_card("tenant-a", "sess-ttl-01", &make_card("n-900", 100, 1_000)).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-ttl-01", "n-900", &digest, "approve", 1_000),
            Err(WaitDagLiveError::ApprovalExpired)
        );
        let ok = store.decide_approval("tenant-a", "sess-ttl-01", "n-900", &digest, "approve", 100).unwrap();
        assert!(ok.approval_card.is_none());
        assert_eq!(ok.last_approval_decision.as_deref(), Some("approved"));

        // Backward compatibility: legacy sessions.json without issued_at_epoch_s or consumed_nonces
        // loads cleanly and still enforces the 900 s remaining-lifetime cap inside decide_approval.
        let dir = scratch_dir("legacy-ttl");
        let store_subdir = dir.join(STORE_DIR);
        fs::create_dir_all(&store_subdir).unwrap();
        let valid_state: WaitDagState = serde_json::from_str(&sample_wait_json("sess-legacy-01")).unwrap();
        let legacy_json = serde_json::json!({
            "version": 1,
            "sessions": [{
                "session_id": "sess-legacy-01",
                "owner_scope": "tenant-a",
                "state": valid_state,
                "pending_approval": {
                    "schema": APPROVAL_NTI69_SCHEMA,
                    "raw_action_first": true,
                    "primary_display_raw_action": "echo hello",
                    "untrusted_model_summary_label": UNTRUSTED_MODEL_SUMMARY_LABEL,
                    "untrusted_model_summary": "Legacy pending card.",
                    "action_sha256": digest,
                    "nonce": "n-legacy-01",
                    "expires_at_epoch_s": 1_000
                }
            }]
        });
        fs::write(store_subdir.join(STORE_FILE), serde_json::to_vec(&legacy_json).unwrap()).unwrap();
        let mut legacy_store = WaitDagSessionStore::load(&dir).unwrap();
        assert_eq!(
            legacy_store.decide_approval("tenant-a", "sess-legacy-01", "n-legacy-01", &digest, "approve", 99),
            Err(WaitDagLiveError::ApprovalLifetimeExceeded)
        );
        assert_eq!(
            legacy_store.decide_approval("tenant-a", "sess-legacy-01", "n-legacy-01", &digest, "approve", 1_000),
            Err(WaitDagLiveError::ApprovalExpired)
        );
        let legacy_ok =
            legacy_store.decide_approval("tenant-a", "sess-legacy-01", "n-legacy-01", &digest, "approve", 100).unwrap();
        assert_eq!(legacy_ok.last_approval_decision.as_deref(), Some("approved"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decide_approval_refuses_reattached_same_card_nonce_and_persists_ledger() {
        let dir = scratch_dir("nonce-replay");
        let digest = compute_action_sha256("cargo check");
        let card = ApprovalCardInput {
            raw_action: "cargo check".to_string(),
            model_summary: "Runs cargo check.".to_string(),
            raw_action_first: true,
            action_sha256: digest.clone(),
            expected_action_sha256: Some(digest.clone()),
            nonce: "n-replay-01".to_string(),
            expires_at_epoch_s: 500,
            now_epoch_s: 100,
        };
        let mut store = WaitDagSessionStore::in_memory();
        store.import_dag_json("tenant-a", &sample_wait_json("sess-rep-01"), 100).unwrap();
        store.import_dag_json("tenant-a", &sample_wait_json("sess-rep-02"), 100).unwrap();
        store.import_dag_json("tenant-b", &sample_wait_json("sess-rep-03"), 100).unwrap();

        // First use succeeds through decide_approval.
        store.attach_approval_card("tenant-a", "sess-rep-01", &card).unwrap();
        let first = store.decide_approval("tenant-a", "sess-rep-01", "n-replay-01", &digest, "approve", 200).unwrap();
        assert_eq!(first.last_approval_decision.as_deref(), Some("approved"));

        // Exact same card attached a second time to the same session is refused for approve and reject.
        store.attach_approval_card("tenant-a", "sess-rep-01", &card).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-rep-01", "n-replay-01", &digest, "approve", 201),
            Err(WaitDagLiveError::ApprovalReplayed)
        );
        assert_eq!(
            store.decide_approval("tenant-a", "sess-rep-01", "n-replay-01", &digest, "reject", 201),
            Err(WaitDagLiveError::ApprovalReplayed)
        );
        // Dispatch command path enforces the same rule.
        assert_eq!(
            store.dispatch(
                "tenant-a",
                WaitDagCommand::DecideApproval {
                    session_id: "sess-rep-01".to_string(),
                    nonce: "n-replay-01".to_string(),
                    action_sha256: digest.clone(),
                    decision: "approve".to_string(),
                    now_epoch_s: 201,
                },
                None,
                201,
            ),
            Err(WaitDagLiveError::ApprovalReplayed)
        );

        // Same nonce attached to another session in the same scope is refused.
        store.attach_approval_card("tenant-a", "sess-rep-02", &card).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-rep-02", "n-replay-01", &digest, "approve", 202),
            Err(WaitDagLiveError::ApprovalReplayed)
        );

        // Re-attaching the used nonce with an extended window after expiry is still refused.
        let extended = ApprovalCardInput { now_epoch_s: 501, expires_at_epoch_s: 900, ..card.clone() };
        store.attach_approval_card("tenant-a", "sess-rep-02", &extended).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-rep-02", "n-replay-01", &digest, "approve", 501),
            Err(WaitDagLiveError::ApprovalReplayed)
        );

        // Rejected card nonces are also consumed and cannot be re-attached and approved.
        let rejected_card = ApprovalCardInput { nonce: "n-rejected-01".to_string(), ..card.clone() };
        store.attach_approval_card("tenant-a", "sess-rep-01", &rejected_card).unwrap();
        store.decide_approval("tenant-a", "sess-rep-01", "n-rejected-01", &digest, "reject", 203).unwrap();
        store.attach_approval_card("tenant-a", "sess-rep-01", &rejected_card).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-rep-01", "n-rejected-01", &digest, "approve", 204),
            Err(WaitDagLiveError::ApprovalReplayed)
        );

        // Ledger survives save/load and delete/re-import.
        store.save(&dir).unwrap();
        let mut reloaded = WaitDagSessionStore::load(&dir).unwrap();
        reloaded.delete_session("tenant-a", "sess-rep-01").unwrap();
        reloaded.import_dag_json("tenant-a", &sample_wait_json("sess-rep-01"), 205).unwrap();
        reloaded.attach_approval_card("tenant-a", "sess-rep-01", &card).unwrap();
        assert_eq!(
            reloaded.decide_approval("tenant-a", "sess-rep-01", "n-replay-01", &digest, "approve", 205),
            Err(WaitDagLiveError::ApprovalReplayed)
        );

        // Scope isolation: another workspace scope keeps its own nonce namespace (CWE-639).
        reloaded.attach_approval_card("tenant-b", "sess-rep-03", &card).unwrap();
        let other =
            reloaded.decide_approval("tenant-b", "sess-rep-03", "n-replay-01", &digest, "approve", 206).unwrap();
        assert_eq!(other.last_approval_decision.as_deref(), Some("approved"));

        // Persisted duplicate consumed_nonces entries are refused on load.
        let store_file = dir.join(STORE_DIR).join(STORE_FILE);
        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&store_file).unwrap()).unwrap();
        raw["consumed_nonces"] = serde_json::json!([["tenant-a", "dup", 500], ["tenant-a", "dup", 600]]);
        fs::write(&store_file, serde_json::to_vec(&raw).unwrap()).unwrap();
        assert_eq!(WaitDagSessionStore::load(&dir).unwrap_err(), WaitDagLiveError::InvalidPayload);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decide_approval_nonce_ledger_is_bounded_and_prunes_expired_when_full() {
        let digest = compute_action_sha256("echo ok");
        let mut store = WaitDagSessionStore::in_memory();
        store.import_dag_json("tenant-a", &sample_wait_json("sess-cap-nonce"), 200).unwrap();
        for i in 0..MAX_CONSUMED_NONCES {
            store.consumed_nonces.insert(("tenant-a".to_string(), format!("used-{i}")), 1_000);
        }

        // While all 4_096 entries are unexpired, a fresh nonce fails closed and a replay still reports replay.
        let fresh = ApprovalCardInput {
            raw_action: "echo ok".to_string(),
            model_summary: "Prints ok.".to_string(),
            raw_action_first: true,
            action_sha256: digest.clone(),
            expected_action_sha256: Some(digest.clone()),
            nonce: "n-fresh".to_string(),
            expires_at_epoch_s: 1_000,
            now_epoch_s: 200,
        };
        store.attach_approval_card("tenant-a", "sess-cap-nonce", &fresh).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-cap-nonce", "n-fresh", &digest, "approve", 200),
            Err(WaitDagLiveError::ApprovalNonceCacheFull)
        );
        let replay = ApprovalCardInput { nonce: "used-0".to_string(), ..fresh.clone() };
        store.attach_approval_card("tenant-a", "sess-cap-nonce", &replay).unwrap();
        assert_eq!(
            store.decide_approval("tenant-a", "sess-cap-nonce", "used-0", &digest, "approve", 200),
            Err(WaitDagLiveError::ApprovalReplayed)
        );

        // Once old entries expire (now == 1_000), a new card succeeds after pruning and stays bounded.
        let after_expiry = ApprovalCardInput { now_epoch_s: 1_000, expires_at_epoch_s: 1_900, ..fresh };
        store.attach_approval_card("tenant-a", "sess-cap-nonce", &after_expiry).unwrap();
        let ok = store.decide_approval("tenant-a", "sess-cap-nonce", "n-fresh", &digest, "approve", 1_000).unwrap();
        assert_eq!(ok.last_approval_decision.as_deref(), Some("approved"));
        assert_eq!(store.consumed_nonces.len(), 1);
    }

    /// A list of long used nonces must never make the session file too large to save (which would refuse every
    /// later decision for good); expired entries go first, and unexpired ones are never forgotten.
    #[test]
    fn a_long_nonce_list_still_saves_and_never_forgets_a_live_nonce() {
        let digest = compute_action_sha256("cargo check");
        let card = ApprovalCardInput {
            raw_action: "cargo check".to_string(),
            model_summary: "Runs cargo check.".to_string(),
            raw_action_first: true,
            action_sha256: digest.clone(),
            expected_action_sha256: Some(digest.clone()),
            nonce: "n-new".to_string(),
            expires_at_epoch_s: 1_500,
            now_epoch_s: 1_000,
        };
        let scope = "a".repeat(MAX_OWNER_SCOPE_LEN);
        let dir = scratch_dir("nonce-bytes");
        for (expiry, expected) in [(900, Ok(())), (1_800, Err(WaitDagLiveError::ApprovalNonceCacheFull))] {
            let mut store = WaitDagSessionStore::in_memory();
            store.import_dag_json(&scope, &sample_wait_json("sess-big-01"), 100).unwrap();
            for i in 0..3_000 {
                store.consumed_nonces.insert((scope.clone(), format!("{i:0>128}")), expiry);
            }
            store.attach_approval_card(&scope, "sess-big-01", &card).unwrap();
            let decided = store.decide_approval(&scope, "sess-big-01", "n-new", &digest, "approve", 1_000);
            assert_eq!(decided.map(|_| ()), expected);
            if expiry > 1_000 {
                assert_eq!(store.consumed_nonces.len(), 3_000, "live entries are kept");
            } else {
                store.save(&dir).unwrap();
                assert_eq!(WaitDagSessionStore::load(&dir).unwrap().consumed_nonces.len(), 1);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
