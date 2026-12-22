//! locks.rs -- the shell's commands for agent path locks in the Agent workspace view (plan SHP-1,
//! docs/features/agent-path-locks.md).
//!
//! Purpose: show the person which agent holds which paths of the open folder (and who waits), and let the person --
//! only the person -- break a lock that is in the way. p2p_ide_core::agent_locks holds the rules; the table of the open
//! folder is persisted in the app's data folder under a name derived from the folder hash (`agent_locks::table_path`).
//! Also hands the chat agent its own turn-scoped lock handle ([`turn_locks`]).
//!
//! Trust boundaries: holder ids, paths and reasons in the table were written by agents (untrusted model output); they
//! were allow-listed by the core when claimed and are checked again on load (`agent_locks::load` fails closed). The
//! webview renders them as React text, never HTML (CWE-79). The paths to force unlock come from the webview and are
//! normalised and allow-listed by the core (`norm_path`, CWE-22).
//!
//! Security controls:
//!   * `agent_lock_force_unlock` is the person's command: it passes `Actor::Person` because only the person's own UI
//!     (two clicks in the panel) calls it. No agent tool is ever given this command (NIST AC-3, AC-6).
//!   * One table read-modify-write at a time in this process (`AppState::locks_io`) and across IDE windows
//!     (`agent_locks::guard`, an OS file lock), atomic save in the core
//!     (temp file + rename) (CWE-362, CWE-367).
//!   * Audit lines with fixed words only, never holder ids or paths (NIST AU-3, CWE-117, CWE-532).
//!
//! Dependencies: tauri, serde, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::agent_locks::{self, Actor, LockEvent, LockTable, TurnLocks};
use serde::Serialize;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, State};

/// Milliseconds since the Unix epoch (0 if the clock is before it).
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The persisted table file of the open folder. Errors when no folder is open.
fn table_file(app: &AppHandle, state: &State<AppState>) -> Result<PathBuf, String> {
    let root = {
        let guard = state.workspace.lock().map_err(|_| "internal error".to_string())?;
        guard.as_ref().ok_or_else(|| "open a folder first".to_string())?.root().to_path_buf()
    };
    Ok(agent_locks::table_path(&crate::net::data_dir(app)?, &root))
}

/// The lock handle for one agent turn (`role` "ide-chat") or one accepted change ("ide-review") in the folder `root`.
/// Dropping it releases what it claimed.
///
/// * `role` -- a fixed word from this crate; the holder id is `<role>:<window id>`.
pub(crate) fn turn_locks(
    app: &AppHandle,
    state: &State<AppState>,
    root: &std::path::Path,
    role: &'static str,
) -> Result<TurnLocks, String> {
    let file = agent_locks::table_path(&crate::net::data_dir(app)?, root);
    Ok(TurnLocks::new(file, format!("{role}:{}", state.window_id), state.locks_io.clone()))
}

/// One lease as the panel shows it.
#[derive(Serialize)]
pub struct LeaseView {
    holder: String,
    path: String,
    turn_scoped: bool,
    reason: String,
    granted_ms: u64,
    renewed_ms: u64,
}

/// One parked waiter as the panel shows it.
#[derive(Serialize)]
pub struct WaiterView {
    holder: String,
    paths: Vec<String>,
    reason: String,
    since_ms: u64,
}

/// The open folder's locks: live leases, waiters in queue order, the idle time-to-live and the shell's clock (so the
/// webview computes ages against the same clock that expires leases).
#[derive(Serialize)]
pub struct LocksView {
    leases: Vec<LeaseView>,
    waiters: Vec<WaiterView>,
    idle_ttl_ms: u64,
    now_ms: u64,
}

fn view(t: &LockTable, now: u64) -> LocksView {
    LocksView {
        leases: t
            .leases
            .iter()
            .map(|l| LeaseView {
                holder: l.holder.clone(),
                path: l.path.clone(),
                turn_scoped: l.turn_scoped,
                reason: l.reason.clone(),
                granted_ms: l.granted_ms,
                renewed_ms: l.renewed_ms,
            })
            .collect(),
        waiters: t
            .waiters
            .iter()
            .map(|w| WaiterView {
                holder: w.holder.clone(),
                paths: w.paths.clone(),
                reason: w.reason.clone(),
                since_ms: w.since_ms,
            })
            .collect(),
        idle_ttl_ms: t.idle_ttl_ms,
        now_ms: now,
    }
}

/// Loads the table, drops leases idle past their time-to-live (saving only when something expired) and returns it.
///
/// Security: a table that is too large, not a regular file or not this schema is refused, not trusted (fail closed,
/// CWE-400, CWE-59, CWE-502).
/// Precondition: the caller holds `agent_locks::guard(file)`.
fn load_expired(file: &std::path::Path, now: u64) -> Result<LockTable, String> {
    let (mut t, reset) = agent_locks::load_or_reset(file).map_err(|e| e.message().to_string())?;
    if reset {
        // A damaged table was moved aside (`.bad`) and replaced by an empty one (SHP-PC-2).
        audit("agent-lock", "table_reset");
    }
    if !t.expire(now).is_empty() {
        agent_locks::save(file, &t).map_err(|e| e.message().to_string())?;
        audit("agent-lock", "expired");
    }
    Ok(t)
}

/// The open folder's current leases and waiters.
#[tauri::command]
pub fn agent_locks_list(app: AppHandle, state: State<AppState>) -> Result<LocksView, String> {
    let file = table_file(&app, &state)?;
    // SECURITY: one read-modify-write of the table at a time in this process (CWE-362).
    let _io = state.locks_io.lock().map_err(|_| "internal error".to_string())?;
    // SECURITY: and one at a time across IDE windows (OS file lock; CWE-362, PC check SHP-PC-2).
    let _guard = agent_locks::guard(&file).map_err(|e| e.message().to_string())?;
    let now = now_ms();
    Ok(view(&load_expired(&file, now)?, now))
}

/// Breaks every lease conflicting with `paths` (of any holder). Called only from the person's two-click button in the
/// Agent workspace panel; returns the table after the change.
///
/// * `paths` -- 1..=64 paths relative to the open folder (normalised and allow-listed by the core).
///
/// Security: `Actor::Person` -- the shell is the person's UI and no agent tool can reach this command (NIST AC-3).
#[tauri::command]
pub fn agent_lock_force_unlock(
    app: AppHandle,
    state: State<AppState>,
    paths: Vec<String>,
) -> Result<LocksView, String> {
    let file = table_file(&app, &state)?;
    let _io = state.locks_io.lock().map_err(|_| "internal error".to_string())?;
    // SECURITY: and one at a time across IDE windows (OS file lock; CWE-362, PC check SHP-PC-2).
    let _guard = agent_locks::guard(&file).map_err(|e| e.message().to_string())?;
    let now = now_ms();
    let mut t = load_expired(&file, now)?;
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let events = match t.force_unlock(Actor::Person, &refs, now) {
        Ok(ev) => ev,
        Err(e) => {
            audit("agent-lock", "force_unlock_refused");
            return Err(e.message().to_string());
        }
    };
    agent_locks::save(&file, &t).map_err(|e| e.message().to_string())?;
    if events.iter().any(|e| matches!(e, LockEvent::ForceUnlocked { .. })) {
        audit("agent-lock", "force_unlocked");
    }
    Ok(view(&t, now))
}
