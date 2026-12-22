//! checkpoints.rs -- the shell's commands for turn checkpoints in the Source Control view (plan SHP-2,
//! docs/features/turn-checkpoints.md).
//!
//! Purpose: take a checkpoint of the whole working tree, list the branch's checkpoints, show what changed since one,
//! and restore one. p2p_ide_core::checkpoints does the work with the person's installed git (hidden refs under
//! `refs/p2p-ide/checkpoints/`, a private index under the app's data folder).
//!
//! Trust boundaries: ids and labels come from the webview (checked in the core: id allow-list, label cleaned and
//! capped); git's diff output is untrusted text shown by React as text (CWE-79).
//!
//! Security controls:
//!   * The repository is re-opened (and its settings re-checked) on every command (CWE-367).
//!   * Create and restore share the Source Control one-git-write-at-a-time flag, so they never race a stage or commit
//!     on git's index lock (CWE-362).
//!   * Restore is only offered to the person in the view (two clicks), and the core saves the current state as a
//!     checkpoint first and refuses during a merge, rebase or on another branch (NIST CP-9/CP-10).
//!   * Audit lines with fixed words only, never labels or paths (NIST AU-3, CWE-532).
//!
//! Dependencies: tauri, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::checkpoints::{Checkpoint, CheckpointError, Checkpoints};
use p2p_ide_core::workspace::Workspace;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, State};

fn workspace(state: &State<AppState>) -> Result<Workspace, String> {
    state
        .workspace
        .lock()
        .map_err(|_| "internal error".to_string())?
        .clone()
        .ok_or_else(|| "open a folder first".to_string())
}

fn msg(e: CheckpointError) -> String {
    e.message().to_string()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| "internal error".to_string())?
}

/// Holds the Source Control one-write-at-a-time flag until dropped.
struct Busy<'a>(&'a AtomicBool);

impl<'a> Busy<'a> {
    fn take(flag: &'a AtomicBool) -> Result<Busy<'a>, String> {
        if flag.swap(true, Ordering::SeqCst) {
            return Err("git is still busy with the last step".into());
        }
        Ok(Busy(flag))
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Opens the checkpoints of the open folder (re-checks the repository each time).
fn open(app: &AppHandle, state: &State<AppState>) -> Result<(Workspace, std::path::PathBuf), String> {
    Ok((workspace(state)?, crate::net::data_dir(app)?))
}

/// The current branch's checkpoints, newest first.
#[tauri::command]
pub async fn checkpoint_list(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<Checkpoint>, String> {
    let (ws, data) = open(&app, &state)?;
    blocking(move || Checkpoints::open(&ws, &data).and_then(|c| c.list()).map_err(msg)).await
}

/// Takes a checkpoint of tracked and untracked, not-ignored files. `label` is cleaned and capped in the core.
#[tauri::command]
pub async fn checkpoint_create(
    app: AppHandle,
    state: State<'_, AppState>,
    label: String,
) -> Result<Checkpoint, String> {
    let (ws, data) = open(&app, &state)?;
    let _busy = Busy::take(&state.scm_busy)?;
    let out = blocking(move || Checkpoints::open(&ws, &data).and_then(|c| c.create(&label)).map_err(msg)).await;
    if out.is_ok() {
        audit("checkpoint", "created");
    }
    out
}

/// What changed between checkpoint `a` and `b`, or between `a` and the working tree when `b` is None.
#[tauri::command]
pub async fn checkpoint_diff(
    app: AppHandle,
    state: State<'_, AppState>,
    a: String,
    b: Option<String>,
) -> Result<String, String> {
    let (ws, data) = open(&app, &state)?;
    blocking(move || Checkpoints::open(&ws, &data).and_then(|c| c.diff(&a, b.as_deref())).map_err(msg)).await
}

/// Restores checkpoint `id` after saving the current state as a checkpoint (returned).
#[tauri::command]
pub async fn checkpoint_restore(app: AppHandle, state: State<'_, AppState>, id: String) -> Result<Checkpoint, String> {
    let (ws, data) = open(&app, &state)?;
    let _busy = Busy::take(&state.scm_busy)?;
    let out = blocking(move || Checkpoints::open(&ws, &data).and_then(|c| c.restore(&id)).map_err(msg)).await;
    audit("checkpoint", if out.is_ok() { "restored" } else { "restore_refused" });
    out
}
