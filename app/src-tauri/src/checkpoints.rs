//! checkpoints.rs -- the shell's commands for turn checkpoints in the Source Control view (plan SHP-2,
//! docs/features/turn-checkpoints.md).
//!
//! Purpose: take a checkpoint of the whole working tree, list the branch's checkpoints, show what changed since one,
//! and restore one. p2p_ide_core::checkpoints does the work with the person's installed git (hidden refs under
//! `refs/p2p-ide/checkpoints/`, a private index under the app's data folder).
//!
//! Automatic checkpoints around an agent turn ([`auto_start`], [`auto_later`]) run only when the person switched them on
//! for the folder; they never fail or hold up a turn for more than [`AUTO_WAIT`].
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
//!   * The automatic switch is off by default and per folder: a checkpoint copies untracked, not-ignored files into the
//!     repository's local object store (CWE-538, NIST CM-7).
//!   * Untracked files that are likely secrets are left out, always for automatic checkpoints, and for the person's own
//!     unless the person picked them by name after [`checkpoint_secrets`] listed them (CWE-538).
//!   * Audit lines with fixed words only, never labels or paths (NIST AU-3, CWE-532).
//!
//! Dependencies: tauri, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::checkpoints::{self, AutoOutcome, Checkpoint, CheckpointError, Checkpoints, Names, Restored};
use p2p_ide_core::workspace::Workspace;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, State};

/// The longest an agent turn waits for its automatic start checkpoint before it goes on without one.
const AUTO_WAIT: Duration = Duration::from_secs(10);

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

/// The untracked files that are likely secrets and that a checkpoint would leave out, to ask the person about.
#[tauri::command]
pub async fn checkpoint_secrets(app: AppHandle, state: State<'_, AppState>) -> Result<Names, String> {
    let (ws, data) = open(&app, &state)?;
    blocking(move || Checkpoints::open(&ws, &data).and_then(|c| c.likely_secrets()).map_err(msg)).await
}

/// Takes a checkpoint of tracked and untracked, not-ignored files. `label` is cleaned and capped in the core.
///
/// * `include` -- likely secrets the person chose to include, by exact name; every other one is left out.
///
/// Security: a list of names, not a yes or no, so a file that appears after the question is not included (CWE-367).
#[tauri::command]
pub async fn checkpoint_create(
    app: AppHandle,
    state: State<'_, AppState>,
    label: String,
    include: Vec<String>,
) -> Result<Checkpoint, String> {
    if include.len() > checkpoints::MAX_NAMED_FILES {
        return Err("too many files to include".into());
    }
    let (ws, data) = open(&app, &state)?;
    let _busy = Busy::take(&state.scm_busy)?;
    let out =
        blocking(move || Checkpoints::open(&ws, &data).and_then(|c| c.create_with(&label, &include)).map_err(msg))
            .await;
    if let Ok(c) = &out {
        audit("checkpoint", if c.included.total > 0 { "created_with_secrets" } else { "created" });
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

/// Restores checkpoint `id` after saving the current state as a checkpoint (returned with the files left as they are).
#[tauri::command]
pub async fn checkpoint_restore(app: AppHandle, state: State<'_, AppState>, id: String) -> Result<Restored, String> {
    let (ws, data) = open(&app, &state)?;
    let _busy = Busy::take(&state.scm_busy)?;
    let out = blocking(move || Checkpoints::open(&ws, &data).and_then(|c| c.restore(&id)).map_err(msg)).await;
    audit("checkpoint", if out.is_ok() { "restored" } else { "restore_refused" });
    out
}

/// Whether automatic checkpoints around agent turns are on for the open folder (default: off).
#[tauri::command]
pub fn checkpoint_auto_get(app: AppHandle, state: State<AppState>) -> Result<bool, String> {
    let (ws, data) = open(&app, &state)?;
    Ok(checkpoints::auto_enabled(&data, ws.root()))
}

/// The person's switch for automatic checkpoints in the open folder. Returns the new setting.
#[tauri::command]
pub fn checkpoint_auto_set(app: AppHandle, state: State<AppState>, on: bool) -> Result<bool, String> {
    let (ws, data) = open(&app, &state)?;
    checkpoints::set_auto(&data, ws.root(), on).map_err(msg)?;
    audit("checkpoint", if on { "auto_on" } else { "auto_off" });
    Ok(on)
}

/// Takes one automatic checkpoint if the person switched them on (blocking; for a worker thread). Never fails: a folder
/// that is not a repository, a busy git or a git error only leaves an audit line.
///
/// Returns the id of the checkpoint that holds the files as they are now (the new one, or the newest when it already
/// records this state), or `None` when there is none. SHP-9 links an agent turn to it.
fn auto_now(app: &AppHandle, ws: &Workspace, label: &'static str, cancel: &AtomicBool) -> Option<String> {
    let data = crate::net::data_dir(app).ok()?;
    if !checkpoints::auto_enabled(&data, ws.root()) {
        return None;
    }
    let state = app.state::<AppState>();
    // SECURITY: the same one-git-write-at-a-time flag as Source Control; busy means skip, not wait (CWE-362).
    let Ok(_busy) = Busy::take(&state.scm_busy) else {
        audit("checkpoint", "auto_skipped");
        return None;
    };
    let (outcome, held) = checkpoints::auto_held(ws, &data, label, cancel);
    match outcome {
        AutoOutcome::Taken(_) => audit("checkpoint", "auto_created"),
        AutoOutcome::Skipped => audit("checkpoint", "auto_skipped"),
        AutoOutcome::Off | AutoOutcome::Unchanged => {}
    }
    held
}

/// The checkpoint at the start of an agent turn. Waits for it at most [`AUTO_WAIT`], and not after Stop; a checkpoint
/// that comes too late is dropped, so its label never lies about the state it holds. Blocking; call on a worker thread.
///
/// Returns the id of the checkpoint that holds the files as they were when the turn started, or `None` (switched off,
/// too late, stopped, or not possible). SHP-9 keeps it with the turn's prompt for a later rewind.
pub(crate) fn auto_start(app: &AppHandle, ws: &Workspace, stop: &AtomicBool) -> Option<String> {
    auto_before(app, ws, checkpoints::AUTO_TURN_START, stop)
}

/// [`auto_start`] for anything that is about to bring changes; `label` is one of the `AUTO_*` labels.
pub(crate) fn auto_before(app: &AppHandle, ws: &Workspace, label: &'static str, stop: &AtomicBool) -> Option<String> {
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Option<String>>();
    let (app, ws, cancel2) = (app.clone(), ws.clone(), cancel.clone());
    std::thread::spawn(move || {
        let _ = tx.send(auto_now(&app, &ws, label, &cancel2));
    });
    let t = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(held) => return held,
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::SeqCst) || t.elapsed() > AUTO_WAIT {
                    cancel.store(true, Ordering::SeqCst);
                    audit("checkpoint", "auto_skipped");
                    return None;
                }
            }
        }
    }
}

/// A checkpoint after a turn or a review, in the background, so nothing waits for it. Nothing is recorded when no file
/// changed since the newest checkpoint.
pub(crate) fn auto_later(app: &AppHandle, ws: Workspace, label: &'static str) {
    let app = app.clone();
    std::thread::spawn(move || {
        auto_now(&app, &ws, label, &AtomicBool::new(false));
    });
}
