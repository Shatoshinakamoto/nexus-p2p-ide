//! wait_dag.rs -- Tauri commands wiring `WaitDagWizardLedgerPanel.tsx` (`NXH-W7-02`) to
//! `p2p_ide_core::wait_dag_live`.
//!
//! Security controls:
//! * `owner_scope` is derived strictly in Rust from the active workspace key (or `"local"` when no
//!   folder is open) -- never accepted from the webview (`CWE-639`).
//! * Missing sessions and sessions belonging to another scope return the uniform fixed string
//!   `"Not found"` (`CWE-209`).
//! * Zero background polling or timers (`CCR-5`): every command runs only on explicit user action.
//! * Loopback Runtime import uses `p2p_ide_core::nexus::discover_endpoints()` and enforces
//!   `http://127.0.0.1:<port>` with no redirects or proxies (`CWE-918`).
//! * All file access uses `app_data_dir()` (for persisted sessions) and `Workspace` / `cap-std`
//!   (read-only Repo Wizard scan and `verification-handoff.json`), never webview paths (`CWE-22`,
//!   `CWE-59`). Audit lines emit fixed words only (`CWE-117`, `CWE-532`).

use crate::net::data_dir;
use crate::{audit, AppState};
use p2p_ide_core::nexus;
use p2p_ide_core::store::now_s;
use p2p_ide_core::wait_dag_live::{
    self, DualLedgerBadgeState, RepoWizardSnapshot, WaitDagRestoreReport, WaitDagSessionListItem, WaitDagSessionStore,
    WaitDagSnapshotView, DEFAULT_OWNER_SCOPE,
};
use p2p_ide_core::workspace::Workspace;
use std::sync::Mutex;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

/// Serializes load-modify-save of `wait_dag/sessions.json` inside this process (never held over HTTP).
static STORE_IO: Mutex<()> = Mutex::new(());

fn owner_scope_and_ws(state: &State<'_, AppState>) -> Result<(String, Option<Workspace>), String> {
    let guard = state.workspace.lock().map_err(|_| "internal error".to_string())?;
    match guard.as_ref() {
        Some(ws) => Ok((ws.key(), Some(ws.clone()))),
        None => Ok((DEFAULT_OWNER_SCOPE.to_string(), None)),
    }
}

fn with_store<T>(
    app: &AppHandle,
    mutate: bool,
    f: impl FnOnce(&mut WaitDagSessionStore) -> Result<T, wait_dag_live::WaitDagLiveError>,
) -> Result<T, String> {
    let dir = data_dir(app)?;
    let _io = STORE_IO.lock().map_err(|_| "internal error".to_string())?;
    let mut store = WaitDagSessionStore::load(&dir).map_err(|e| e.message().to_string())?;
    let out = f(&mut store).map_err(|e| e.message().to_string())?;
    if mutate {
        store.save(&dir).map_err(|e| e.message().to_string())?;
    }
    Ok(out)
}

/// Lists `WaitDAG` sessions belonging to the current workspace scope only.
#[tauri::command]
pub async fn wait_dag_list_sessions(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<WaitDagSessionListItem>, String> {
    let (scope, _) = owner_scope_and_ws(&state)?;
    tauri::async_runtime::spawn_blocking(move || with_store(&app, false, |s| s.list_for_scope(&scope)))
        .await
        .map_err(|_| "internal error".to_string())?
}

/// Loads one session snapshot belonging to the current scope, or uniform `"Not found"`.
#[tauri::command]
pub async fn wait_dag_get_snapshot(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
) -> Result<WaitDagSnapshotView, String> {
    let (scope, ws) = owner_scope_and_ws(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let health = ws.as_ref().and_then(|w| wait_dag_live::scan_workspace_health_readonly(w).ok());
        with_store(&app, false, |s| s.get_snapshot(&scope, &session_id, health))
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

/// Wakes matching timers in an owned session on an explicit user click (no polling).
#[tauri::command]
pub async fn wait_dag_wake_event(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    event: String,
) -> Result<WaitDagSnapshotView, String> {
    let (scope, _) = owner_scope_and_ws(&state)?;
    let out = tauri::async_runtime::spawn_blocking(move || {
        with_store(&app, true, |s| s.wake_event(&scope, &session_id, &event, now_s()))
    })
    .await
    .map_err(|_| "internal error".to_string())??;
    audit("wait_dag", "wake");
    Ok(out)
}

/// Runs non-interrupting `CCR-1` branch selection on an owned session.
#[tauri::command]
pub async fn wait_dag_select_next(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
) -> Result<WaitDagSnapshotView, String> {
    let (scope, ws) = owner_scope_and_ws(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let health = ws.as_ref().and_then(|w| wait_dag_live::scan_workspace_health_readonly(w).ok());
        with_store(&app, false, |s| s.get_snapshot(&scope, &session_id, health))
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

/// Records an `NTI-69` approval or rejection decision (never executes shell commands, `CWE-78`).
#[tauri::command]
pub async fn wait_dag_decide_approval(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    nonce: String,
    action_sha256: String,
    decision: String,
) -> Result<WaitDagSnapshotView, String> {
    let (scope, _) = owner_scope_and_ws(&state)?;
    let out = tauri::async_runtime::spawn_blocking(move || {
        with_store(&app, true, |s| s.decide_approval(&scope, &session_id, &nonce, &action_sha256, &decision, now_s()))
    })
    .await
    .map_err(|_| "internal error".to_string())??;
    audit("wait_dag", "approval_decision");
    Ok(out)
}

/// Exports an owned session as validated `nexus.wait_state.v1` JSON (uniform `"Not found"` on mismatch).
#[tauri::command]
pub async fn wait_dag_export_session(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
) -> Result<String, String> {
    let (scope, _) = owner_scope_and_ws(&state)?;
    tauri::async_runtime::spawn_blocking(move || with_store(&app, false, |s| s.export_dag_json(&scope, &session_id)))
        .await
        .map_err(|_| "internal error".to_string())?
}

/// Atomically exports an owned session checkpoint (`nexus.wait_state.v1`) to a file chosen via the
/// native OS save dialog. Returns `false` when the user cancels.
///
/// Security: path comes strictly from the OS save dialog, never from the webview (`CWE-22`, `CWE-73`).
/// Core refuses symlinks (`CWE-59`), enforces `<= 64 KiB` (`CWE-400`), and writes via temp+rename.
#[tauri::command]
pub async fn wait_dag_export_checkpoint_file(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    let (scope, _) = owner_scope_and_ws(&state)?;
    let Some(picked) = app
        .dialog()
        .file()
        .set_title("Export WaitDAG checkpoint")
        .set_file_name("wait-state.v1.json")
        .add_filter("JSON", &["json"])
        .blocking_save_file()
    else {
        return Ok(false);
    };
    let path = picked.into_path().map_err(|_| "checkpoint path is not allowed".to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        with_store(&app, false, |s| s.save_checkpoint_file(&scope, &session_id, &path))
    })
    .await
    .map_err(|_| "internal error".to_string())??;
    audit("wait_dag", "checkpoint_exported");
    Ok(true)
}

/// Restores a `nexus.wait_state.v1` checkpoint file chosen via the native OS file picker into the
/// current workspace scope. Returns `None` when the user cancels.
///
/// Security: path comes strictly from the OS file picker (`CCR-3`, `CWE-22`, `CWE-73`); core uses
/// handle-based `cap-std` open to refuse symlinks (`CWE-59`), caps reads at `64 KiB` (`CWE-400`),
/// enforces schema/timer/subtask bounds, fails closed with uniform `"Not found"` on cross-tenant
/// collisions (`CWE-639`, `CWE-209`), and skips redundant disk writes on idempotent re-imports.
#[tauri::command]
pub async fn wait_dag_restore_checkpoint_file(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<WaitDagRestoreReport>, String> {
    let (scope, ws) = owner_scope_and_ws(&state)?;
    let Some(picked) =
        app.dialog().file().set_title("Restore WaitDAG checkpoint").add_filter("JSON", &["json"]).blocking_pick_file()
    else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(|_| "checkpoint path is not allowed".to_string())?;
    let report = tauri::async_runtime::spawn_blocking(move || -> Result<WaitDagRestoreReport, String> {
        let dir = data_dir(&app)?;
        let health = ws.as_ref().and_then(|w| wait_dag_live::scan_workspace_health_readonly(w).ok());
        let _io = STORE_IO.lock().map_err(|_| "internal error".to_string())?;
        let mut store = WaitDagSessionStore::load(&dir).map_err(|e| e.message().to_string())?;
        let mut report = store.restore_checkpoint_file(&scope, &path, now_s()).map_err(|e| e.message().to_string())?;
        if !report.idempotent_noop {
            store.save(&dir).map_err(|e| e.message().to_string())?;
        }
        report.snapshot.repo_health = health;
        Ok(report)
    })
    .await
    .map_err(|_| "internal error".to_string())??;
    audit("wait_dag", if report.idempotent_noop { "checkpoint_noop" } else { "checkpoint_restored" });
    Ok(Some(report))
}

/// Manually fetches a session export from the local loopback NEXUS Runtime and imports it into the
/// current workspace scope after strict core validation (skips disk write on idempotent re-import).
#[tauri::command]
pub async fn wait_dag_import_from_runtime(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
) -> Result<WaitDagSnapshotView, String> {
    let (scope, ws) = owner_scope_and_ws(&state)?;
    let out = tauri::async_runtime::spawn_blocking(move || -> Result<WaitDagSnapshotView, String> {
        let ep = nexus::discover_endpoints();
        let raw_json = wait_dag_live::fetch_runtime_wait_dag_export(&ep.runtime_url, &session_id)
            .map_err(|e| e.message().to_string())?;
        let health = ws.as_ref().and_then(|w| wait_dag_live::scan_workspace_health_readonly(w).ok());
        let dir = data_dir(&app)?;
        let _io = STORE_IO.lock().map_err(|_| "internal error".to_string())?;
        let mut store = WaitDagSessionStore::load(&dir).map_err(|e| e.message().to_string())?;
        let mut report = store.restore_dag_json(&scope, &raw_json, now_s()).map_err(|e| e.message().to_string())?;
        if !report.idempotent_noop {
            store.save(&dir).map_err(|e| e.message().to_string())?;
        }
        report.snapshot.repo_health = health;
        Ok(report.snapshot)
    })
    .await
    .map_err(|_| "internal error".to_string())??;
    audit("wait_dag", "imported");
    Ok(out)
}

/// Runs the strictly read-only Repo Wizard health scan and loads `verification-handoff.json` if present.
#[tauri::command]
pub async fn wait_dag_repo_wizard(state: State<'_, AppState>) -> Result<RepoWizardSnapshot, String> {
    let (_, ws) = owner_scope_and_ws(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let (health, workspace_handoff) = match ws.as_ref() {
            Some(w) => {
                let h = wait_dag_live::scan_workspace_health_readonly(w).map_err(|e| e.message().to_string())?;
                let handoff = wait_dag_live::load_workspace_handoff_readonly(w);
                (Some(h), handoff)
            }
            None => (None, None),
        };
        Ok(RepoWizardSnapshot { health, workspace_handoff, ledger: DualLedgerBadgeState::default() })
    })
    .await
    .map_err(|_| "internal error".to_string())?
}
