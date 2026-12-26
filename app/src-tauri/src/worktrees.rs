//! worktrees.rs -- the shell's commands for agent worktrees in the Source Control view (plan SHP-3,
//! docs/features/agent-worktrees.md).
//!
//! Purpose: list the worktrees the app made for the open repository, make one for an agent, open one (or the main
//! folder again) as the current folder, show what finishing one would lose, and remove it. All rules are in
//! p2p_ide_core::agent_worktrees.
//!
//! Trust boundaries: agent name, branch, id and token come from the webview (allow-listed in the core). The webview
//! never names a folder: it sends an id, and the core computes the folder from its own record (CWE-73).
//!
//! Security controls:
//!   * The repository is re-opened, and its settings re-checked, on every command (CWE-367).
//!   * Create and remove share Source Control's one-git-write-at-a-time flag (CWE-362).
//!   * Removal needs the token of the report the person saw when anything would be lost (NIST CP-9); no agent tool
//!     reaches these commands (NIST AC-6).
//!   * Audit lines with fixed words only, never names or paths (NIST AU-3, CWE-532).
//!
//! Dependencies: tauri, p2p-ide-core.

use crate::scm::{blocking, workspace, Busy};
use crate::{audit, AppState, WorkspaceInfo};
use p2p_ide_core::agent_worktrees::{AgentWorktrees, Report, View, WorktreeError};
use tauri::{AppHandle, State};

fn msg(e: WorktreeError) -> String {
    e.message().to_string()
}

/// The worktrees the app made for the open repository, oldest first (also when one of them is the open folder).
#[tauri::command]
pub async fn agent_worktrees_list(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<View>, String> {
    let (ws, data) = (workspace(&state)?, crate::net::data_dir(&app)?);
    blocking(move || Ok(AgentWorktrees::open(&ws, &data).map_err(msg)?.list())).await
}

/// Makes a worktree on a new branch (`agent/<agent>` when `branch` is null) at the open folder's current commit.
#[tauri::command]
pub async fn agent_worktree_create(
    app: AppHandle,
    state: State<'_, AppState>,
    agent: String,
    branch: Option<String>,
) -> Result<View, String> {
    let (ws, data) = (workspace(&state)?, crate::net::data_dir(&app)?);
    let _busy = Busy::take(&state.scm_busy)?;
    let out = blocking(move || {
        AgentWorktrees::open(&ws, &data).and_then(|w| w.create(&agent, branch.as_deref())).map_err(msg)
    })
    .await;
    audit("agent-worktree", if out.is_ok() { "created" } else { "create_refused" });
    out
}

/// Opens worktree `id` as the current folder, or with null the repository's main folder again.
#[tauri::command]
pub async fn agent_worktree_open(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Option<String>,
) -> Result<WorkspaceInfo, String> {
    let (ws, data) = (workspace(&state)?, crate::net::data_dir(&app)?);
    let path = blocking(move || {
        let w = AgentWorktrees::open(&ws, &data).map_err(msg)?;
        match id {
            Some(id) => w.folder_of(&id),
            None => w.main_folder(),
        }
        .map_err(msg)
    })
    .await?;
    crate::open_workspace(&app, &state, &path)
}

/// What removing worktree `id` would lose now; its token is what `agent_worktree_remove` needs.
#[tauri::command]
pub async fn agent_worktree_report(app: AppHandle, state: State<'_, AppState>, id: String) -> Result<Report, String> {
    let (ws, data) = (workspace(&state)?, crate::net::data_dir(&app)?);
    blocking(move || AgentWorktrees::open(&ws, &data).and_then(|w| w.report(&id)).map_err(msg)).await
}

/// Removes worktree `id` after the person saw its report (`token`) and clicked again. Returns whether the branch was
/// deleted too; it is kept unless `delete_branch`.
#[tauri::command]
pub async fn agent_worktree_remove(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    token: String,
    delete_branch: bool,
) -> Result<bool, String> {
    let (ws, data) = (workspace(&state)?, crate::net::data_dir(&app)?);
    let _busy = Busy::take(&state.scm_busy)?;
    let out = blocking(move || {
        AgentWorktrees::open(&ws, &data).and_then(|w| w.remove(&id, Some(&token), delete_branch)).map_err(msg)
    })
    .await;
    audit("agent-worktree", if out.is_ok() { "removed" } else { "remove_refused" });
    out
}
