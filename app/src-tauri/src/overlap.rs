//! overlap.rs -- the shell's commands for overlap reports in the Source Control view (plan SHP-4,
//! docs/features/overlap-reports.md).
//!
//! Purpose: show who plans to touch which paths or symbols in this repository, across its worktrees; let the person
//! announce and withdraw own plans and drop those of a closed window; and compare the staged files with everyone else's
//! plans before a commit. The Agent chat announces the paths it proposes through [`plans`]. All rules are in
//! p2p_ide_core::overlap.
//!
//! Trust boundaries: paths, symbols and ids come from the webview (allow-listed in the core); plans of others were
//! written by other processes and are checked on load, then shown by React as text (CWE-79).
//!
//! Security controls: a hint only. No command here stops a write or a commit, and `scm_commit` does not ask. Audit lines
//! with fixed words only (NIST AU-3, CWE-532).
//!
//! Dependencies: tauri, serde, p2p-ide-core.

use crate::scm::{blocking, workspace};
use crate::{audit, AppState};
use p2p_ide_core::overlap::{self, Announced, Kind, Overlap, OverlapError, Plans};
use p2p_ide_core::workspace::Workspace;
use serde::Serialize;
use tauri::{AppHandle, State};

/// Holder ids of this window: its person and its chat agent. Neither is reported to the other.
fn own(state: &State<AppState>) -> Vec<String> {
    ["person", "ide-chat"].iter().map(|r| format!("{r}:{}", state.window_id)).collect()
}

/// The plan store of `ws`'s repository for this window's `role` ("person" or "ide-chat").
pub(crate) fn plans(
    app: &AppHandle,
    state: &State<AppState>,
    ws: &Workspace,
    role: &'static str,
) -> Result<Plans, String> {
    Plans::open(ws, &crate::net::data_dir(app)?, &format!("{role}:{}", state.window_id)).map_err(msg)
}

fn msg(e: OverlapError) -> String {
    e.message().to_string()
}

/// One plan as the view shows it.
#[derive(Serialize)]
pub struct PlanView {
    #[serde(flatten)]
    plan: Announced,
    /// Announced by this window's person (can be withdrawn there) or its chat agent.
    mine: bool,
    person: bool,
    /// Made in the folder open now.
    here: bool,
    /// For another's plan: how it overlaps one of this window's plans.
    clash: Option<Kind>,
}

fn views(all: Vec<Announced>, own: &[String], tree: &str) -> Vec<PlanView> {
    let targets: Vec<_> =
        all.iter().filter(|a| own.contains(&a.holder)).map(|a| (a.plan.path.clone(), a.plan.symbol.clone())).collect();
    let clash = |a: &Announced| overlap::overlaps(std::slice::from_ref(a), own, &targets).first().map(|o| o.kind);
    all.into_iter()
        .map(|a| PlanView {
            mine: own.contains(&a.holder),
            person: own.first() == Some(&a.holder),
            here: a.tree == tree,
            clash: clash(&a),
            plan: a,
        })
        .collect()
}

/// Every live plan of the open repository, newest first.
#[tauri::command]
pub async fn overlap_list(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<PlanView>, String> {
    let ws = workspace(&state)?;
    let (p, own) = (plans(&app, &state, &ws, "person")?, own(&state));
    blocking(move || Ok(views(p.all(), &own, &ws.key()))).await
}

/// The person announces a planned path, optionally with one symbol.
#[tauri::command]
pub async fn overlap_announce(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    symbol: Option<String>,
) -> Result<(), String> {
    let p = plans(&app, &state, &workspace(&state)?, "person")?;
    blocking(move || p.announce(&path, symbol.as_deref()).map_err(msg)).await?;
    audit("overlap", "announced");
    Ok(())
}

/// The person withdraws one own plan.
#[tauri::command]
pub async fn overlap_withdraw(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    symbol: Option<String>,
) -> Result<(), String> {
    let p = plans(&app, &state, &workspace(&state)?, "person")?;
    blocking(move || p.withdraw(&path, symbol.as_deref()).map_err(msg)).await?;
    audit("overlap", "withdrawn");
    Ok(())
}

/// The person drops every plan of one announcer (after a second click), for example of a window that was closed.
#[tauri::command]
pub async fn overlap_clear(
    app: AppHandle,
    state: State<'_, AppState>,
    holder: String,
    tree: String,
) -> Result<(), String> {
    let p = plans(&app, &state, &workspace(&state)?, "person")?;
    blocking(move || p.clear(&holder, &tree).map_err(msg)).await?;
    audit("overlap", "cleared");
    Ok(())
}

/// Others' plans that overlap the files staged now. A hint before the commit; it changes and stops nothing.
#[tauri::command]
pub async fn overlap_staged(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<Overlap>, String> {
    let ws = workspace(&state)?;
    let (p, own) = (plans(&app, &state, &ws, "person")?, own(&state));
    blocking(move || overlap::staged(&ws, &p.all(), &own).map_err(msg)).await
}
