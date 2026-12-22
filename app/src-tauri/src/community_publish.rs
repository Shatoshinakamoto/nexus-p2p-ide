//! community_publish.rs -- the shell's commands for publishing from the workspace (CSH-23,
//! docs/features/community-panel.md).
//!
//! Security references: CWE-73, CWE-352, CWE-400, CWE-426, CWE-532, CWE-602; NIST SP 800-53 AC-6, AU-2; OWASP LLM06.
//!
//! Purpose: lets the Community view choose the `nexus-share` program and the files, review a signed draft, confirm it,
//! and, as a separate click, list the finished package on the active gateway's hub. The work is done by
//! `p2p_ide_core::community_publish`; this file adds the dialogs, the blocking pool, the kept draft and audit lines.
//!
//! Trust boundaries: every argument is webview input. The program path comes only from the OS dialog, never from the
//! webview (CWE-73, CWE-426). Source paths are checked in the core. The full workspace path is not sent to the webview.
//!
//! Security controls:
//!   * One review at a time (CWE-400); one draft is kept, and only its random id confirms it (CWE-602).
//!   * Listing sends only when the gateway the person saw is still the active one, and only a package from this
//!     computer, found by its content id. No other command sends anything.
//!   * Audit lines with fixed words only, never paths or text (NIST AU-2, CWE-117, CWE-532).
//!
//! Dependencies: tauri, tauri-plugin-dialog, serde, p2p-ide-core.

use crate::{audit, net, AppState};
use p2p_ide_core::community_publish::{self as cp, Draft, Places, PublishError, PublishForm, Published, Review};
use p2p_ide_core::gateways::GatewayStore;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

static BUSY: AtomicBool = AtomicBool::new(false);
static DRAFT: Mutex<Option<Draft>> = Mutex::new(None);

/// Clears [`BUSY`] when a command ends, whatever way it ends.
struct Busy;

impl Busy {
    fn take() -> Result<Busy, String> {
        if BUSY.swap(true, Ordering::SeqCst) {
            return Err("another publish step is running".into());
        }
        Ok(Busy)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

fn internal<E>(_: E) -> String {
    "internal error".to_string()
}

fn places(app: &AppHandle) -> Result<Places, String> {
    Places::usual(net::data_dir(app)?).map_err(|e| e.message())
}

fn root(state: &State<'_, AppState>) -> Result<Option<PathBuf>, String> {
    Ok(state.workspace.lock().map_err(internal)?.as_ref().map(|w| w.root().to_path_buf()))
}

/// The program in use.
#[derive(Serialize)]
pub struct ToolView {
    path: String,
    /// `setting` or `path`.
    origin: &'static str,
}

/// The gateway a listing would go to.
#[derive(Serialize)]
pub struct Target {
    id: String,
    name: String,
}

/// What the publish form needs before the person starts.
#[derive(Serialize)]
pub struct PublishStatus {
    tool: Option<ToolView>,
    /// Why there is no usable program (fixed text).
    problem: Option<String>,
    /// A program was chosen by hand.
    chosen: bool,
    gateway: Option<Target>,
    published: Vec<Published>,
}

fn status(app: &AppHandle, avoid: Option<&Path>) -> Result<PublishStatus, String> {
    let at = places(app)?;
    let (tool, problem) = match cp::find_tool(&at.data, avoid) {
        // Windows canonical paths start with `\\?\`, which means nothing to a person.
        Ok(t) => {
            let path = t.path.display().to_string().trim_start_matches(r"\\?\").to_string();
            (Some(ToolView { path, origin: t.origin }), None)
        }
        Err(e) => (None, Some(e.message())),
    };
    let gateway = GatewayStore::new(&at.data).load().ok().and_then(|l| {
        let id = l.active?;
        l.gateways.into_iter().find(|g| g.id == id).map(|g| Target { id: g.id, name: g.name })
    });
    let chosen = cp::load_settings(&at.data).map_or(true, |s| !s.tool_path.is_empty());
    Ok(PublishStatus { tool, problem, chosen, gateway, published: cp::published(&at) })
}

/// The program, the target gateway and the packages made so far. Starts nothing.
#[tauri::command]
pub async fn community_publish_status(app: AppHandle, state: State<'_, AppState>) -> Result<PublishStatus, String> {
    let avoid = root(&state)?;
    tauri::async_runtime::spawn_blocking(move || status(&app, avoid.as_deref())).await.map_err(internal)?
}

/// Lets the person choose `nexus-share` in the OS dialog (`clear` = false), or goes back to PATH (`clear` = true).
///
/// Security: the path comes from the dialog only; the file is checked and must answer like a `nexus-share` before it is
/// saved (CWE-426).
#[tauri::command]
pub async fn community_publish_tool(
    app: AppHandle,
    state: State<'_, AppState>,
    clear: bool,
) -> Result<PublishStatus, String> {
    let _busy = Busy::take()?;
    let avoid = root(&state)?;
    let picked = if clear {
        None
    } else {
        let Some(p) = app.dialog().file().set_title("Choose the nexus-share program").blocking_pick_file() else {
            return tauri::async_runtime::spawn_blocking(move || status(&app, avoid.as_deref()))
                .await
                .map_err(internal)?;
        };
        Some(p.into_path().map_err(|_| "that file cannot be used".to_string())?)
    };
    tauri::async_runtime::spawn_blocking(move || {
        let data = net::data_dir(&app)?;
        if let Some(p) = &picked {
            let real = cp::check_tool(p, avoid.as_deref()).map_err(|e| e.message())?;
            p2p_ide_core::store::ensure_dir(&data).map_err(|e| e.message().to_string())?;
            cp::probe_tool(&real, &data).map_err(|e| e.message())?;
        }
        cp::save_settings(&data, picked.as_deref()).map_err(|e| e.message())?;
        audit("community", if picked.is_some() { "publish_tool_chosen" } else { "publish_tool_cleared" });
        status(&app, avoid.as_deref())
    })
    .await
    .map_err(internal)?
}

/// Lets the person pick a folder, or files, of the open workspace; returns their relative paths (`.` for the whole
/// folder), empty when cancelled.
///
/// Security: paths are canonical and must be beneath the workspace root; the full path is not returned (CWE-22, CWE-200).
#[tauri::command]
pub async fn community_publish_pick(
    app: AppHandle,
    state: State<'_, AppState>,
    files: bool,
) -> Result<Vec<String>, String> {
    let root = root(&state)?.ok_or("open a folder first")?;
    let d = app.dialog().file().set_directory(&root);
    let picked = if files {
        d.set_title("Files to publish").blocking_pick_files().unwrap_or_default()
    } else {
        d.set_title("Folder to publish").blocking_pick_folder().into_iter().collect()
    };
    picked
        .into_iter()
        .map(|p| {
            let real = p.into_path().ok().and_then(|p| std::fs::canonicalize(p).ok());
            let rel = real.as_ref().and_then(|r| r.strip_prefix(&root).ok());
            let rel = rel.ok_or("choose something inside the open folder")?;
            let parts: Option<Vec<&str>> = rel.iter().map(|s| s.to_str()).collect();
            let rel = parts.ok_or("that name cannot be used")?.join("/");
            Ok(if rel.is_empty() { ".".to_string() } else { rel })
        })
        .collect()
}

/// Makes a signed draft and returns the review. An earlier draft is thrown away.
#[tauri::command]
pub async fn community_publish_review(
    app: AppHandle,
    state: State<'_, AppState>,
    form: PublishForm,
) -> Result<Review, String> {
    let ws = state.workspace.lock().map_err(internal)?.clone().ok_or("open a folder first")?;
    let _busy = Busy::take()?;
    if let Some(d) = DRAFT.lock().map_err(internal)?.take() {
        cp::discard(&d);
    }
    let at = places(&app)?;
    let out = tauri::async_runtime::spawn_blocking(move || {
        let tool = cp::find_tool(&at.data, Some(ws.root()))?;
        cp::review(&ws, &form, &tool, &at)
    })
    .await
    .map_err(internal)?;
    match out {
        Ok((r, d)) => {
            *DRAFT.lock().map_err(internal)? = Some(d);
            audit("community", if r.blocked { "publish_review_blocked" } else { "publish_reviewed" });
            Ok(r)
        }
        Err(e) => {
            audit("community", "publish_refused");
            Err(e.message())
        }
    }
}

/// Takes the kept draft when `id` names it.
fn take_draft(id: &str) -> Result<Option<Draft>, String> {
    let mut g = DRAFT.lock().map_err(internal)?;
    Ok(if g.as_ref().is_some_and(|d| d.id == id) { g.take() } else { None })
}

/// Moves the reviewed draft to its final folder. Only on the person's confirmation; nothing is sent anywhere.
#[tauri::command]
pub async fn community_publish_confirm(app: AppHandle, id: String) -> Result<Published, String> {
    let _busy = Busy::take()?;
    let at = places(&app)?;
    let draft = take_draft(&id)?.ok_or("this review is no longer current; review again")?;
    let (r, draft) =
        tauri::async_runtime::spawn_blocking(move || (cp::confirm(&draft, &at), draft)).await.map_err(internal)?;
    audit("community", if r.is_ok() { "package_made" } else { "package_refused" });
    r.map_err(|e: PublishError| {
        // Kept, so the person can still discard it or try again.
        if let Ok(mut g) = DRAFT.lock() {
            *g = Some(draft);
        }
        e.message()
    })
}

/// Throws the draft away.
#[tauri::command]
pub async fn community_publish_discard(id: String) -> Result<(), String> {
    if let Some(d) = take_draft(&id)? {
        cp::discard(&d);
    }
    Ok(())
}

/// Lists a finished package on the hub of the active gateway. Outward-facing: only from its own button.
///
/// * `cid` -- the package. * `gateway` -- the id of the gateway shown on the button.
///
/// Security: refused when the active gateway is not the one the person saw (a wrong-recipient guard); the gateway
/// address and key come from the saved gateway, never from the webview (CWE-918).
#[tauri::command]
pub async fn community_publish_list(app: AppHandle, cid: String, gateway: String) -> Result<(), String> {
    let _busy = Busy::take()?;
    let at = places(&app)?;
    let (client, id, _) = net::active_gateway(&app)?;
    if id != gateway {
        return Err("the active gateway changed; check the name on the button and press it again".into());
    }
    audit("community", "hub_listing_started");
    let r =
        tauri::async_runtime::spawn_blocking(move || cp::list_on_hub(&client, &at, &cid)).await.map_err(internal)?;
    audit("community", if r.is_ok() { "hub_listed" } else { "hub_listing_refused" });
    r.map_err(|e| e.message())
}
