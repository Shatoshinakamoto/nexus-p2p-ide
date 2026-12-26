//! ade.rs -- the shell's Agent workspace commands (roadmap HX-3/HX-4/HX-6, docs/features/ade-board.md).
//!
//! Purpose: lets the opt-in Agent workspace view read and change the open folder's ADE board, apply ```ade blocks
//! from an assistant reply as the *model* actor, and show an Open VSX extension's detail before install.
//! The work is done by `p2p_ide_core::ade` and `p2p_ide_core::ext_detail`; this file adds the data folder, the
//! folder key and audit lines.
//!
//! OPT-IN: the view calls these only after the person turns on "Agent workspace" (default off); nothing else calls
//! them. Remove the module and its handler lines in main.rs to remove the feature.
//!
//! Trust boundaries: action names and payloads are webview input; the core allow-lists and caps them. The board
//! file is named by the folder key (16 hex from SHA-256 of the path), never by webview text (CWE-22).
//!
//! Security controls:
//!   * `ade_act` acts as the person (it is only bound to the person's clicks in the view); `ade_apply_reply` always
//!     acts as the model, so text inside a model reply can never use a person-only action (NIST AC-6, OWASP LLM01).
//!   * Audit lines carry fixed words and the allow-listed action name only, never titles or bodies (NIST AU-3,
//!     CWE-117, CWE-532).
//!   * Board IO runs on the blocking pool; one change at a time via the core's atomic write.
//!
//! Dependencies: tauri, serde_json, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::ade::{self, Actor, AdeStore, Board};
use p2p_ide_core::ext_detail::{self, Detail};
use p2p_ide_core::extensions;
use p2p_ide_core::workspace::Workspace;
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, State};

const ACTIONS: [&str; 21] = [
    "itemAdd",
    "itemMove",
    "itemLinkCheck",
    "itemRemove",
    "noteAdd",
    "checkAdd",
    "checkRemove",
    "checkApprove",
    "checkRecord",
    "instructionsSet",
    "creditAdd",
    "creditConfirm",
    "creditRemove",
    // OMS-I3: structured files of an item; OMS-I4: spec-change cards.
    "itemLinkFile",
    "itemUnlinkFile",
    "fileWritten",
    "specSet",
    "specTaskAdd",
    "specTaskSet",
    "specDecide",
    "specArchive",
];

fn store_and_key(app: &AppHandle, state: &State<AppState>) -> Result<(AdeStore, String), String> {
    let key = {
        let guard = state.workspace.lock().map_err(|_| "internal error".to_string())?;
        guard.as_ref().ok_or_else(|| "open a folder first".to_string())?.key()
    };
    Ok((AdeStore::new(crate::net::data_dir(app)?.join("ade")), key))
}

/// The open folder, to look at an item's linked files on disk when it is to be closed (OMS-I3).
fn folder(state: &State<AppState>) -> Result<Workspace, String> {
    state
        .workspace
        .lock()
        .map_err(|_| "internal error".to_string())?
        .clone()
        .ok_or_else(|| "open a folder first".into())
}

/// The open folder's board, for the assistant's turn.
pub(crate) fn board(app: &AppHandle, state: &State<AppState>) -> Result<Board, String> {
    let (store, key) = store_and_key(app, state)?;
    store.load(&key).map_err(|e| e.message().to_string())
}

/// Maps an action name to a fixed audit word (the name itself is allow-listed, but this keeps logs closed).
fn audit_word(action: &str) -> &'static str {
    ACTIONS.iter().find(|a| **a == action).copied().unwrap_or("unknown")
}

/// The open folder's board (an empty board when there is none yet).
#[tauri::command]
pub async fn ade_get(app: AppHandle, state: State<'_, AppState>) -> Result<Board, String> {
    let (store, key) = store_and_key(&app, &state)?;
    tauri::async_runtime::spawn_blocking(move || store.load(&key))
        .await
        .map_err(|_| "internal error".to_string())?
        .map_err(|e| e.message().to_string())
}

/// One action by the person (bound to clicks in the Agent workspace view).
#[tauri::command]
pub async fn ade_act(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
    payload: Value,
) -> Result<Value, String> {
    let (store, key) = store_and_key(&app, &state)?;
    let word = audit_word(&action);
    let ws = folder(&state)?;
    let clean = move |f: &str| ade::clean_on_disk(&ws, f);
    let r =
        tauri::async_runtime::spawn_blocking(move || store.act_with(&key, Actor::Person, &action, &payload, &clean))
            .await
            .map_err(|_| "internal error".to_string())?;
    match r {
        Ok((v, _rev)) => {
            audit("ade_person", word);
            Ok(v)
        }
        Err(e) => {
            audit("ade_refused", word);
            Err(e.message().to_string())
        }
    }
}

#[derive(Serialize)]
pub struct BlockResult {
    action: String,
    ok: bool,
    message: String,
}

/// Applies the ```ade blocks of one assistant reply, always as the model. Returns one result per block.
#[tauri::command]
pub async fn ade_apply_reply(
    app: AppHandle,
    state: State<'_, AppState>,
    reply: String,
) -> Result<Vec<BlockResult>, String> {
    // SECURITY: bound the input before parsing (CWE-400).
    if reply.len() > 256 * 1024 {
        return Err("that reply is too long".into());
    }
    let (store, key) = store_and_key(&app, &state)?;
    let ws = folder(&state)?;
    let clean = move |f: &str| ade::clean_on_disk(&ws, f);
    tauri::async_runtime::spawn_blocking(move || {
        ade::model_blocks(&reply)
            .into_iter()
            .map(|(action, p)| {
                let word = audit_word(&action);
                // SECURITY: the actor is fixed here, never taken from the reply or the webview.
                match store.act_with(&key, Actor::Model, &action, &p, &clean) {
                    Ok(_) => {
                        audit("ade_model", word);
                        BlockResult { action: word.into(), ok: true, message: String::new() }
                    }
                    Err(e) => {
                        audit("ade_model_refused", word);
                        BlockResult { action: word.into(), ok: false, message: e.message().into() }
                    }
                }
            })
            .collect()
    })
    .await
    .map_err(|_| "internal error".to_string())
}

/// The Open VSX detail of `namespace.name` (latest), as plain text, for the Extensions view.
#[tauri::command]
pub async fn ext_detail(namespace: String, name: String) -> Result<Detail, String> {
    tauri::async_runtime::spawn_blocking(move || ext_detail::fetch(&extensions::real_get(), &namespace, &name))
        .await
        .map_err(|_| "internal error".to_string())?
        .map_err(|e| e.message())
}

/// The open folder's board in NEXUS Develop's record shape for Develop project `project_id` (roadmap I8e). Read-only;
/// approvals are never exported (see `p2p_ide_core::ade::export_develop`).
#[tauri::command]
pub async fn ade_export_develop(
    app: AppHandle,
    state: State<'_, AppState>,
    project_id: String,
) -> Result<Value, String> {
    let (store, key) = store_and_key(&app, &state)?;
    let r = tauri::async_runtime::spawn_blocking(move || {
        store.load(&key).and_then(|b| ade::export_develop(&b, &project_id))
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    audit("ade_export", if r.is_ok() { "develop" } else { "refused" });
    r.map_err(|e| e.message().to_string())
}

/// Takes a Develop export (`develop-export/v1`) into the open folder's board, by the person's click (roadmap OMS-I4).
/// Returns how many records were added and how many were already here. The core checks everything and takes all or
/// nothing; approvals never come in (see `p2p_ide_core::ade::import_develop`).
#[tauri::command]
pub async fn ade_import_develop(
    app: AppHandle,
    state: State<'_, AppState>,
    text: String,
) -> Result<(usize, usize), String> {
    let (store, key) = store_and_key(&app, &state)?;
    let r = tauri::async_runtime::spawn_blocking(move || store.import_develop(&key, &text))
        .await
        .map_err(|_| "internal error".to_string())?;
    audit("ade_import", if r.is_ok() { "develop" } else { "refused" });
    r.map_err(|e| e.message().to_string())
}

/// Runs one approved check of the Agent workspace on the runner the person picked (`gateway`, `local-os` or
/// `container`, roadmap HX-10) and records pass or fail on the board. Started only by the person's click.
///
/// Security: refuses a check whose command does not match the digest the person approved (CWE-345); the run uses
/// the same checked request, runners and one-at-a-time flag as Run and test (no shell, argv only, CWE-78); the result
/// is recorded with the digest of the command that ran, so a check changed during the run is not marked passed
/// (CWE-367). Audit lines name fixed words only.
#[tauri::command]
pub async fn ade_check_run(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    runner: String,
    image: Option<String>,
) -> Result<p2p_ide_core::runner::RunResult, String> {
    let (store, key) = store_and_key(&app, &state)?;
    let board = {
        let (s, k) = (AdeStore::new(store.dir().to_path_buf()), key.clone());
        tauri::async_runtime::spawn_blocking(move || s.load(&k)).await.map_err(|_| "internal error".to_string())?
    }
    .map_err(|e| e.message().to_string())?;
    let check = board.checks.iter().find(|c| c.id == id).ok_or("that record does not exist")?.clone();
    let digest = ade::digest(&check.argv, &check.workdir);
    if check.approved != digest {
        audit("ade_check", "not_approved");
        return Err("approve this check's command first".into());
    }
    let ws = state.workspace.lock().map_err(|_| "internal error".to_string())?.clone().ok_or("open a folder first")?;
    let input = p2p_ide_core::runner::RunInput {
        kind: "command".into(),
        argv: check.argv.clone(),
        cwd: check.workdir.clone(),
        ..Default::default()
    };
    let req = p2p_ide_core::runner::check(&ws, &input).map_err(str::to_string)?;
    let mut run = crate::run::run_on(&app, &state, &runner, image.as_deref().unwrap_or("python"), None)?;
    let busy = crate::run::RunBusy::take(&state.sync_busy)?;
    audit("ade_check", "started");
    tauri::async_runtime::spawn_blocking(move || {
        let _busy = busy;
        let result = run(&req, &mut |_| {})?;
        let payload = serde_json::json!({"id": check.id, "passed": result.ok(), "digest": digest});
        store.act(&key, Actor::Person, "checkRecord", &payload).map_err(|e| e.message().to_string())?;
        audit("ade_check", if result.ok() { "passed" } else { "failed" });
        Ok(result)
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

/// Browses Open VSX by text, category and sort, one page at a time (roadmap HX-7). Arguments are allow-listed in the
/// core (`ext_detail::browse`); only open-vsx.org is contacted.
#[tauri::command]
pub async fn ext_browse(
    query: String,
    category: String,
    sort: String,
    offset: usize,
) -> Result<Vec<extensions::Summary>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ext_detail::browse(&extensions::real_get(), &query, &category, &sort, offset)
    })
    .await
    .map_err(|_| "internal error".to_string())?
    .map_err(|e| e.message())
}

/// Offline search suggestions for the open folder from the file types in its root and first-level folders
/// (roadmap HX-7). Reads names only, through the workspace handle (no content, nothing sent).
#[tauri::command]
pub fn ext_recommend(state: State<AppState>) -> Result<Vec<&'static str>, String> {
    let guard = state.workspace.lock().map_err(|_| "internal error".to_string())?;
    let Some(ws) = guard.as_ref() else { return Ok(vec![]) };
    let mut exts: Vec<String> = vec![];
    let visit = |rel: &str, depth: u8, exts: &mut Vec<String>, dirs: &mut Vec<String>| {
        if let Ok(l) = ws.list_dir(rel) {
            for e in l.entries.iter().take(500) {
                match e.kind {
                    p2p_ide_core::EntryKind::Dir
                        if depth == 0 && !e.name.starts_with('.') && e.name != "node_modules" && e.name != "target" =>
                    {
                        dirs.push(e.rel.clone())
                    }
                    p2p_ide_core::EntryKind::File => {
                        let low = e.name.to_ascii_lowercase();
                        let ext = if low == "dockerfile" {
                            "dockerfile".to_string()
                        } else {
                            low.rsplit_once('.').map(|(_, x)| x.to_string()).unwrap_or_default()
                        };
                        if !ext.is_empty() && exts.len() < 2000 {
                            exts.push(ext);
                        }
                    }
                    _ => {}
                }
            }
        }
    };
    let mut dirs = vec![];
    visit("", 0, &mut exts, &mut dirs);
    for d in dirs.iter().take(50) {
        visit(d, 1, &mut exts, &mut vec![]);
    }
    // Most common types first.
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for e in exts {
        *counts.entry(e).or_default() += 1;
    }
    let mut by: Vec<(String, usize)> = counts.into_iter().collect();
    by.sort_by_key(|a| std::cmp::Reverse(a.1));
    let names: Vec<&str> = by.iter().map(|(e, _)| e.as_str()).collect();
    Ok(ext_detail::recommend(&names))
}

/// Installs a `.vsix` the person picks in the OS file dialog (roadmap HX-8). The path never comes from the webview.
/// `allow_code` is the person's second confirmation that they trust a file whose extension runs code; without it
/// only declarative extensions (themes, grammars, snippets) install. One install at a time, shared with Open VSX
/// installs. Audit: fixed words only.
#[tauri::command]
pub async fn ext_install_local(
    app: AppHandle,
    state: State<'_, AppState>,
    allow_code: bool,
) -> Result<Option<extensions::Installed>, String> {
    use std::io::Read;
    use std::sync::atomic::Ordering;
    use tauri_plugin_dialog::DialogExt;
    let Some(picked) = app
        .dialog()
        .file()
        .set_title("Install extension from file")
        .add_filter("VS Code extension", &["vsix"])
        .blocking_pick_file()
    else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(|_| "that file cannot be read".to_string())?;
    // SECURITY: one install at a time (CWE-400).
    if state.ext_busy.swap(true, Ordering::SeqCst) {
        return Err("another extension is being installed; wait for it to finish".into());
    }
    let dir = crate::net::data_dir(&app).map(|d| d.join("extensions"));
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<extensions::Installed, String> {
        let dir = dir?;
        // SECURITY: a regular file of at most 50 MiB, read through a capped reader (CWE-400, CWE-59).
        let meta = std::fs::symlink_metadata(&path).map_err(|_| "that file cannot be read".to_string())?;
        if !meta.is_file() || meta.len() > 50 << 20 {
            return Err("pick a .vsix file of at most 50 MiB".into());
        }
        let mut bytes = vec![];
        std::fs::File::open(&path)
            .and_then(|f| f.take((50 << 20) + 1).read_to_end(&mut bytes))
            .map_err(|_| "that file cannot be read".to_string())?;
        extensions::ExtStore::new(dir).install_local(&bytes, allow_code).map_err(|e| match e {
            extensions::ExtError::BadInput => {
                "this extension runs code; tick \"I trust this file\" to install it".to_string()
            }
            other => other.message(),
        })
    })
    .await
    .map_err(|_| "internal error".to_string());
    state.ext_busy.store(false, Ordering::SeqCst);
    let r = r?;
    audit("extension", if r.is_ok() { "installed_from_file" } else { "refused_from_file" });
    r.map(Some)
}
