//! exchange.rs -- the shell's commands for hand-offs with NEXUS (plan rows FQK-6, FQK-8, FQK-42;
//! docs/features/project-handoff.md).
//!
//! Purpose: lets the person write the open folder's Agent workspace board as a hand-off folder, and look at and import
//! one that NEXUS wrote. The formats, checks and merge rules are in `p2p_ide_core::{handoff, develop_exchange}`; this
//! file adds the pickers, the board of the open folder, and what waits between "look" and "do it".
//!
//! OPT-IN: only the Agent workspace view, itself off by default, calls these. Nothing runs without a click, nothing is
//! sent over a network, and no folder is watched.
//!
//! Trust boundaries: the picked folder or file is untrusted, whoever wrote it. The webview gives a project id, a folder
//! name and record ids; it never gives a path (CWE-73).
//!
//! Security controls:
//!   * Two steps each way. What is written is byte for byte what was shown; what is imported is the document that was
//!     read for the preview, not the file again (CWE-367).
//!   * An import is refused when the board changed since its preview, so no decision is applied to something the person
//!     did not see (CWE-362).
//!   * Secrets, personal paths and names are masked in every export (CWE-200, CWE-201).
//!   * Audit lines hold fixed words only (NIST AU-3, CWE-532).
//!
//! Dependencies: tauri, tauri-plugin-dialog, serde, p2p-ide-core.

use crate::{ade::store_and_key, audit, AppState};
use p2p_ide_core::ade::Actor;
use p2p_ide_core::develop_exchange::{self, Choices, ImportError, Report};
use p2p_ide_core::handoff::{self, Bundle, Opened};
use p2p_ide_core::{secret_redactor, store};
use serde::Serialize;
use serde_json::json;
use std::path::PathBuf;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

/// What waits for the person's second click. Each entry belongs to one board (its folder key).
#[derive(Default)]
pub struct Waiting {
    handoff: Option<(String, Bundle)>,
    import: Option<Import>,
}

#[derive(Clone)]
struct Import {
    key: String,
    /// The board's revision the preview was made from.
    rev: u64,
    opened: Opened,
    origin: String,
}

/// What an import would do, for the preview and as the result.
#[derive(Serialize)]
pub struct ImportView {
    report: Report,
    origin: String,
    /// Memory and plan files in the folder that this IDE checks but does not import.
    not_imported: usize,
}

fn internal<E>(_: E) -> String {
    "internal error".to_string()
}

fn waiting<'a>(state: &'a State<AppState>) -> Result<std::sync::MutexGuard<'a, Waiting>, String> {
    state.exchange.lock().map_err(internal)
}

/// Shows a system picker for a folder or a file. The path never reaches the webview.
fn pick(app: &AppHandle, title: &str, folder: bool) -> Result<Option<PathBuf>, String> {
    let dialog = app.dialog().file().set_title(title);
    let picked = if folder {
        dialog.blocking_pick_folder()
    } else {
        dialog.add_filter("NEXUS Develop export", &["json"]).blocking_pick_file()
    };
    picked.map(|p| p.into_path().map_err(|_| "that place cannot be used".to_string())).transpose()
}

/// Prepares the hand-off of the open folder's board for NEXUS project `project_id` and returns its files' full text and
/// what was masked. Writes no file; the id is remembered on the board as the project it is shared with.
#[tauri::command]
pub async fn ade_handoff_preview(
    app: AppHandle,
    state: State<'_, AppState>,
    project_id: String,
) -> Result<Bundle, String> {
    let (store, key) = store_and_key(&app, &state)?;
    let board = key.clone();
    let made = tauri::async_runtime::spawn_blocking(move || -> Result<Bundle, String> {
        let say = |e: p2p_ide_core::ade::AdeError| e.message().to_string();
        if store.load(&board).map_err(say)?.develop_project != project_id {
            store.act(&board, Actor::Person, "developLink", &json!({"project": project_id})).map_err(say)?;
        }
        let b = store.load(&board).map_err(say)?;
        handoff::bundle(&b, &project_id, &secret_redactor::local_names()).map_err(|e| e.0.to_string())
    })
    .await
    .map_err(internal)?;
    audit("ade_handoff", if made.is_ok() { "previewed" } else { "refused" });
    let made = made?;
    waiting(&state)?.handoff = Some((key, made.clone()));
    Ok(made)
}

/// Writes the hand-off that was shown last as `<name>.nexus-handoff` into a folder the person picks. Returns the new
/// folder's name, or `None` when the person closes the picker.
#[tauri::command]
pub async fn ade_handoff_write(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
) -> Result<Option<String>, String> {
    if !handoff::slug_ok(&name) {
        return Err("the name may only have a-z, 0-9 and -".into());
    }
    let (_, key) = store_and_key(&app, &state)?;
    // SECURITY: exactly the shown texts, and only for the folder that is still open.
    let shown = waiting(&state)?.handoff.clone().filter(|(k, _)| *k == key);
    let (_, bundle) = shown.ok_or("look at the hand-off first")?;
    let Some(parent) = pick(&app, "Folder for the hand-off", true)? else { return Ok(None) };
    let r = tauri::async_runtime::spawn_blocking(move || bundle.write(&parent, &name)).await.map_err(internal)?;
    audit("ade_handoff", if r.is_ok() { "written" } else { "not_written" });
    let written = r.map_err(|e| e.0.to_string())?;
    waiting(&state)?.handoff = None;
    Ok(Some(written))
}

/// Opens a hand-off folder (`folder` = true) or a single NEXUS Develop export file, checks it and says what an import
/// would add, change and delete. The board stays as it is. `None` when the person closes the picker.
#[tauri::command]
pub async fn ade_import_open(
    app: AppHandle,
    state: State<'_, AppState>,
    folder: bool,
) -> Result<Option<ImportView>, String> {
    let (store, key) = store_and_key(&app, &state)?;
    let title = if folder { "Open a .nexus-handoff folder" } else { "Open a NEXUS Develop export" };
    let Some(path) = pick(&app, title, folder)? else { return Ok(None) };
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<(Import, Report), String> {
        let opened =
            if folder { handoff::read(&path) } else { handoff::read_export(&path) }.map_err(|e| e.0.to_string())?;
        let now = store::now_s();
        let origin = develop_exchange::origin(&opened.name, now);
        let mut copy = store.load(&key).map_err(|e| e.message().to_string())?;
        let rev = copy.rev;
        let names = secret_redactor::local_names();
        let report = develop_exchange::import(&mut copy, &opened.board, &origin, &Choices::default(), &names, now);
        Ok((Import { key, rev, opened, origin }, report.map_err(|e| e.0)?))
    })
    .await
    .map_err(internal)?;
    audit("ade_import", if r.is_ok() { "previewed" } else { "refused" });
    let (import, report) = r?;
    let view = ImportView { report, origin: import.origin.clone(), not_imported: import.opened.not_imported };
    waiting(&state)?.import = Some(import);
    Ok(Some(view))
}

/// Imports the document that was shown last, with the person's picks for records that exist on both sides and for
/// deletions. All or nothing.
#[tauri::command]
pub async fn ade_import_apply(
    app: AppHandle,
    state: State<'_, AppState>,
    choices: Choices,
) -> Result<ImportView, String> {
    let (store, key) = store_and_key(&app, &state)?;
    let shown = waiting(&state)?.import.clone().filter(|i| i.key == key);
    let import = shown.ok_or("open the hand-off again")?;
    let r = tauri::async_runtime::spawn_blocking(move || {
        let report = store.change(&key, |b| {
            // SECURITY: the picks were made for the board as it was shown (CWE-367).
            if b.rev != import.rev {
                return Err(ImportError("the board changed since you looked; open the hand-off again".into()));
            }
            let names = secret_redactor::local_names();
            develop_exchange::import(b, &import.opened.board, &import.origin, &choices, &names, store::now_s())
        })?;
        Ok(ImportView { report, origin: import.origin, not_imported: import.opened.not_imported })
    })
    .await
    .map_err(internal)?;
    audit("ade_import", if r.is_ok() { "applied" } else { "not_applied" });
    let view = r.map_err(|e: ImportError| e.0)?;
    waiting(&state)?.import = None;
    Ok(view)
}
