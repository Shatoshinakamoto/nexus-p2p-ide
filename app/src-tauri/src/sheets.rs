//! sheets.rs -- the shell's commands for `.nxs` sheets, page previews and file checkers (roadmap OMS-I1 to I3,
//! docs/features/sheets-and-checkers.md).
//!
//! Purpose: passes the editor's text to p2p_ide_core::sheets and ::checkers and returns what they say. A grid edit comes
//! back as text, which the editor takes as an ordinary edit; saving goes through `write_file` like always.
//! Trust boundary: every argument from the webview is untrusted. Security: nothing here writes or runs anything; texts
//! are capped before work starts (CWE-400); other files are read only by the core, confined to the open folder and
//! without private names (CWE-22, CWE-200). Work runs off the UI thread. Dependencies: tauri, serde_json, p2p-ide-core.

use crate::AppState;
use p2p_ide_core::checkers::{self, OnDisk, Problem};
use p2p_ide_core::sheets::{self, Edit, Page};
use p2p_ide_core::store;
use serde_json::Value;
use std::collections::HashMap;
use tauri::State;

/// Most open sheets sent with one preview, and most files of one [`files_check`].
const MAX_OPEN: usize = 64;

/// Runs `f` off the UI thread.
async fn work<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| "internal error".to_string())
}

/// SECURITY: refuse a text that no checker reads anyway, before it is copied to a worker (CWE-400).
fn sized(text: &str) -> Result<(), String> {
    if text.len() > checkers::MAX_BYTES {
        return Err("that file is too large for this".into());
    }
    Ok(())
}

/// Everything in the sheets of `text` as `nxs-book-v1` (docs/files/nxs-book-json.md).
#[tauri::command]
pub async fn sheet_book(text: String) -> Result<Value, String> {
    sized(&text)?;
    work(move || sheets::book(&text)).await
}

/// The text with one grid edit; a calculated cell is refused.
#[tauri::command]
pub async fn sheet_edit(text: String, edit: Edit) -> Result<String, String> {
    sized(&text)?;
    work(move || sheets::change(&text, &edit)).await?
}

/// The Markdown page `rel` with its `{{ }}` places filled. `open` holds the texts of open sheets by path.
#[tauri::command]
pub async fn page_preview(
    state: State<'_, AppState>,
    rel: String,
    text: String,
    open: HashMap<String, String>,
) -> Result<Page, String> {
    sized(&text)?;
    if open.len() > MAX_OPEN {
        return Err("too many open sheets".into());
    }
    open.values().try_for_each(|t| sized(t))?;
    let ws = state.workspace.lock().map_err(|_| "internal error".to_string())?.clone().ok_or("open a folder first")?;
    ws.check_rel(&rel).map_err(|e| e.message().to_string())?;
    work(move || sheets::page(&ws, &rel, &text, &open, &sheets::date(store::now_s()))).await
}

/// What the checker of the file `rel` says about `text`; null when no checker covers it.
#[tauri::command]
pub async fn file_check(rel: String, text: String) -> Result<Option<Vec<Problem>>, String> {
    // First the name: a large log or program file has no checker, so its size is not a problem.
    if checkers::checker_for(&rel).is_none() {
        return Ok(None);
    }
    sized(&text)?;
    work(move || checkers::check_text(&rel, &text)).await
}

/// The problems of files as they are on disk, for the files of a board item. Null when the file is gone; a file that
/// can't be read or has no checker is left out.
#[tauri::command]
pub async fn files_check(
    state: State<'_, AppState>,
    rels: Vec<String>,
) -> Result<HashMap<String, Option<Vec<Problem>>>, String> {
    if rels.len() > MAX_OPEN {
        return Err("too many files".into());
    }
    let ws = state.workspace.lock().map_err(|_| "internal error".to_string())?.clone().ok_or("open a folder first")?;
    work(move || {
        rels.into_iter()
            .filter_map(|rel| match checkers::on_disk(&ws, &rel) {
                OnDisk::Checked(p) => Some((rel, Some(p))),
                OnDisk::Gone => Some((rel, None)),
                OnDisk::Unknown => None,
            })
            .collect()
    })
    .await
}
