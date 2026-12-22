//! memory.rs -- the shell's commands for repository notes (plan SHP-5, docs/features/repository-memory.md).
//!
//! Purpose: list, read, add, edit, delete and search the Markdown notes of the open folder's repository (shared by all
//! its worktrees), set whether the chat assistant gets them and with which two budgets, show exactly what a turn would
//! send, and accept or reject the notes the assistant proposed. All rules are in p2p_ide_core::repo_memory.
//!
//! Trust boundaries: names, text, queries and ids come from the webview (allow-listed, cleaned and capped in the
//! core). Note text was typed by the person, proposed by a model or changed on disk by another program: the webview
//! shows it as text only (CWE-79). The store folder is derived here from the app's data folder and the open folder's
//! repository; the webview never names a folder or a repository (CWE-22, CWE-73).
//!
//! Security controls:
//!   * Every command works on the open folder's repository only: no repository, no read (the unscoped read the plan
//!     row forbids cannot be asked for).
//!   * A note the assistant proposed is written only by `memory_accept`, which the person triggers (OWASP LLM06,
//!     NIST AC-3); the assistant has no tool that reaches any command here.
//!   * Audit lines with fixed words only, never names or text (NIST AU-3, CWE-117, CWE-532).
//!
//! Dependencies: tauri, serde, p2p-ide-core.

use crate::scm::{blocking, workspace};
use crate::{audit, AppState};
use p2p_ide_core::repo_memory::{
    Budgets, Hit, MemError, Memory, NoteInfo, NoteText, Proposal, Settings, TurnNotes, MAX_BUDGET, MAX_HITS, MAX_NOTES,
    MAX_NOTE_BYTES,
};
use serde::Serialize;
use tauri::{AppHandle, State};

/// The note store of the open folder's repository.
pub(crate) fn memory(app: &AppHandle, state: &State<AppState>) -> Result<Memory, String> {
    Memory::for_workspace(&crate::net::data_dir(app)?, &workspace(state)?).map_err(msg)
}

fn msg(e: MemError) -> String {
    match e {
        MemError::BadName | MemError::BadScope | MemError::NoScope => audit("refused", "memory_input"),
        MemError::Secret => audit("refused", "memory_secret"),
        _ => {}
    }
    e.message().to_string()
}

/// Everything the panel shows.
#[derive(Serialize)]
pub struct MemoryView {
    notes: Vec<NoteInfo>,
    /// Notes the assistant proposed, waiting for the person.
    proposals: Vec<Proposal>,
    settings: Settings,
    max_notes: usize,
    max_note_bytes: usize,
    max_budget: usize,
}

/// The notes, the waiting proposals and the settings of the open repository.
#[tauri::command]
pub async fn memory_list(app: AppHandle, state: State<'_, AppState>) -> Result<MemoryView, String> {
    let mem = memory(&app, &state)?;
    let proposals = state.note_proposals.lock().map_err(|_| "internal error".to_string())?.views(mem.scope());
    blocking(move || {
        Ok(MemoryView {
            notes: mem.list().map_err(msg)?,
            proposals,
            settings: mem.settings(),
            max_notes: MAX_NOTES,
            max_note_bytes: MAX_NOTE_BYTES,
            max_budget: MAX_BUDGET,
        })
    })
    .await
}

/// One note's text and version.
#[tauri::command]
pub async fn memory_read(app: AppHandle, state: State<'_, AppState>, name: String) -> Result<NoteText, String> {
    let mem = memory(&app, &state)?;
    blocking(move || mem.read(&name).map_err(msg)).await
}

/// Saves a note the person wrote. `base_version` is the version that was loaded (`None` makes a new note).
#[tauri::command]
pub async fn memory_save(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    text: String,
    base_version: Option<String>,
) -> Result<NoteInfo, String> {
    let mem = memory(&app, &state)?;
    let saved = blocking(move || mem.save(&name, &text, base_version.as_deref()).map_err(msg)).await?;
    audit("memory", "saved");
    Ok(saved)
}

/// Deletes a note (the person clicked twice), if it still has the version the person saw.
#[tauri::command]
pub async fn memory_delete(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    base_version: String,
) -> Result<(), String> {
    let mem = memory(&app, &state)?;
    blocking(move || mem.delete(&name, &base_version).map_err(msg)).await?;
    audit("memory", "deleted");
    Ok(())
}

/// Searches the open repository's notes.
#[tauri::command]
pub async fn memory_search(app: AppHandle, state: State<'_, AppState>, query: String) -> Result<Vec<Hit>, String> {
    let mem = memory(&app, &state)?;
    blocking(move || mem.search(&query, MAX_HITS).map_err(msg)).await
}

/// Sets whether the chat assistant gets the notes, and the two budgets (clamped in the core).
#[tauri::command]
pub async fn memory_settings_set(
    app: AppHandle,
    state: State<'_, AppState>,
    assistant: bool,
    index_chars: usize,
    recall_chars: usize,
) -> Result<Settings, String> {
    let mem = memory(&app, &state)?;
    let s = Settings { assistant, budgets: Budgets { index_chars, recall_chars } };
    let saved = blocking(move || mem.set_settings(s).map_err(msg)).await?;
    // The person's consent to send notes with each turn is a security-relevant choice (NIST AU-2).
    audit("memory", if saved.assistant { "assistant_on" } else { "assistant_off" });
    Ok(saved)
}

/// Exactly what a turn with the message `query` would add in front of it, with the saved budgets; `None` when no
/// note would be sent. Works with the switch off too, so the person can look before turning it on.
#[tauri::command]
pub async fn memory_preview(
    app: AppHandle,
    state: State<'_, AppState>,
    query: String,
) -> Result<Option<TurnNotes>, String> {
    let mem = memory(&app, &state)?;
    blocking(move || mem.turn_notes(&query, mem.settings().budgets).map_err(msg)).await
}

/// Saves one proposed note (the person pressed Accept).
///
/// Security: this is the only way an assistant's note reaches the disk; only the proposal's own random id, and only in
/// the repository it was proposed for (OWASP LLM06, CWE-639).
#[tauri::command]
pub fn memory_accept(app: AppHandle, state: State<AppState>, id: String) -> Result<NoteInfo, String> {
    let mem = memory(&app, &state)?;
    let mut p = state.note_proposals.lock().map_err(|_| "internal error".to_string())?;
    let saved = p.accept(&mem, &id).map_err(msg)?;
    audit("memory", "proposal_accepted");
    Ok(saved)
}

/// Drops one proposed note (the person pressed Reject).
#[tauri::command]
pub fn memory_reject(state: State<AppState>, id: String) -> Result<(), String> {
    if state.note_proposals.lock().map_err(|_| "internal error".to_string())?.reject(&id) {
        audit("memory", "proposal_rejected");
    }
    Ok(())
}
