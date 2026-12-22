//! review.rs -- the shell's commands for line-anchored review notes in the diff review (plan SHP-6,
//! docs/features/review-notes.md).
//!
//! Purpose: keeps ONE review (p2p_ide_core::review_notes::Review) for the open folder in the window's state; the
//! person adds, edits and removes numbered notes on diff lines or whole files and turns the new or edited ones into a
//! single prompt for the Agent chat. A new folder starts a new, empty review (main.rs `pick_folder`).
//!
//! Delivery: the shell decides it from what it knows about the chat's agent turn (`review_notes::delivery`):
//!   * no turn running and no approval card waiting -> `now`: the prompt goes into the chat's message box; the person
//!     still presses Send (nothing is sent to a model by this command);
//!   * a turn running -> `when_idle`: the batch is held; the person may withdraw it, or put it in the box once the
//!     answer has finished (`review_notes_delivered`);
//!   * an approval card waiting for the person -> `copy_only`: never typed anywhere, the webview offers Copy, so a
//!     review batch can never be taken as the answer to a run or tool approval (NIST AC-3).
//!
//! Trust boundaries: paths, quoted lines and note text come from the webview (the quoted line from a file an agent
//! may have written). The core allow-lists the path (CWE-22), cleans and caps text (CWE-20, CWE-117, CWE-400) and
//! fences the quote in the prompt (OWASP LLM01). The webview renders everything as React text (CWE-79).
//!
//! Security controls: fixed-word audit lines only, never note text or paths (NIST AU-3, CWE-532); the folder's display
//! name, never its full path, goes into the prompt (CWE-200).
//!
//! Dependencies: tauri, serde, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::review_notes::{self, AgentState, Delivery, Note, Review, Side};
use serde::Serialize;
use std::sync::atomic::Ordering;
use tauri::State;

/// The review as the webview shows it.
#[derive(Serialize)]
pub struct ReviewView {
    notes: Vec<Note>,
    /// "Send to agent", "Send 2 new" or "Resend all" (from the core).
    send_label: String,
    /// Note numbers held for a busy agent (empty: nothing held).
    pending: Vec<u32>,
}

/// A send: the prompt, how to deliver it, and the review after the send.
#[derive(Serialize)]
pub struct SendView {
    prompt: String,
    delivery: Delivery,
    review: ReviewView,
}

fn view(r: &Review) -> ReviewView {
    ReviewView { notes: r.notes.clone(), send_label: r.send_label(), pending: r.pending.clone() }
}

/// Runs `f` on the open folder's review and returns the view after it. Errors when no folder is open.
fn with_review<T>(
    state: &State<AppState>,
    f: impl FnOnce(&mut Review) -> Result<T, review_notes::NoteError>,
) -> Result<(T, ReviewView), String> {
    if state.workspace.lock().map_err(|_| "internal error".to_string())?.is_none() {
        return Err("open a folder first".into());
    }
    let mut r = state.review.lock().map_err(|_| "internal error".to_string())?;
    let out = f(&mut r).map_err(|e| e.message().to_string())?;
    Ok((out, view(&r)))
}

/// What the chat's agent is doing, as this window knows it.
///
/// Security: an approval card waiting wins over "busy", so notes are never typed while the agent waits on the person.
fn agent_state(state: &State<AppState>) -> AgentState {
    let asking = state.run_decision.lock().map(|d| d.is_some()).unwrap_or(true);
    if asking {
        AgentState::AskingPerson
    } else if state.chat_busy.load(Ordering::SeqCst) {
        AgentState::Busy
    } else {
        AgentState::Idle
    }
}

/// The open folder's notes and the send button's label.
#[tauri::command]
pub fn review_notes_list(state: State<AppState>) -> Result<ReviewView, String> {
    with_review(&state, |_| Ok(())).map(|(_, v)| v)
}

/// Adds a note. `line` is 1-based on `side` (ignored for `file`); `quote` is the line as shown in the diff.
#[tauri::command]
pub fn review_note_add(
    state: State<AppState>,
    path: String,
    line: Option<u32>,
    side: Side,
    quote: String,
    text: String,
) -> Result<ReviewView, String> {
    let out = with_review(&state, |r| r.add(&path, line, side, &quote, &text)).map(|(_, v)| v);
    if out.is_err() {
        audit("review-note", "add_refused");
    }
    out
}

/// Changes a note's text (a sent note goes out again with the next send).
#[tauri::command]
pub fn review_note_edit(state: State<AppState>, n: u32, text: String) -> Result<ReviewView, String> {
    with_review(&state, |r| r.edit(n, &text)).map(|(_, v)| v)
}

/// Removes one note.
#[tauri::command]
pub fn review_note_remove(state: State<AppState>, n: u32) -> Result<ReviewView, String> {
    with_review(&state, |r| r.remove(n)).map(|(_, v)| v)
}

/// Removes every sent, unedited note.
#[tauri::command]
pub fn review_notes_clear_sent(state: State<AppState>) -> Result<ReviewView, String> {
    with_review(&state, |r| {
        r.clear_sent();
        Ok(())
    })
    .map(|(_, v)| v)
}

/// Builds the prompt from the new or edited notes and decides its delivery (see the module comment).
#[tauri::command]
pub fn review_notes_send(state: State<AppState>) -> Result<SendView, String> {
    let name = state
        .workspace
        .lock()
        .map_err(|_| "internal error".to_string())?
        .as_ref()
        .map(|w| w.name())
        .ok_or_else(|| "open a folder first".to_string())?;
    let how = review_notes::delivery(agent_state(&state));
    let (prompt, review) = with_review(&state, |r| r.send(&name, how))?;
    audit(
        "review-note",
        match how {
            Delivery::Now => "sent",
            Delivery::WhenIdle => "held",
            Delivery::CopyOnly => "copy_only",
        },
    );
    Ok(SendView { prompt, delivery: how, review })
}

/// The held batch was put in the chat's message box after the answer finished: mark it sent. Refused while a turn
/// is still running or an approval card waits (the batch stays held).
#[tauri::command]
pub fn review_notes_delivered(state: State<AppState>) -> Result<ReviewView, String> {
    if agent_state(&state) != AgentState::Idle {
        return Err("the agent is still busy; wait for its answer or withdraw the notes".into());
    }
    with_review(&state, |r| {
        r.deliver_pending();
        Ok(())
    })
    .map(|(_, v)| v)
}

/// Takes a held batch back so its notes can be edited.
#[tauri::command]
pub fn review_notes_withdraw(state: State<AppState>) -> Result<ReviewView, String> {
    with_review(&state, |r| {
        r.withdraw();
        Ok(())
    })
    .map(|(_, v)| v)
}
