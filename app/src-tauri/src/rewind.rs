//! rewind.rs -- the shell's commands for rewinding a stopped chat and forking from a response (plan SHP-9,
//! docs/features/rewind-and-fork.md).
//!
//! Purpose: thin commands over p2p_ide_core::rewind_fork. Rewind cuts the saved chat back to before one of the person's
//! prompts and, only when asked and confirmed by typing, restores the files through the turn's start checkpoint
//! (SHP-2). Fork makes an agent worktree (SHP-3) and a new chat there that starts with an excerpt the person reviewed.
//! The messages a rewind removed are kept in memory until the app closes, the folder changes or another rewind
//! replaces them ([`chat_rewind_undo`]).
//!
//! Trust boundaries: chat id, message index, typed confirmation, agent name and excerpt come from the webview (all
//! checked in the core). The chat is loaded from the store by id; the webview's copy of it is never used. Texts go back
//! as plain strings and React renders them as text (CWE-79).
//!
//! Security controls:
//!   * Every command that changes something holds the chat's one-turn-at-a-time flag, so it is refused while an answer
//!     comes in and no turn can start in the middle of it (CWE-362, CWE-367).
//!   * A restore and a new worktree also hold Source Control's one-git-write-at-a-time flag (CWE-362).
//!   * Files change only in core `Checkpoints::restore` (safety checkpoint first), and only with the typed words, which
//!     the core checks again (NIST CP-10, CWE-693). No agent tool reaches these commands (NIST AC-6).
//!   * Audit lines with fixed words only, never ids, names or text (NIST AU-3, CWE-117, CWE-532).
//!
//! Dependencies: tauri, p2p-ide-core.

use crate::scm::{blocking, Busy};
use crate::{audit, AppState};
use p2p_ide_core::agent_turn::TurnCheckpoint;
use p2p_ide_core::chats::{scope_for, Chat, ChatStore};
use p2p_ide_core::rewind_fork::{self, Excerpt, FilesRequest, Forked, RewindError, RewindPreview, Rewound, Undo};
use p2p_ide_core::workspace::Workspace;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, State};

/// The start checkpoint of the newest agent turn (set by agent.rs), for the chat to keep with that turn's prompt.
pub(crate) static TURN_CHECKPOINT: TurnCheckpoint = TurnCheckpoint::new();

/// The newest rewind of this session: the history scope it was made in and the chat as it was before.
static UNDO: Mutex<Option<(String, Undo)>> = Mutex::new(None);

fn msg(e: RewindError) -> String {
    e.message().to_string()
}

/// Holds the chat's one-turn-at-a-time flag until dropped; refused while a turn is running.
struct ChatBusy<'a>(&'a AtomicBool);

impl<'a> ChatBusy<'a> {
    fn take(flag: &'a AtomicBool) -> Result<ChatBusy<'a>, String> {
        // SECURITY: the same flag a turn takes, so a rewind or fork never overlaps a turn (CWE-362).
        if flag.swap(true, Ordering::SeqCst) {
            return Err(msg(RewindError::Running));
        }
        Ok(ChatBusy(flag))
    }
}

impl Drop for ChatBusy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The open folder (if any), the app's data folder, and the chat history scope of that folder.
fn place(app: &AppHandle, state: &State<AppState>) -> Result<(Option<Workspace>, PathBuf, String), String> {
    let ws = state.workspace.lock().map_err(|_| "internal error".to_string())?.clone();
    let scope = scope_for(ws.as_ref().map(|w| w.root()));
    Ok((ws, crate::net::data_dir(app)?, scope))
}

fn chats(data: &std::path::Path, scope: &str) -> Result<ChatStore, String> {
    ChatStore::new(data, scope).map_err(|e| e.message().to_string())
}

/// The id of the checkpoint that holds the files as they were when the newest agent turn started, or null when none was
/// taken. The chat view stores it on that turn's prompt.
#[tauri::command]
pub fn chat_turn_checkpoint() -> Option<String> {
    TURN_CHECKPOINT.get()
}

/// What rewinding chat `chat_id` to before the prompt at `index` would remove, and whether the files can go back too
/// (with the reason when they cannot). Changes nothing.
#[tauri::command]
pub async fn chat_rewind_preview(
    app: AppHandle,
    state: State<'_, AppState>,
    chat_id: String,
    index: usize,
) -> Result<RewindPreview, String> {
    let (ws, data, scope) = place(&app, &state)?;
    blocking(move || {
        let chat = chats(&data, &scope)?.load(&chat_id).map_err(|e| e.message().to_string())?;
        rewind_fork::preview(&chat, index, ws.as_ref().map(|w| (w, data.as_path()))).map_err(msg)
    })
    .await
}

/// Rewinds chat `chat_id` to before the prompt at `index`. With `restore_files`, the files go back to the checkpoint of
/// that turn's start first; `confirm` must then be the words the preview named.
///
/// Returns the cut chat, the removed prompt for the message box, and what the restore saved and left alone.
#[tauri::command]
pub async fn chat_rewind(
    app: AppHandle,
    state: State<'_, AppState>,
    chat_id: String,
    index: usize,
    restore_files: bool,
    confirm: String,
) -> Result<Rewound, String> {
    let (ws, data, scope) = place(&app, &state)?;
    let _turn = ChatBusy::take(&state.chat_busy)?;
    // A restore writes with git; it shares Source Control's flag like every other git write.
    let _git = if restore_files { Some(Busy::take(&state.scm_busy)?) } else { None };
    let scope2 = scope.clone();
    let out = blocking(move || {
        let store = chats(&data, &scope2)?;
        let files = match (&ws, restore_files) {
            (_, false) => None,
            (Some(ws), true) => Some(FilesRequest { ws, data_dir: &data, confirm: &confirm }),
            (None, true) => return Err("open a folder first".to_string()),
        };
        // `running` is false here: this command holds the turn flag itself.
        rewind_fork::rewind(&store, &chat_id, index, files, false).map_err(msg)
    })
    .await;
    match out {
        Ok((done, undo)) => {
            audit("chat-rewind", if done.restored.is_some() { "rewound_with_files" } else { "rewound" });
            if let Ok(mut u) = UNDO.lock() {
                *u = Some((scope, undo));
            }
            Ok(done)
        }
        Err(e) => {
            audit("chat-rewind", "refused");
            Err(e)
        }
    }
}

/// Puts the messages the newest rewind removed back into chat `chat_id`, if the chat is still as that rewind left it.
/// Files are not changed (a restore is undone with its safety checkpoint in Source Control).
#[tauri::command]
pub async fn chat_rewind_undo(app: AppHandle, state: State<'_, AppState>, chat_id: String) -> Result<Chat, String> {
    let (_, data, scope) = place(&app, &state)?;
    let _turn = ChatBusy::take(&state.chat_busy)?;
    let undo = match UNDO.lock().map_err(|_| "internal error".to_string())?.as_ref() {
        Some((s, u)) if *s == scope && u.original.id == chat_id => u.clone(),
        _ => return Err(msg(RewindError::UndoGone)),
    };
    let out = blocking(move || rewind_fork::undo(&chats(&data, &scope)?, &undo, false).map_err(msg)).await;
    if out.is_ok() {
        audit("chat-rewind", "undone");
        if let Ok(mut u) = UNDO.lock() {
            *u = None;
        }
    }
    out
}

/// A draft of the excerpt a fork from the response at `index` of chat `chat_id` would carry, for the person to review
/// and edit. Changes nothing.
#[tauri::command]
pub async fn chat_fork_preview(
    app: AppHandle,
    state: State<'_, AppState>,
    chat_id: String,
    index: usize,
) -> Result<Excerpt, String> {
    let (_, data, scope) = place(&app, &state)?;
    blocking(move || {
        let chat = chats(&data, &scope)?.load(&chat_id).map_err(|e| e.message().to_string())?;
        rewind_fork::excerpt(&chat, index).map_err(msg)
    })
    .await
}

/// Forks from the response at `index` of chat `chat_id`: a new worktree for `agent`, and a new chat in its history that
/// starts with `excerpt` (the text the person reviewed). Nothing is sent to a model and no tool is run.
#[tauri::command]
pub async fn chat_fork(
    app: AppHandle,
    state: State<'_, AppState>,
    chat_id: String,
    index: usize,
    agent: String,
    excerpt: String,
) -> Result<Forked, String> {
    // SECURITY: refused by size before anything else is done with it (CWE-400); the core checks it again.
    if excerpt.len() > rewind_fork::MAX_EXCERPT_BYTES {
        return Err(msg(RewindError::ExcerptTooBig));
    }
    let (ws, data, scope) = place(&app, &state)?;
    let ws = ws.ok_or_else(|| "open a folder first".to_string())?;
    let _turn = ChatBusy::take(&state.chat_busy)?;
    let _git = Busy::take(&state.scm_busy)?;
    let out = blocking(move || {
        let chat = chats(&data, &scope)?.load(&chat_id).map_err(|e| e.message().to_string())?;
        rewind_fork::fork(&ws, &data, &chat, index, &agent, &excerpt, false).map_err(msg)
    })
    .await;
    audit("chat-fork", if out.is_ok() { "created" } else { "refused" });
    out
}
