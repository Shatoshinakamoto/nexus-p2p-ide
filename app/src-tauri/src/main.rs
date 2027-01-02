//! main.rs -- the P2P-AI IDE's Tauri shell (phases I1-I5, docs/features/editor-shell.md,
//! docs/features/gateways-and-chat.md, docs/features/agent-tools.md, docs/features/missions.md,
//! docs/features/source-control.md).
//!
//! Purpose: opens the window and exposes typed commands to the webview: pick a workspace folder, show its name,
//! list a folder, read a file, save a file and search (here), plus the gateway and chat commands in `net.rs`, the
//! chat tools in `agent.rs` and the Missions view in `missions.rs`; agent path locks (`locks.rs`, SHP-1), review
//! notes (`review.rs`, SHP-6), the chat task budget (`budget.rs`, SHP-14), agent worktrees (`worktrees.rs`, SHP-3) and
//! overlap reports (`overlap.rs`, SHP-4), repository notes (`memory.rs`, SHP-5), the command line and the single
//! instance (`instance.rs`, FQK-41), and hand-off folders to and from NEXUS (`exchange.rs`, FQK-6/8/42).
//! All file and network work is done by p2p-ide-core.
//!
//! Trust boundaries: the webview is untrusted input to every command (it renders file contents and, later, model
//! output). The folder itself is chosen by the person in the OS folder picker, never typed by the webview, so a
//! compromised page cannot point the IDE at another folder (CWE-73, NIST AC-6). The one other way is an agent worktree the
//! app made itself, named by its id, and back from it to the repository's main folder (SHP-3).
//!
//! Security controls:
//!   * No plugin permissions for the webview; the dialog plugin is called from Rust only (capabilities/default.json).
//!   * Every relative path, file body and query is checked by p2p-ide-core (CWE-22, CWE-59, CWE-400).
//!   * Errors reach the webview as short fixed messages (CWE-209). Refusals are logged to stderr with a UTC timestamp
//!     and the error kind only, never the path or file text (NIST AU-3, CWE-532, CWE-117 log injection).
//!   * The full root path stays in Rust; the webview only learns the folder's name (CWE-200).
//!
//! Dependencies: tauri 2 (the app shell), tauri-plugin-dialog 2 (native folder and file pickers), keyring 4 (OS
//! keychain, net.rs), serde, p2p-ide-core.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod a2a;
mod account;
mod ade;
mod agent;
mod agent_commits;
mod bench;
mod budget;
mod checkpoints;
mod community;
mod community_publish;
mod devorch;
mod exchange;
mod ext;
mod instance;
mod lease;
mod locks;
mod memory;
mod missions;
mod net;
mod nodehost;
mod overlap;
mod records;
mod review;
mod rewind;
mod run;
mod scm;
mod settings_io;
mod sheets;
mod uacl_jarvis;
mod wait_dag;
mod worktrees;

use p2p_ide_core::{FileText, Listing, SearchResult, Workspace, WsError};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Manager;
use tauri::State;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

/// A run request waiting for the person: its random id and where the Allow (true) or Decline (false) goes.
type WaitingRun = (String, std::sync::mpsc::Sender<bool>);

/// The open workspace, if any (one per window), and the state of the chat turn that is streaming.
struct AppState {
    workspace: Mutex<Option<Workspace>>,
    /// True while a chat answer is coming in (one turn at a time).
    chat_busy: AtomicBool,
    /// Set by the Stop button; the streaming loop checks it between pieces of text.
    chat_stop: Arc<AtomicBool>,
    /// The last public gateway list (phase I2b). `gateway_add_public` takes the address from here, never from the
    /// webview, so a picked gateway's address is the one in its verified advert (CWE-345).
    public: Mutex<Vec<p2p_ide_core::discovery::PublicGateway>>,
    /// Changes the agent proposed in this workspace, waiting for the person's review (phase I3). Never written
    /// without an accept; cleared when another folder opens.
    pending: Mutex<p2p_ide_core::agent::Pending>,
    /// True while a running agent turn holds the pending changes (the list above is empty then). The review commands
    /// say so instead of answering from the empty list.
    pending_away: AtomicBool,
    /// How many open files have unsaved edits, as the webview last said. Closing the window asks when it is not 0.
    unsaved: AtomicU32,
    /// True while that question is on screen.
    close_asked: AtomicBool,
    /// True while a push, collect or pull with the gateway project runs (phase I4; one at a time).
    /// Shared with the run commands (phase I5b), which push the folder first; an Arc so a run the assistant asked
    /// for can hold it from its worker thread.
    sync_busy: Arc<AtomicBool>,
    /// True while a git stage, unstage or commit runs (phase I5; one at a time).
    scm_busy: AtomicBool,
    /// The run the assistant is waiting on (phase I5b): its id and where the person's Allow or Decline goes. Only
    /// `agent_decide` with this id answers it.
    run_decision: Arc<Mutex<Option<WaitingRun>>>,
    /// Phase I6a: one extension install at a time.
    ext_busy: AtomicBool,
    /// Phase A3: one account sign-in waiting for the browser at a time, and its Cancel switch.
    acct_busy: AtomicBool,
    acct_cancel: Arc<AtomicBool>,
    /// SHP-6: the open folder's review notes (one review per open folder; cleared when another folder opens).
    review: Mutex<p2p_ide_core::review_notes::Review>,
    /// SHP-14: the Agent chat task's budget ledger, if the person set one (cleared when another folder opens).
    /// Shared (Arc) with the turn's worker thread, which reserves and settles.
    budget: Arc<Mutex<Option<p2p_ide_core::budgets::Ledger>>>,
    /// SHP-1: one read-modify-write of the open folder's agent lock table at a time in this process (CWE-362).
    /// Never held across an await, a model step or an approval wait.
    locks_io: Arc<Mutex<()>>,
    /// This window's id in the lock table: `ide-chat:<id>` for a turn, `ide-review:<id>` while an accepted change is
    /// written. Unique, not secret.
    window_id: String,
    /// What accepted changes replaced, so the person can take a write back (edit_hunks.rs). In memory only.
    undo: Mutex<p2p_ide_core::edit_hunks::SnapshotStore>,
    /// The files a mission's changes would touch, as they were when the changes arrived for review.
    before_mission: Mutex<Option<p2p_ide_core::mission_snapshot::MissionSnapshot>>,
    /// SHP-5: notes the assistant proposed for a repository, waiting for the person (memory only; each is bound to
    /// its repository and shown only there). Shared (Arc) with the turn's worker thread.
    note_proposals: Arc<Mutex<p2p_ide_core::repo_memory::Proposals>>,
    /// FQK-6/8: the hand-off the person is looking at, and the file they opened to import. Memory only.
    exchange: Mutex<exchange::Waiting>,
    /// ADR-056 P3: opt-in canonical SPDX project licence id sent via `X-P2P-Project-License` (never raw file text;
    /// cleared whenever another folder opens).
    project_licence_spdx: Mutex<Option<String>>,
}

/// What the webview learns about the open workspace: its name only.
#[derive(Serialize)]
struct WorkspaceInfo {
    name: String,
    /// Another window of the IDE has this folder open (lease.rs).
    elsewhere: bool,
}

/// Writes one audit line to stderr: `<unix seconds> p2p-ide <event> <kind>`.
///
/// Security: `event` and `kind` are fixed strings from this file, never user input, so a line cannot be forged
/// (CWE-117); no paths or contents are logged (CWE-532).
pub(crate) fn audit(event: &'static str, kind: &'static str) {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    eprintln!("{t} p2p-ide {event} {kind}");
    records::note(event, kind, t);
}

/// Converts a core error to the message the webview shows, logging refusals that may be an attack.
fn refuse(e: WsError) -> String {
    match e {
        WsError::BadPath => audit("refused", "bad_path"),
        WsError::OutsideWorkspace => audit("refused", "outside_workspace"),
        _ => {}
    }
    e.message().to_string()
}

/// Runs `f` with the open workspace, or fails with "open a folder first".
fn with_ws<T>(state: &State<AppState>, f: impl FnOnce(&Workspace) -> Result<T, WsError>) -> Result<T, String> {
    let guard = state.workspace.lock().map_err(|_| "internal error".to_string())?;
    let ws = guard.as_ref().ok_or_else(|| "open a folder first".to_string())?;
    f(ws).map_err(refuse)
}

/// Opens `path` as the workspace: ends what belonged to the folder open before and drops its pending changes, notes and
/// budget. Shared by the folder picker and by agent worktrees (worktrees.rs, SHP-3).
///
/// Security: `path` comes from the OS picker or from the app's own worktree records, never from the webview (CWE-73).
fn open_workspace(
    app: &tauri::AppHandle,
    state: &State<AppState>,
    path: &std::path::Path,
) -> Result<WorkspaceInfo, String> {
    let ws = Workspace::open(path).map_err(refuse)?;
    // SECURITY: the Node extension host serves one folder; opening another ends it (phase I6c, CWE-829).
    nodehost::stop_all();
    let elsewhere = net::data_dir(app).is_ok_and(|d| lease::take(&d, ws.root(), &state.window_id));
    let info = WorkspaceInfo { name: ws.name(), elsewhere };
    // SECURITY: pending agent changes belong to the folder they were proposed in; never carry them over.
    p2p_ide_core::agent_turn::switch_folder(&state.workspace, &state.pending, ws)?;
    // SECURITY: review notes, task budget, and opt-in workspace SPDX header belong to the folder they were made for.
    *state.review.lock().map_err(|_| "internal error".to_string())? = p2p_ide_core::review_notes::Review::new();
    *state.budget.lock().map_err(|_| "internal error".to_string())? = None;
    *state.project_licence_spdx.lock().map_err(|_| "internal error".to_string())? = None;
    *state.exchange.lock().map_err(|_| "internal error".to_string())? = Default::default();
    state.undo.lock().map_err(|_| "internal error".to_string())?.clear();
    *state.before_mission.lock().map_err(|_| "internal error".to_string())? = None;
    audit("workspace", "opened");
    Ok(info)
}

/// Shows the OS folder picker and opens the chosen folder as the workspace.
///
/// Returns the folder's name, or `None` when the person cancels.
///
/// Security: the path comes from the OS dialog, not from the webview; Workspace::open checks it (absolute, existing,
/// not a drive root).
#[tauri::command]
async fn pick_folder(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<Option<WorkspaceInfo>, String> {
    // blocking_pick_folder must not run on the main thread; async commands run on Tauri's worker pool.
    let Some(picked) = app.dialog().file().set_title("Open folder").blocking_pick_folder() else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(|_| WsError::BadRoot.message().to_string())?;
    Ok(Some(open_workspace(&app, &state, &path)?))
}

/// The webview tells how many open files have unsaved edits, so that closing the window can ask first.
#[tauri::command]
fn unsaved_set(state: State<AppState>, count: u32) {
    state.unsaved.store(count, Ordering::SeqCst);
}

/// The question for closing the window with `n` changed files, or None when nothing would be lost.
fn close_question(n: u32) -> Option<String> {
    let files = match n {
        0 => return None,
        1 => "1 file has".to_string(),
        n => format!("{n} files have"),
    };
    Some(format!("{files} unsaved changes. If you close now, they are lost."))
}

/// Closing the window with unsaved edits: keeps it open and asks in a native dialog. "Close without saving" closes it.
///
/// The question is asked here and not in the webview, so it also works when the page hangs: the person can always close.
fn ask_before_close(window: &tauri::Window, api: &tauri::CloseRequestApi) {
    let state = window.state::<AppState>();
    let n = state.unsaved.load(Ordering::SeqCst);
    let Some(question) = close_question(n) else { return };
    api.prevent_close();
    if state.close_asked.swap(true, Ordering::SeqCst) {
        return; // already on screen
    }
    let w = window.clone();
    window
        .dialog()
        .message(question)
        .title("Unsaved changes")
        .kind(MessageDialogKind::Warning)
        // Escape and the dialog's own close button count as the second answer, which keeps the window open.
        .buttons(MessageDialogButtons::OkCancelCustom("Close without saving".into(), "Go back".into()))
        .parent(window)
        .show(move |close| {
            w.state::<AppState>().close_asked.store(false, Ordering::SeqCst);
            if close {
                let _ = w.destroy();
            }
        });
}

/// The open workspace's name, or `None`.
#[tauri::command]
fn workspace_info(state: State<AppState>) -> Result<Option<WorkspaceInfo>, String> {
    let guard = state.workspace.lock().map_err(|_| "internal error".to_string())?;
    Ok(guard.as_ref().map(|w| WorkspaceInfo { name: w.name(), elsewhere: lease::folder_elsewhere() }))
}

/// Lists a folder of the workspace (`rel` = "" for the root).
#[tauri::command]
fn list_dir(state: State<AppState>, rel: String) -> Result<Listing, String> {
    with_ws(&state, |ws| ws.list_dir(&rel))
}

/// Reads a text file for the editor.
#[tauri::command]
fn read_file(state: State<AppState>, rel: String) -> Result<FileText, String> {
    with_ws(&state, |ws| ws.read_text(&rel))
}

/// Saves a text file. `base_version` is the version the editor loaded, or null to create a new file.
#[tauri::command]
fn write_file(
    state: State<AppState>,
    rel: String,
    text: String,
    base_version: Option<String>,
) -> Result<String, String> {
    with_ws(&state, |ws| ws.write_text(&rel, &text, base_version.as_deref()))
}

/// HX-19 "Explain this folder": a local overview of the open folder and a draft prompt for Chat.
///
/// Security: names and README text only, capped and fenced as data; secret-like file names are counted, never named;
/// nothing is sent: the webview puts the draft in the chat box and the person presses Send (core/src/folder_explain.rs).
#[tauri::command]
fn folder_explain(state: State<AppState>) -> Result<serde_json::Value, String> {
    with_ws(&state, |ws| {
        let o = p2p_ide_core::folder_explain::overview(ws);
        let prompt = p2p_ide_core::folder_explain::prompt(&o);
        Ok(serde_json::json!({ "overview": o, "prompt": prompt }))
    })
}

/// Plain-text search across the workspace.
#[tauri::command]
fn search(state: State<AppState>, query: String) -> Result<SearchResult, String> {
    with_ws(&state, |ws| ws.search(&query))
}

/// The outline of a file's text: functions, types and so on with their lines. `None` for a language it does not know.
///
/// * `text` -- the editor's current text, so unsaved edits count. The core reads at most 4 MiB of it and runs nothing.
#[tauri::command]
fn symbol_outline(rel: String, text: String) -> Option<p2p_ide_core::symbol_outline::Outline> {
    p2p_ide_core::symbol_outline::outline_path(&rel, &text)
}

fn main() {
    // FQK-41: the command line is read before anything else starts.
    let new_window = match instance::command_line() {
        Ok(new_window) => new_window,
        Err(code) => std::process::exit(code),
    };
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            workspace: Mutex::new(None),
            chat_busy: AtomicBool::new(false),
            chat_stop: Arc::new(AtomicBool::new(false)),
            public: Mutex::new(Vec::new()),
            pending: Mutex::new(Default::default()),
            pending_away: AtomicBool::new(false),
            unsaved: AtomicU32::new(0),
            close_asked: AtomicBool::new(false),
            sync_busy: Arc::new(AtomicBool::new(false)),
            run_decision: Arc::new(Mutex::new(None)),
            scm_busy: AtomicBool::new(false),
            ext_busy: AtomicBool::new(false),
            acct_busy: AtomicBool::new(false),
            acct_cancel: Arc::new(AtomicBool::new(false)),
            review: Mutex::new(p2p_ide_core::review_notes::Review::new()),
            budget: Arc::new(Mutex::new(None)),
            locks_io: Arc::new(Mutex::new(())),
            window_id: p2p_ide_core::store::new_id(),
            undo: Mutex::new(Default::default()),
            before_mission: Mutex::new(None),
            note_proposals: Arc::new(Mutex::new(Default::default())),
            exchange: Mutex::new(Default::default()),
            project_licence_spdx: Mutex::new(None),
        })
        .setup(|app| {
            records::start(app.handle());
            lease::keep_renewing();
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                ask_before_close(window, api);
            }
        })
        .invoke_handler(tauri::generate_handler![
            pick_folder,
            devorch::pick_program,
            unsaved_set,
            records::records_get,
            lease::folder_elsewhere,
            symbol_outline,
            community::community_search,
            community::community_item,
            community::community_scores,
            community::community_lineage,
            community::community_install,
            community_publish::community_publish_status,
            community_publish::community_publish_tool,
            community_publish::community_publish_pick,
            community_publish::community_publish_review,
            community_publish::community_publish_confirm,
            community_publish::community_publish_discard,
            community_publish::community_publish_list,
            workspace_info,
            list_dir,
            read_file,
            write_file,
            search,
            folder_explain,
            settings_io::settings_export,
            settings_io::settings_import_preview,
            settings_io::settings_import_apply,
            settings_io::settings_share_create,
            settings_io::settings_share_open,
            settings_io::profile_get,
            settings_io::settings_share_revoke,
            net::gateways_list,
            account::accounts_list,
            account::account_sign_in,
            account::account_sign_in_cancel,
            account::account_sign_out,
            account::account_change_password,
            account::gateway_set_account,
            net::gateway_add,
            net::gateway_add_local,
            net::gateway_pick_ca,
            net::gateway_clear_ca,
            net::gateway_set_key,
            net::gateway_remove,
            net::gateway_set_active,
            net::routing_get,
            net::routing_set,
            bench::bench_status,
            bench::bench_models,
            bench::bench_pick_file,
            bench::bench_clear_file,
            bench::bench_set_class,
            bench::bench_set_floors,
            bench::bench_set_pick,
            bench::bench_search,
            bench::bench_reset,
            net::gateway_check,
            net::tandemforge_status,
            net::tandemforge_connect,
            net::nexus_status,
            net::nexus_connect,
            net::nexus_node_status,
            net::mcp_tools_list,
            net::chat_context_window,
            net::chat_fit,
            net::chat_send,
            net::chat_stop,
            net::chats_list,
            net::chat_load,
            net::chat_save,
            net::chat_delete,
            net::chats_search,
            net::directories_list,
            net::directories_set,
            net::public_list,
            net::gateway_add_public,
            agent::agent_send,
            agent::changes_list,
            agent::change_get,
            agent::change_accept,
            agent::change_parts,
            agent::change_undo,
            agent::change_undo_next,
            missions::mission_put_back,
            missions::mission_written,
            agent::change_reject,
            agent::agent_decide,
            run::run_start,
            run::runners_list,
            run::container_images,
            run::container_prepare,
            scm::scm_status,
            scm::scm_diff,
            scm::scm_stage,
            scm::scm_unstage,
            scm::scm_commit,
            scm::scm_log,
            scm::scm_mend_logs,
            checkpoints::checkpoint_list,
            checkpoints::checkpoint_secrets,
            checkpoints::checkpoint_create,
            checkpoints::checkpoint_diff,
            checkpoints::checkpoint_restore,
            checkpoints::checkpoint_auto_get,
            checkpoints::checkpoint_auto_set,
            worktrees::agent_worktrees_list,
            worktrees::agent_worktree_create,
            worktrees::agent_worktree_open,
            worktrees::agent_worktree_report,
            worktrees::agent_worktree_remove,
            rewind::chat_turn_checkpoint,
            rewind::chat_rewind_preview,
            rewind::chat_rewind,
            rewind::chat_rewind_undo,
            rewind::chat_fork_preview,
            rewind::chat_fork,
            overlap::overlap_list,
            overlap::overlap_announce,
            overlap::overlap_withdraw,
            overlap::overlap_clear,
            overlap::overlap_staged,
            memory::memory_list,
            memory::memory_read,
            memory::memory_save,
            memory::memory_delete,
            memory::memory_search,
            memory::memory_settings_set,
            memory::memory_preview,
            memory::memory_accept,
            memory::memory_reject,
            locks::agent_locks_list,
            locks::agent_lock_force_unlock,
            review::review_notes_list,
            review::review_note_add,
            review::review_note_edit,
            review::review_note_remove,
            review::review_notes_clear_sent,
            review::review_notes_send,
            review::review_notes_delivered,
            review::review_notes_withdraw,
            budget::budget_get,
            budget::budget_set,
            budget::budget_extend,
            budget::budget_resume,
            budget::budget_pause,
            agent_commits::agent_commits_pending,
            agent_commits::agent_commit_diff,
            agent_commits::agent_commit_apply,
            agent_commits::agent_commit_reject,
            missions::mission_project,
            missions::projects_list,
            missions::project_create,
            missions::project_link,
            missions::project_push,
            missions::project_collect,
            missions::project_pull,
            missions::switches_set,
            missions::missions_list,
            missions::mission_get,
            missions::mission_start,
            missions::mission_control,
            missions::mission_tool_plan,
            missions::project_licence,
            missions::workspace_detect_licence,
            missions::workspace_project_licence_header_get,
            missions::workspace_project_licence_header_set,
            missions::mission_plan,
            missions::mission_events,
            missions::approvals_list,
            missions::approval_decide,
            missions::proposals_list,
            missions::proposal_act,
            devorch::devorch_get,
            devorch::devorch_set,
            devorch::devorch_start,
            devorch::devorch_stop,
            devorch::devorch_board,
            devorch::devorch_peer_action,
            devorch::devorch_setup_steps,
            devorch::devorch_advert_validate,
            devorch::devorch_advert_preview,
            devorch::routing_pages_presets,
            devorch::routing_pages_preset,
            devorch::routing_pages_get,
            devorch::routing_pages_check,
            devorch::routing_pages_save,
            devorch::routing_pages_dry_run,
            devorch::codexbox_get,
            devorch::codexbox_set,
            devorch::codexbox_backends_body,
            a2a::a2a_status,
            a2a::a2a_agents,
            a2a::a2a_add,
            a2a::a2a_remove,
            a2a::a2a_directory,
            a2a::a2a_adopt,
            a2a::a2a_dispatch,
            a2a::a2a_task,
            a2a::a2a_decide,
            ade::ade_get,
            ade::ade_act,
            ade::ade_apply_reply,
            ade::ext_detail,
            ade::ade_export_develop,
            sheets::sheet_book,
            sheets::sheet_edit,
            sheets::page_preview,
            sheets::file_check,
            sheets::files_check,
            exchange::ade_handoff_preview,
            exchange::ade_handoff_write,
            exchange::ade_import_open,
            exchange::ade_import_apply,
            ade::ade_check_run,
            ade::ext_browse,
            ade::ext_recommend,
            ade::ext_install_local,
            ext::ext_search,
            ext::ext_install,
            ext::ext_list,
            ext::ext_set_enabled,
            ext::ext_uninstall,
            ext::ext_manifest,
            ext::ext_file,
            ext::ext_set_network,
            ext::ext_fetch,
            nodehost::node_host_status,
            nodehost::node_host_trust,
            nodehost::node_host_start,
            nodehost::node_host_stop,
            nodehost::node_host_electron,
            uacl_jarvis::uacl_policy_get,
            uacl_jarvis::uacl_policy_grant,
            uacl_jarvis::uacl_policy_revoke,
            uacl_jarvis::uacl_policy_opt_in_all,
            uacl_jarvis::jarvis_assistant_get,
            uacl_jarvis::jarvis_assistant_save,
            uacl_jarvis::bandwidth_fit_advise,
            wait_dag::wait_dag_list_sessions,
            wait_dag::wait_dag_get_snapshot,
            wait_dag::wait_dag_wake_event,
            wait_dag::wait_dag_select_next,
            wait_dag::wait_dag_decide_approval,
            wait_dag::wait_dag_export_session,
            wait_dag::wait_dag_export_checkpoint_file,
            wait_dag::wait_dag_restore_checkpoint_file,
            wait_dag::wait_dag_import_from_runtime,
            wait_dag::wait_dag_repo_wizard
        ])
        .build(tauri::generate_context!())
        .expect("the IDE window could not start");
    // The window is made when the app runs, so a second start ends here without ever showing one (FQK-41).
    let Ok(mut watch) = instance::first(app.handle(), new_window) else { return };
    app.run(move |_, event| {
        // SECURITY: the Node extension host never outlives the app (phase I6c).
        if let tauri::RunEvent::Exit = event {
            nodehost::stop_all();
            // SECURITY: the Dev-Orchestrator sidecar never outlives the app.
            devorch::stop_all();
            // Another window with this folder stops saying that it is open here.
            lease::release();
            if let Some(watch) = watch.take() {
                watch.end();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_asks_only_when_something_would_be_lost() {
        assert_eq!(close_question(0), None);
        assert!(close_question(1).unwrap().starts_with("1 file has unsaved changes."));
        assert!(close_question(3).unwrap().starts_with("3 files have unsaved changes."));
    }
}
