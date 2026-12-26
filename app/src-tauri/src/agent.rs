//! agent.rs -- the shell's commands for Agent chat with tools and for reviewing the changes it proposes (phase I3,
//! docs/features/agent-tools.md).
//!
//! Purpose: runs one agent turn on the active gateway against the open folder (p2p_ide_core::agent does the work),
//! streams text and tool steps to the webview, and lets the person list, view, accept or reject the pending changes.
//!
//! Trust boundaries: the conversation and every path come from the webview (checked in the core); tool calls are
//! model output (checked in the core); answers and file text go to the webview as plain strings (rendered as text or
//! in Monaco's read-only diff view, CWE-79).
//!
//! Security controls:
//!   * Nothing is written without `change_accept`, which the person triggers per file; it uses the same atomic,
//!     version-checked save as the editor (CWE-367, OWASP LLM06, NIST AC-6).
//!   * Nothing runs without the person's Allow (phase I5b): the run tools are offered only when the person turned
//!     Runs on for the turn and the folder is linked to a gateway project; each request is checked by the core,
//!     shown on an approval card, and waits for `agent_decide` with its own random id. Stop, a window that closes
//!     or 5 minutes without an answer count as Decline (OWASP LLM06, NIST AC-3, AC-6).
//!   * One turn at a time, shared with plain chat; Stop ends it between pieces of text or tool steps (CWE-400).
//!   * The workspace is copied for the turn and the pending list is taken out and put back, so no lock is held
//!     while the network call runs; opening another folder clears the pending list (main.rs).
//!   * Audit lines with fixed words only, never paths, tool names or text: agent turn, change accepted, change
//!     rejected, run allowed, run declined, nexus-tool allowed, nexus-tool declined (NIST AU-3, CWE-117, CWE-532).
//!   * SHP-14: with a task budget set (budget.rs), core agent_turn.rs reserves one turn BEFORE the turn is dispatched
//!     and refuses it when the budget is paused or spent; afterwards the turn is settled, or given back when the
//!     gateway refused it before any answer (CWE-400).
//!   * SHP-1: the turn claims a path lock before each proposed change, and Accept claims it again for the write
//!     (CWE-362). Advisory between agents; the review and the version check do not depend on it.
//!   * SHP-9: the id of the turn's start checkpoint (SHP-2, only when the person switched automatic checkpoints on) is
//!     kept in `rewind::TURN_CHECKPOINT` for the chat to store with the prompt (rewind.rs).
//!   * HX-17: with "NEXUS tools" on, the local NEXUS Proxy's READ-ONLY MCP-NX tools are added for the turn; each call
//!     needs the person's Allow on the same approval card (runner word "nexus") before core mcp_tools::execute_on
//!     sends it (OWASP LLM06, NIST AC-3).
//!   * SHP-5: when the person turned it on for this repository (memory.rs), the repository notes ride in front of the
//!     person's newest message as labelled, fenced DATA within two separate budgets, and `propose_note` is offered: a
//!     call only puts a proposal on the list; the note is saved when the person accepts it in the panel (OWASP LLM01,
//!     LLM06). Off, or in a folder that is no repository, the turn is exactly as before.
//!
//! Dependencies: tauri, p2p-ide-core.

use crate::net::active_client;
use crate::run::{run_on, RunBusy};
use crate::{audit, AppState};
use p2p_ide_core::agent::{self, AgentEvent, ChangeView, TurnEnd};
use p2p_ide_core::agent_turn::{accept_change, return_pending, undo_change, BudgetTurn, TurnCall};
use p2p_ide_core::bench_scores::Role;
use p2p_ide_core::checkpoints::{AUTO_REVIEWED, AUTO_TURN_END};
use p2p_ide_core::client::{Msg, NetError};
use p2p_ide_core::command_risk::{classify, RiskNote};
use p2p_ide_core::runner::{shorten, visible, RunRequest, RunResult};
use p2p_ide_core::workspace::Workspace;
use p2p_ide_core::{codexbox, container, localbox};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

/// How long a run request waits for the person's Allow or Decline.
const DECIDE_WAIT: Duration = Duration::from_secs(300);
use tauri::ipc::Channel;
use tauri::{AppHandle, State};

/// Shows an approval card for `summary` and waits for the person's answer to its random id. Stop, a closed window or
/// [`DECIDE_WAIT`] without an answer count as Decline. Returns (id, allowed).
///
/// Security: an unguessable id from the OS CSPRNG (CWE-330, CWE-639); deny by default (OWASP LLM06, NIST AC-3).
fn ask_person(
    events: &Channel<AgentEvent>,
    decision: &std::sync::Arc<std::sync::Mutex<Option<crate::WaitingRun>>>,
    stop: &std::sync::atomic::AtomicBool,
    summary: String,
    detail: String,
    risk: Option<RiskNote>,
    runner: &str,
) -> Result<(String, bool), String> {
    let id = p2p_ide_core::store::random_id();
    let (tx, rx) = mpsc::channel();
    *decision.lock().map_err(|_| "internal error".to_string())? = Some((id.clone(), tx));
    let shown = events.send(AgentEvent::Approval { id: id.clone(), summary, detail, risk, runner: runner.into() });
    let t = Instant::now();
    let allowed = shown.is_ok()
        && loop {
            match rx.recv_timeout(Duration::from_millis(400)) {
                Ok(a) => break a,
                Err(RecvTimeoutError::Timeout) if !stop.load(Ordering::SeqCst) && t.elapsed() < DECIDE_WAIT => {}
                Err(_) => break false,
            }
        };
    if let Ok(mut d) = decision.lock() {
        *d = None;
    }
    Ok((id, allowed))
}

fn workspace(state: &State<AppState>) -> Result<Workspace, String> {
    state
        .workspace
        .lock()
        .map_err(|_| "internal error".to_string())?
        .clone()
        .ok_or_else(|| "open a folder first; the assistant works on the open folder".to_string())
}

/// Runs one agent turn: the conversation (user and assistant messages) with the folder tools. Text and tool steps
/// arrive through `on_event`; proposed edits wait in the pending list.
///
/// * `runs` -- true offers `run_tests` and `run_command` for this turn (phase I5b); every run waits for the
///   person's decision (`agent_decide`).
/// * `runner` -- where approved runs go: `gateway` (default; the folder must be linked to a project), `local-os` or
///   `container`.
/// * `image` -- for `container`: the image the person picked in Run and test for commands (never the model's
///   choice); tests use their framework's image.
#[tauri::command]
// A Tauri command's arguments are its IPC fields; grouping them would only rename them for the webview.
#[allow(clippy::too_many_arguments)]
pub async fn agent_send(
    app: AppHandle,
    state: State<'_, AppState>,
    model: String,
    messages: Vec<Msg>,
    runs: Option<bool>,
    runner: Option<String>,
    image: Option<String>,
    nexus_tools: Option<bool>,
    board: Option<bool>,
    on_event: Channel<AgentEvent>,
) -> Result<TurnEnd, String> {
    // SHP-9: this turn's start checkpoint is not known yet. Cleared before anything can refuse the turn, so a turn that
    // never starts is not linked to the checkpoint of the turn before (a rewind would put back the wrong state).
    crate::rewind::TURN_CHECKPOINT.begin();
    let ws = workspace(&state)?;
    let client = active_client(&app)?;
    let runner_name = runner.unwrap_or_else(|| "gateway".into());
    let run_target = if runs.unwrap_or(false) {
        Some(
            run_on(&app, &state, &runner_name, image.as_deref().unwrap_or("python"), None)
                .map_err(|e| format!("{e}, or turn Runs off"))?,
        )
    } else {
        None
    };
    // The approval card names the true place; only the known words are ever sent. `run_on` above refused any other
    // name when runs are on, so the last word is never shown for a run.
    let runner_word: &'static str = [localbox::RUNNER, container::RUNNER, codexbox::RUNNER, "gateway"]
        .into_iter()
        .find(|w| *w == runner_name)
        .unwrap_or("unknown");
    let decision = state.run_decision.clone();
    // SHP-1: this turn's path locks; dropped (released) with the worker closure below however the turn ends.
    let locks = crate::locks::turn_locks(&app, &state, ws.root(), "ide-chat")?;
    // SHP-4: `None` in a folder that is not a repository, or that source control refuses.
    let plans = crate::overlap::plans(&app, &state, &ws, "ide-chat").ok();
    let sync_busy = state.sync_busy.clone();
    // SHP-5: `None` in a folder that is not a repository; the notes are used only if the person turned that on.
    let memory = crate::memory::memory(&app, &state).ok();
    let note_proposals = state.note_proposals.clone();
    // The Agent workspace's instructions and queue, only while the person has that view switched on.
    let board = if board.unwrap_or(false) { crate::ade::board(&app, &state).ok() } else { None };
    // SECURITY: one turn at a time per window, shared with plain chat (CWE-400).
    if state.chat_busy.swap(true, Ordering::SeqCst) {
        return Err("an answer is still coming in; stop it first".into());
    }
    state.chat_stop.store(false, Ordering::SeqCst);
    let mut pending = match state.pending.lock() {
        Ok(mut p) => {
            state.pending_away.store(true, Ordering::SeqCst);
            std::mem::take(&mut *p)
        }
        Err(_) => {
            state.chat_busy.store(false, Ordering::SeqCst);
            return Err("internal error".into());
        }
    };
    let budget = state.budget.clone();
    let root = ws.root().to_path_buf();
    let (app2, ws2) = (app.clone(), ws.clone());
    let stop = state.chat_stop.clone();
    let mut tools = agent::tool_defs_for(run_target.is_some());
    let use_nexus = nexus_tools.unwrap_or(false);
    let joined = tauri::async_runtime::spawn_blocking(move || {
        // SECURITY: the person's minimum score for agent work is checked first, so a model that is not good enough gets
        // nothing and costs no turn (NBS-51, CWE-636).
        let client = match crate::bench::admit(&app2, Role::Agent, &model, client) {
            Ok(c) => c,
            Err(e) => return (Err(e), pending),
        };
        // SHP-14: reserve one turn of the task budget BEFORE anything is dispatched; a paused or spent budget refuses
        // the turn here (CWE-400). An early return below drops `turn`, which gives the reservation back.
        let turn = match BudgetTurn::reserve(&budget, audit) {
            Ok(t) => t,
            Err(e) => return (Err(e), pending),
        };
        let client = client.with_stop(stop.clone());
        audit("agent", "turn");
        // SHP-2: the state before the turn, if the person switched automatic checkpoints on for this folder.
        // SHP-9: its id is kept for the chat, so a later rewind to this prompt can offer to put the files back.
        crate::rewind::TURN_CHECKPOINT.set(crate::checkpoints::auto_start(&app2, &ws2, &stop));
        if stop.load(Ordering::SeqCst) {
            return (Ok(Err(NetError::Stopped)), pending);
        }
        // HX-17: with "NEXUS tools" on, add the local NEXUS Proxy's READ-ONLY MCP-NX tools to this turn's tools.
        // SECURITY: write and destructive tools are never offered (core mcp_tools::agent_defs); each call is still
        // approved by the person below; the proxy keeps its own allow-list, levels and guardrail (OWASP LLM06).
        let proxy = p2p_ide_core::mcp_tools::proxy_url();
        let (nexus_defs, nexus_map) = if use_nexus {
            p2p_ide_core::mcp_tools::agent_defs(&p2p_ide_core::mcp_tools::read_from(&proxy, Some("readonly")))
        } else {
            (vec![], vec![])
        };
        if let Some(list) = tools.as_array_mut() {
            list.extend(nexus_defs);
        }
        // SHP-5: the conversation as it is sent: with the repository notes in front of the newest message when the
        // person turned that on (else unchanged), and then the tool that proposes a note.
        // SECURITY: notes are labelled, fenced data within their own budgets (core repo_memory.rs; OWASP LLM01).
        let memory = memory.filter(|m| m.settings().assistant);
        let messages = match &memory {
            Some(m) => {
                let (sent, used) = m.for_turn(&messages);
                if used.is_some() {
                    audit("memory", "notes_sent");
                }
                sent
            }
            None => messages,
        };
        if let (Some(_), Some(list)) = (&memory, tools.as_array_mut()) {
            list.push(p2p_ide_core::repo_memory::tool_def());
        }
        // The person's instructions for agents go in front of the newest message, with the queue's titles as data.
        let messages = match board.as_ref().map(|b| p2p_ide_core::ade::for_turn(b, &messages)) {
            Some((sent, true)) => {
                audit("ade", "context_sent");
                sent
            }
            _ => messages,
        };
        let tools = tools;
        let mut step =
            |m: &[serde_json::Value], on: &mut dyn FnMut(&str) -> bool| client.agent_step(&model, m, &tools, on);
        let events = on_event.clone();
        let stop_run = stop.clone();
        // SECURITY: the approval gate. The core hands over a checked request; nothing runs until the person
        // answers this request's id with Allow (OWASP LLM06, NIST AC-3).
        let mut run_target = run_target;
        let has_runner = run_target.is_some();
        let records_dir = crate::net::data_dir(&app2).ok();
        let mut run = |req: &RunRequest| -> Result<RunResult, String> {
            let Some(target) = run_target.as_mut() else {
                return Err("running is not available here".into());
            };
            // A test framework is one of a fixed list of programs; a command is judged by its words. A hint, not a gate.
            let risk = if req.tool == "run_tests" {
                classify(std::slice::from_ref(&req.framework))
            } else {
                classify(&req.argv)
            };
            let (id, allowed) = ask_person(
                &events,
                &decision,
                &stop_run,
                req.summary(),
                req.detail(),
                Some((&risk).into()),
                runner_word,
            )?;
            if !allowed {
                audit("run", "declined");
                return Err("the user declined this run".into());
            }
            audit("run", "allowed");
            let _busy = RunBusy::take(&sync_busy)?;
            let r = target(req, &mut |_| {})?;
            if let Some(d) = &records_dir {
                crate::records::receipt(d, req, &r);
            }
            let _ = events.send(AgentEvent::Run { id, result: r.clone() });
            Ok(r)
        };
        // HX-17: a NEXUS tool call: only names in this turn's map; the person allows each one first.
        let events2 = on_event.clone();
        let stop2 = stop.clone();
        let decision2 = decision.clone();
        let nexus = |c: &p2p_ide_core::client::ToolCall| -> Option<(String, String, bool)> {
            let id = nexus_map.iter().find(|(n, _)| *n == c.name).map(|(_, id)| id.clone())?;
            // SECURITY: the whole arguments are on the card and hidden characters are shown; the one-line form says when
            // it was shortened (CWE-451, OWASP LLM06).
            let args = visible(&c.arguments);
            let summary = shorten(&format!("{id} {args}"), 300);
            match ask_person(&events2, &decision2, &stop2, summary, format!("{id}\n{args}"), None, "nexus") {
                Ok((_, true)) => {
                    audit("nexus-tool", "allowed");
                    let (text, ok) = p2p_ide_core::mcp_tools::execute_on(&proxy, &id, &c.arguments);
                    Some((id, text, ok))
                }
                _ => {
                    audit("nexus-tool", "declined");
                    Some((id, "error: the user declined this tool call".into(), false))
                }
            }
        };
        let has_nexus = !nexus_map.is_empty();
        // SHP-5: `propose_note` only puts a proposal on this window's list; nothing is written until the person
        // accepts it (OWASP LLM06). Every other name goes on to the NEXUS tools, as before.
        let mut extra = |c: &p2p_ide_core::client::ToolCall| -> Option<(String, String, bool)> {
            match &memory {
                Some(m) if c.name == p2p_ide_core::repo_memory::TOOL_NAME => {
                    audit("memory", "note_proposed");
                    Some(match note_proposals.lock() {
                        Ok(mut p) => p.propose(m, &c.arguments),
                        Err(_) => (String::new(), "error: internal error".into(), false),
                    })
                }
                _ if has_nexus => nexus(c),
                _ => None,
            }
        };
        let has_extra = has_nexus || memory.is_some();
        // The core claims a path lock before each proposed change, releases the locks and settles the budget turn.
        // SHP-4: the paths it proposes to change are announced to agents in this repository's other worktrees.
        let tell = |rel: &str| {
            if plans.as_ref().is_some_and(|p| p.announce(rel, None).is_err()) {
                audit("overlap", "unavailable");
            }
        };
        let call = TurnCall {
            ws: &ws,
            pending: &mut pending,
            history: &messages,
            locks: &locks,
            announce: Some(&tell),
            runner: if has_runner { Some(&mut run) } else { None },
            extra: if has_extra { Some(&mut extra) } else { None },
        };
        let r = turn.run(call, &mut step, &mut |e| !stop.load(Ordering::SeqCst) && on_event.send(e).is_ok());
        // SHP-2: the state after the turn, only if files changed meanwhile (the turn itself only proposes changes).
        crate::checkpoints::auto_later(&app2, ws2, AUTO_TURN_END);
        (Ok(r), pending)
    })
    .await;
    let result = match joined {
        Ok((r, pending)) => {
            // SECURITY: proposals belong to the folder they were made in. If the person opened another folder while
            // the answer came in, they are dropped, never carried over (CWE-367).
            return_pending(&state.workspace, &state.pending, &root, pending);
            r
        }
        Err(_) => Ok(Err(NetError::Upstream)),
    };
    state.pending_away.store(false, Ordering::SeqCst);
    state.chat_busy.store(false, Ordering::SeqCst);
    // Outer error: the budget refused the turn and nothing was sent.
    match result? {
        Ok(end) => Ok(end),
        Err(NetError::Stopped) => Err("stopped".into()),
        Err(NetError::NotOffered) => {
            Err("this gateway or model does not offer tools; turn Tools off to chat without them".into())
        }
        // Ollama answers 400 for a model without tools; the number alone helps nobody.
        Err(NetError::Status(400)) => {
            Err("the gateway refused the request (400); this often means that the model cannot use tools: turn Tools off or choose another model".into())
        }
        Err(e) => Err(e.message()),
    }
}

/// Refuses a review step while a running turn holds the changes.
///
/// Before this check, Reject during an answer found an empty list, said it was done, and the change came back when the
/// answer ended. A change the person said no to must not return as an open one (OWASP LLM06).
fn changes_here(state: &State<AppState>) -> Result<(), String> {
    if state.pending_away.load(Ordering::SeqCst) {
        return Err(
            "the assistant is still working on these changes; wait for its answer or press Stop, then review them"
                .into(),
        );
    }
    Ok(())
}

/// The pending changes: path, new file or not, lines added and removed.
#[tauri::command]
pub fn changes_list(state: State<AppState>) -> Result<Vec<ChangeView>, String> {
    changes_here(&state)?;
    Ok(state.pending.lock().map_err(|_| "internal error".to_string())?.views())
}

/// One pending change's text before and after, for the diff view.
#[derive(Serialize)]
pub struct ChangeText {
    rel: String,
    before: String,
    after: String,
    created: bool,
}

#[tauri::command]
pub fn change_get(state: State<AppState>, rel: String) -> Result<ChangeText, String> {
    changes_here(&state)?;
    let p = state.pending.lock().map_err(|_| "internal error".to_string())?;
    let f = p.files.get(&rel).ok_or("that change is no longer pending")?;
    Ok(ChangeText { rel, before: f.before.clone(), after: f.after.clone(), created: f.base_version.is_none() })
}

/// After the last waiting change was accepted or rejected, records what the review left on disk (SHP-2; only when the
/// person switched automatic checkpoints on, only if files changed, in the background).
fn review_done(app: &AppHandle, ws: Workspace, left: usize) {
    if left == 0 {
        crate::checkpoints::auto_later(app, ws, AUTO_REVIEWED);
    }
}

/// Writes one pending change (the person pressed Accept). Returns the file's new version.
///
/// This is the only place where the assistant's change reaches the disk, often after its turn ended, so the path lock
/// is claimed again here for the write (SHP-1); a path another agent holds is refused and the change stays pending.
///
/// * `parts` -- the parts to write (`change_parts`), or null for all of them; the others are dropped.
#[tauri::command]
pub fn change_accept(
    app: AppHandle,
    state: State<AppState>,
    rel: String,
    parts: Option<Vec<usize>>,
) -> Result<String, String> {
    changes_here(&state)?;
    let ws = workspace(&state)?;
    let locks = crate::locks::turn_locks(&app, &state, ws.root(), "ide-review")?;
    let mut p = state.pending.lock().map_err(|_| "internal error".to_string())?;
    let mut undo = state.undo.lock().map_err(|_| "internal error".to_string())?;
    let v = accept_change(&ws, &mut p, &rel, parts.as_deref(), &mut undo, &locks, audit)?;
    drop(undo);
    if let Some(snap) = state.before_mission.lock().ok().as_mut().and_then(|s| s.as_mut()) {
        p2p_ide_core::mission_snapshot::note_written(snap, &rel, &v);
    }
    audit("change", "accepted");
    let left = p.files.len();
    drop(p);
    review_done(&app, ws, left);
    Ok(v)
}

/// The separate parts of one pending change, for a review part by part.
#[tauri::command]
pub fn change_parts(state: State<AppState>, rel: String) -> Result<Vec<p2p_ide_core::edit_hunks::Hunk>, String> {
    changes_here(&state)?;
    let p = state.pending.lock().map_err(|_| "internal error".to_string())?;
    p.parts(&rel).ok_or_else(|| "that change is no longer pending".to_string())
}

/// The file whose newest accepted change can be taken back, if any.
#[tauri::command]
pub fn change_undo_next(state: State<AppState>) -> Option<String> {
    state.undo.lock().ok().and_then(|mut u| u.next_rel())
}

/// Takes back the newest accepted change: the file gets the text it had before.
///
/// * `rel` -- the file the person saw on the button; refused when another change was accepted since.
///
/// Security: only while the file still is what the accept wrote (CWE-367), and only while no other agent holds it.
#[tauri::command]
pub fn change_undo(app: AppHandle, state: State<AppState>, rel: String) -> Result<(), String> {
    let ws = workspace(&state)?;
    let locks = crate::locks::turn_locks(&app, &state, ws.root(), "ide-review")?;
    let version = {
        let mut undo = state.undo.lock().map_err(|_| "internal error".to_string())?;
        undo_change(&ws, &mut undo, &rel, &locks, audit)?
    };
    // The file is as it was, so "Put them back as they were" has nothing left to do for it.
    if let Some(snap) = state.before_mission.lock().ok().as_mut().and_then(|s| s.as_mut()) {
        p2p_ide_core::mission_snapshot::note_written(snap, &rel, &version);
    }
    audit("change", "undone");
    Ok(())
}

/// Drops one pending change (the person pressed Reject).
#[tauri::command]
pub fn change_reject(app: AppHandle, state: State<AppState>, rel: String) -> Result<(), String> {
    changes_here(&state)?;
    let ws = workspace(&state)?;
    let mut p = state.pending.lock().map_err(|_| "internal error".to_string())?;
    if p.reject(&rel) {
        audit("change", "rejected");
        let left = p.files.len();
        drop(p);
        // SHP-4: a rejected change is no longer a plan.
        if let Ok(plans) = crate::overlap::plans(&app, &state, &ws, "ide-chat") {
            let _ = plans.withdraw(&rel, None);
        }
        review_done(&app, ws, left);
        return Ok(());
    }
    Err("that change is no longer pending".into())
}

/// The person's answer to a run the assistant asked for: `allow` true runs it, false declines it.
///
/// Security: only the waiting request's own random id is answered; a stale or guessed id changes nothing (CWE-639).
#[tauri::command]
pub fn agent_decide(state: State<AppState>, id: String, allow: bool) -> Result<(), String> {
    let mut d = state.run_decision.lock().map_err(|_| "internal error".to_string())?;
    match d.take() {
        Some((waiting, tx)) if waiting == id => {
            let _ = tx.send(allow);
            Ok(())
        }
        other => {
            *d = other;
            Err("that run request is no longer waiting".into())
        }
    }
}
