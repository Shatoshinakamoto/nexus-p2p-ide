//! a2a.rs -- the shell's A2A dispatch commands (plan A2A-3, docs/features/a2a-dispatch.md; owner decision
//! "Full core opt in", 2026-12-21).
//!
//! Purpose: lets the Agent workspace view hand one board item to an allow-listed A2A 1.0 agent (another vendor's
//! agent, or a NEXUS P2P gateway with `GATEWAY_A2A=true`), refresh the remote task, and answer the write question
//! the remote agent raises. Each remote answer is written back to the board as a note by the *model* actor.
//! The work is done by `p2p_ide_core::a2a` (checks, signatures, JSON-RPC) and `p2p_ide_core::ade` (board).
//!
//! OPT-IN: every command except `a2a_agents`/`a2a_remove`/`a2a_status` refuses unless `NEXUS_A2A_CLIENT=1` is set
//! and the local NEXUS runtime says Offline Mode is off (unreachable counts as on). The view shows the A2A panel
//! only inside the opt-in Agent workspace. Remove this module and its handler lines in main.rs to remove it.
//!
//! Trust boundaries: names, ids and addresses are webview input (checked in the core); Agent Cards and task
//! answers are remote input (signature-checked, cleaned, capped, labelled untrusted).
//!
//! Security controls (CWE / NIST / OWASP):
//!   * Off by default, off in Offline Mode (CISA Secure by Design, NIST CM-7, SC-7, CWE-1188).
//!   * `a2a_add` fetches the card and checks its signature against the typed key before saving, so a typo cannot
//!     pin an agent that will never verify; the key is pinned, never learned from the card (CWE-345, CWE-347).
//!   * `a2a_directory` / `a2a_adopt` (A2A-4a): a hub's member list must be signed with the hub's pinned key and
//!     current; adopting a member pins the key the signed list gives and saves it only after the member's own
//!     card verifies with that key (CWE-294, CWE-347, CWE-613).
//!   * Remote notes are written as `Actor::Model`: remote text can never approve a check, record a result or mark
//!     work done (NIST AC-6, OWASP LLM01). Approving a remote write is a separate person click (`a2a_decide`) that
//!     must quote the approval id and the arguments' SHA-256 the person saw (CWE-345, CWE-352-style confusion).
//!   * An item that holds a secret is not sent, and secrets in a remote answer are masked before it is noted
//!     (FQK-13, CWE-201, CWE-532).
//!   * Tokens come only from `NEXUS_A2A_TOKEN_*` environment variables in the core; this file never sees, stores
//!     or returns them (CWE-522, CWE-532).
//!   * Audit lines carry fixed words only, never agent names, task text or ids (NIST AU-3, CWE-117, CWE-532).
//!   * Network and file IO run on the blocking pool with the core's caps and timeouts (CWE-400).
//!
//! Dependencies: tauri, serde_json, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::a2a::{self, Agent, Net};
use p2p_ide_core::ade::{Actor, AdeStore, MAX_BODY};
use p2p_ide_core::{nexus, secret_redactor};
use serde_json::{json, Value};
use std::path::PathBuf;
use tauri::{AppHandle, State};

/// The app data folder (the allow-list lives in `<data>/a2a/agents.json`).
fn data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    crate::net::data_dir(app)
}

/// The open folder's board store and key, as in ade.rs.
fn board(app: &AppHandle, state: &State<AppState>) -> Result<(AdeStore, String), String> {
    let key = {
        let guard = state.workspace.lock().map_err(|_| "internal error".to_string())?;
        guard.as_ref().ok_or_else(|| "open a folder first".to_string())?.key()
    };
    Ok((AdeStore::new(data_dir(app)?.join("ade")), key))
}

/// Refuses unless the switch is on and the local runtime says Offline Mode is off.
/// Security: fail closed (NIST SC-7, CWE-1188).
fn gate(net: &Net) -> Result<(), String> {
    if !a2a::gate_on() {
        return Err(format!("A2A is off; set {}=1 to turn it on", a2a::ENV_GATE));
    }
    net.require_online(&nexus::discover_endpoints().runtime_url)
}

/// Finds an allow-listed agent by name.
fn find(dir: &std::path::Path, name: &str) -> Result<Agent, String> {
    if !a2a::valid_name(name) {
        return Err("not an agent name".into());
    }
    a2a::load_agents(dir)?
        .into_iter()
        .find(|a| a.name == name)
        .ok_or_else(|| "that agent is not on the A2A allow-list".to_string())
}

/// Writes a remote answer to the board as a model note and returns the task view plus the agent name.
/// Security: the actor is fixed to `Model` here (OWASP LLM01); title holds only the checked agent name and an
/// allow-listed state word; the body is the core's cleaned, labelled text cut to the board's cap.
fn note(store: &AdeStore, key: &str, agent: &str, task: &Value) -> Value {
    let mut view = a2a::task_view(task);
    let state: String = view["state"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(40)
        .collect();
    // SECURITY (FQK-13, CWE-532): the board refuses text with a secret. A remote answer is masked instead, so the
    // person still gets the answer and the secret is not stored.
    let mut body: String = secret_redactor::redact(view["text"].as_str().unwrap_or("")).text;
    if body.len() > MAX_BODY {
        let mut cut = MAX_BODY - 16;
        while !body.is_char_boundary(cut) {
            cut -= 1;
        }
        body.truncate(cut);
        body.push_str(" [cut]");
    }
    let title = format!("A2A {agent}: {state}");
    let ok = store.act(key, Actor::Model, "noteAdd", &json!({"title": title, "body": body})).is_ok();
    view["agent"] = json!(agent);
    view["noted"] = json!(ok);
    view
}

/// Whether A2A is switched on in this process (no network).
#[tauri::command]
pub fn a2a_status() -> Value {
    json!({"enabled": a2a::gate_on(), "switch": a2a::ENV_GATE})
}

/// The allow-list (no token values; keys shortened). Works with A2A off so the person can review it.
#[tauri::command]
pub async fn a2a_agents(app: AppHandle) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    tauri::async_runtime::spawn_blocking(move || a2a::load_agents(&dir).map(|v| a2a::agents_view(&v)))
        .await
        .map_err(|_| "internal error".to_string())?
}

/// Adds an agent after fetching its card and checking the signature with the typed key (person only).
#[tauri::command]
pub async fn a2a_add(
    app: AppHandle,
    name: String,
    card_url: String,
    key: String,
    token_env: Option<String>,
) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let net = Net::new();
        gate(&net)?;
        if !a2a::valid_name(&name) {
            return Err("the name must be 1-32 of a-z, 0-9 and -".into());
        }
        let token_env = token_env.filter(|t| !t.trim().is_empty());
        if let Some(t) = &token_env {
            if !a2a::valid_token_env(t) {
                return Err("the token variable must start with NEXUS_A2A_TOKEN_".into());
            }
        }
        a2a::check_url(&card_url)?;
        let agent =
            Agent { name: name.clone(), card_url: card_url.trim().to_string(), key: a2a::parse_key(&key)?, token_env };
        // SECURITY: verify before pinning (CWE-347).
        let (card, _) = net.card(&agent)?;
        let mut list = a2a::load_agents(&dir)?;
        if list.iter().any(|a| a.name == name) {
            return Err("an agent with that name is already on the list".into());
        }
        if list.len() >= a2a::MAX_AGENTS {
            return Err("the A2A allow-list is full".into());
        }
        list.push(agent);
        a2a::save_agents(&dir, &list)?;
        Ok(json!({"agents": a2a::agents_view(&list),
            "card_name": a2a::clean_remote(card.get("name").and_then(Value::as_str).unwrap_or(""), 120)}))
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    audit(if r.is_ok() { "a2a_add" } else { "a2a_add_refused" }, "agent");
    r
}

/// Lists the members of an allow-listed NEXUS hub's signed agent directory (A2A-4a).
/// @param hub the allow-listed hub's name. @returns `{hub, members: [{id, name, card_url, key}]}` with names cleaned
/// and labelled untrusted, keys as 64 hex digits for the person to compare.
/// Security: fail closed through `gate`; the list is verified with the hub's pinned key and the clock (CWE-347).
#[tauri::command]
pub async fn a2a_directory(app: AppHandle, hub: String) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let net = Net::new();
        gate(&net)?;
        let hub = find(&dir, &hub)?;
        let members: Vec<Value> = net
            .directory(&hub)?
            .into_iter()
            .map(|e| {
                json!({"id": e.id, "name": e.name, "card_url": a2a::clean_remote(&e.card_url, 300),
                    "key": e.key.iter().map(|b| format!("{b:02x}")).collect::<String>()})
            })
            .collect();
        Ok(json!({"hub": hub.name, "members": members, "untrusted": true}))
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    audit(if r.is_ok() { "a2a_directory" } else { "a2a_directory_refused" }, "agent");
    r
}

/// Adds one member of a hub's signed directory to the allow-list under a name the person picks (person only).
/// @param hub allow-listed hub name. @param member_id the member id from `a2a_directory`. @param name the new
/// allow-list name. @param token_env optional `NEXUS_A2A_TOKEN_*` variable for the member.
/// Security: the directory is fetched and verified again here, so the webview cannot supply a card address or key
/// of its own (CWE-345); the member's card must verify with the listed key before it is saved (CWE-347).
#[tauri::command]
pub async fn a2a_adopt(
    app: AppHandle,
    hub: String,
    member_id: String,
    name: String,
    token_env: Option<String>,
) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let net = Net::new();
        gate(&net)?;
        if !a2a::valid_name(&name) {
            return Err("the name must be 1-32 of a-z, 0-9 and -".into());
        }
        let token_env = token_env.filter(|t| !t.trim().is_empty());
        if let Some(t) = &token_env {
            if !a2a::valid_token_env(t) {
                return Err("the token variable must start with NEXUS_A2A_TOKEN_".into());
            }
        }
        let hub = find(&dir, &hub)?;
        let entry = net
            .directory(&hub)?
            .into_iter()
            .find(|e| e.id == member_id)
            .ok_or_else(|| "that member is not in the hub's directory".to_string())?;
        let agent = Agent { name: name.clone(), card_url: entry.card_url, key: entry.key, token_env };
        // SECURITY: verify the member's own card with the listed key before pinning it (CWE-347).
        let (card, cu) = net.card(&agent)?;
        a2a::jsonrpc_url(&card, &cu)?;
        let mut list = a2a::load_agents(&dir)?;
        if list.iter().any(|a| a.name == name) {
            return Err("an agent with that name is already on the list".into());
        }
        if list.len() >= a2a::MAX_AGENTS {
            return Err("the A2A allow-list is full".into());
        }
        list.push(agent);
        a2a::save_agents(&dir, &list)?;
        Ok(json!({"agents": a2a::agents_view(&list),
            "card_name": a2a::clean_remote(card.get("name").and_then(Value::as_str).unwrap_or(""), 120)}))
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    audit(if r.is_ok() { "a2a_adopt" } else { "a2a_adopt_refused" }, "agent");
    r
}

/// Removes an agent from the allow-list (works with A2A off).
#[tauri::command]
pub async fn a2a_remove(app: AppHandle, name: String) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let mut list = a2a::load_agents(&dir)?;
        let before = list.len();
        list.retain(|a| a.name != name);
        if list.len() == before {
            return Err("that agent is not on the A2A allow-list".into());
        }
        a2a::save_agents(&dir, &list)?;
        Ok(a2a::agents_view(&list))
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    audit(if r.is_ok() { "a2a_remove" } else { "a2a_remove_refused" }, "agent");
    r
}

/// Sends one board item (title + body) to an agent as a new A2A task and notes the answer on the board.
#[tauri::command]
pub async fn a2a_dispatch(
    app: AppHandle,
    state: State<'_, AppState>,
    agent: String,
    item_id: String,
) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    let (store, key) = board(&app, &state)?;
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let net = Net::new();
        gate(&net)?;
        let a = find(&dir, &agent)?;
        let b = store.load(&key).map_err(|e| e.message().to_string())?;
        let item = b.items.iter().find(|i| i.id == item_id).ok_or("no such item on this board")?;
        let params =
            a2a::send_params(&a2a::item_task(&item.title, &item.body), None, None, &[], false, &a2a::message_id())?;
        let task = net.call(&a, "SendMessage", params)?;
        Ok(note(&store, &key, &a.name, &task))
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    audit(if r.is_ok() { "a2a_dispatch" } else { "a2a_dispatch_refused" }, "task");
    r
}

/// Refreshes a remote task (GetTask) and notes it on the board.
#[tauri::command]
pub async fn a2a_task(
    app: AppHandle,
    state: State<'_, AppState>,
    agent: String,
    task_id: String,
) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    let (store, key) = board(&app, &state)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let net = Net::new();
        gate(&net)?;
        let a = find(&dir, &agent)?;
        // SECURITY: the id is checked like the core's decision ids before it is sent (CWE-20).
        if task_id.is_empty()
            || task_id.len() > 128
            || !task_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("bad task id".into());
        }
        let task = net.call(&a, "GetTask", json!({"id": task_id}))?;
        Ok(note(&store, &key, &a.name, &task))
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

/// The person's answer to a remote write question: approve or reject, quoting the approval id and the arguments'
/// SHA-256 shown to them (the remote agent refuses a mismatch).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn a2a_decide(
    app: AppHandle,
    state: State<'_, AppState>,
    agent: String,
    task_id: String,
    approval_id: String,
    arguments_sha256: String,
    approve: bool,
) -> Result<Value, String> {
    let dir = data_dir(&app)?;
    let (store, key) = board(&app, &state)?;
    let r = tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let net = Net::new();
        gate(&net)?;
        let a = find(&dir, &agent)?;
        let p = a2a::decision_params(&task_id, &approval_id, &arguments_sha256, approve, &a2a::message_id())?;
        let task = net.call(&a, "SendMessage", p)?;
        Ok(note(&store, &key, &a.name, &task))
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    let word = match (approve, r.is_ok()) {
        (true, true) => "approve",
        (false, true) => "reject",
        _ => "refused",
    };
    audit("a2a_decide", word);
    r
}
