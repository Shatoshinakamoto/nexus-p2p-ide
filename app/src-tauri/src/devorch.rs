//! devorch.rs -- the shell's commands for the Dev-Orchestrator, the Routing pages and the Codex sandbox settings
//! (roadmap M7, M9/M10, M8/M12; docs/features/ide-dev-orchestrator.md, ide-routing-pages.md, codex-local-sandbox.md).
//!
//! Purpose: wires the three opt-in cores (`p2p_ide_core::dev_orch`, `routing_pages`, `codexbox`) to typed commands for
//! the three views. Everything is OFF by default: nothing starts, listens or runs until the person turns it on in the
//! view and pins a program (path + SHA-256) themselves.
//!
//! Trust boundaries: the webview is untrusted. It sends settings values, a peer id, a public host name, a routing
//! setup and a test prompt; all of them are re-checked by the core (allow-lists, caps, closed JSON shape). The data
//! folder and the open folder come from Rust, never from the webview (CWE-22). The sidecar's answers are untrusted
//! text, cleaned and capped by the core, shown by React as text (CWE-79).
//!
//! Security controls:
//!   * No shell anywhere: the sidecar is started by the core from an argv, with a cleared environment, from a pinned
//!     path and SHA-256 re-checked at every start (CWE-78, CWE-426, CWE-494). Setup pages only DISPLAY command lines.
//!   * The sidecar listens on loopback only; its admin key lives in memory in the core and never reaches the webview
//!     or any log (CWE-522, CWE-532). No request goes anywhere but that loopback port (CWE-918, SSRF).
//!   * Every command first checks the `enabled` switch (deny by default, NIST CM-7, AC-3).
//!   * Errors are fixed sentences from the core (CWE-209); audit lines carry fixed words only (NIST AU-3, CWE-117).
//!   * One sidecar at most; it stops when the app exits (NIST AC-12 style).
//!   * The network and the sidecar start run on the blocking pool, so the window never freezes (CWE-400).
//!
//! Dependencies: tauri, p2p-ide-core, serde (already used by the shell).

use crate::net::data_dir;
use crate::{audit, AppState};
use p2p_ide_core::codexbox;
use p2p_ide_core::dev_orch::{self, DoError};
use p2p_ide_core::routing_pages::{self, Setup};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

/// The running sidecar, if any (one per app; Unix and Windows).
static SIDECAR: Mutex<Option<dev_orch::Sidecar>> = Mutex::new(None);

/// Stops the sidecar if one runs. Called on exit and before a restart.
pub fn stop_all() {
    if let Ok(mut g) = SIDECAR.lock() {
        if let Some(mut s) = g.take() {
            s.stop();
            audit("dev_orch", "stopped");
        }
    }
}

fn busy() -> String {
    "internal error".to_string()
}

fn ws_root(state: &State<'_, AppState>) -> Option<std::path::PathBuf> {
    state.workspace.lock().ok().and_then(|g| g.as_ref().map(|w| w.root().to_path_buf()))
}

// ---------------------------------------------------------------------------------------------------------------
// Dev-Orchestrator (M7)
// ---------------------------------------------------------------------------------------------------------------

/// What the Dev-Orchestrator view shows: the saved settings (never a key) and whether the sidecar runs.
#[derive(Serialize)]
pub struct DevOrchView {
    pub settings: dev_orch::Settings,
    pub running: bool,
    /// True on systems where the sidecar launch is built (Unix and Windows).
    pub supported: bool,
    /// The pools the person may lower: (advert key, default and largest cap).
    pub pools: Vec<(&'static str, u32)>,
}

fn view(app: &AppHandle) -> Result<DevOrchView, String> {
    let settings = dev_orch::load(&data_dir(app)?);
    let running = SIDECAR.lock().map_err(|_| busy())?.as_mut().is_some_and(|s| s.running());
    Ok(DevOrchView {
        settings,
        running,
        supported: cfg!(any(unix, windows)),
        pools: dev_orch::POOLS.iter().map(|(_, k, m)| (*k, *m)).collect(),
    })
}

/// The settings and the running state. Read-only.
#[tauri::command]
pub fn devorch_get(app: AppHandle) -> Result<DevOrchView, String> {
    view(&app)
}

/// Saves the settings after the core checked them (ports, caps only lowered, pinned path and SHA-256). Turning it
/// off stops a running sidecar. Only from the person's click.
#[tauri::command]
pub fn devorch_set(app: AppHandle, settings: dev_orch::Settings) -> Result<DevOrchView, String> {
    let saved = dev_orch::save(&data_dir(&app)?, &settings).map_err(|e| {
        audit("refused", "dev_orch_settings");
        e.message().to_string()
    })?;
    if !saved.enabled {
        stop_all();
    }
    audit("dev_orch", "settings");
    view(&app)
}

/// Starts the sidecar (re-verifies the pinned program), waits for its port, and keeps it for the board and the
/// Routing pages.
#[tauri::command]
pub async fn devorch_start(app: AppHandle, state: State<'_, AppState>) -> Result<DevOrchView, String> {
    let dir = data_dir(&app)?;
    let root = ws_root(&state);
    audit("dev_orch", "start");
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let mut g = SIDECAR.lock().map_err(|_| busy())?;
        if g.as_mut().is_some_and(|s| s.running()) {
            return Ok(());
        }
        let mut s = dev_orch::Sidecar::start(&dir, root.as_deref()).map_err(|e| e.message().to_string())?;
        if !s.wait_ready(10) {
            s.stop();
            return Err(DoError::CouldNotStart.message().to_string());
        }
        *g = Some(s);
        Ok(())
    })
    .await
    .map_err(|_| busy())??;
    view(&app)
}

/// Stops the sidecar.
#[tauri::command]
pub fn devorch_stop(app: AppHandle) -> Result<DevOrchView, String> {
    stop_all();
    view(&app)
}

/// Runs `f` with a client for the running sidecar on the blocking pool.
async fn with_client<T: Send + 'static>(
    f: impl FnOnce(&p2p_ide_core::client::Client) -> Result<T, p2p_ide_core::client::NetError> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || {
        // The client (and its admin key) is built under the lock and used outside it.
        let client = {
            let mut g = SIDECAR.lock().map_err(|_| busy())?;
            let s = g.as_mut().ok_or_else(|| DoError::NotRunning.message().to_string())?;
            if !s.running() {
                return Err(DoError::NotRunning.message().to_string());
            }
            s.client().map_err(|e| e.message())?
        };
        f(&client).map_err(|e| e.message())
    })
    .await
    .map_err(|_| busy())?
}

/// The slot board and "My sandboxes".
#[derive(Serialize)]
pub struct BoardView {
    pub board: dev_orch::SlotBoard,
    pub sandboxes: Vec<dev_orch::SandboxRow>,
}

#[tauri::command]
pub async fn devorch_board() -> Result<BoardView, String> {
    let board = with_client(dev_orch::read_board).await?;
    let sandboxes = dev_orch::my_sandboxes(&board);
    Ok(BoardView { board, sandboxes })
}

/// Frees one node's slots (`release`) or takes it off the block list (`unblock`). `action` is checked against these
/// two words, `peer_id` is 40 hex digits (core), and the call goes to the loopback sidecar only.
#[tauri::command]
pub async fn devorch_peer_action(action: String, peer_id: String) -> Result<(), String> {
    // SECURITY: validate action and peer id before calling the core helper, which also enforces loopback (CWE-22, CWE-918).
    if dev_orch::peer_action_path(&action).is_none() {
        return Err("the action is release or unblock".into());
    }
    dev_orch::peer_body(&peer_id).map_err(|e| {
        audit("refused", "dev_orch_peer");
        e.message().to_string()
    })?;
    audit("dev_orch", "peer_action");
    with_client(move |c| dev_orch::peer_action(c, &action, &peer_id)).await
}

/// One setup page step as the view shows it: the words of the command line, displayed, never run.
#[derive(Serialize)]
pub struct StepView {
    pub title: &'static str,
    pub argv: Vec<String>,
    pub note: &'static str,
}

/// The `setup.sh` command lines for a public host name and lowered caps (display only).
#[tauri::command]
pub fn devorch_setup_steps(public_host: String, slots: BTreeMap<String, u32>) -> Result<Vec<StepView>, String> {
    dev_orch::setup_steps(&public_host, &slots)
        .map(|v| v.into_iter().map(|s| StepView { title: s.title, argv: s.argv, note: s.note }).collect())
        .map_err(|e| e.message().to_string())
}

/// Validates an unsigned public advert listing draft (closed schema, `<= 4096` bytes, ADR-039 caps).
#[tauri::command]
pub fn devorch_advert_validate(listing: Value) -> Result<dev_orch::PublicAdvertListing, String> {
    let bytes = serde_json::to_vec(&listing).map_err(|_| DoError::BadAdvert.message().to_string())?;
    dev_orch::parse_advert_listing_json(&bytes).map_err(|e| {
        audit("refused", "dev_orch_advert");
        e.message().to_string()
    })
}

/// Reads the loopback sidecar's current `open_slots` and builds a validated unsigned public advert listing draft.
/// Does NOT publish anything or enable `GATEWAY_DISCOVERY_ADVERTISE`.
#[tauri::command]
pub async fn devorch_advert_preview(
    public_host: String,
    region: String,
    contact: String,
    tls_pin_sha256: Option<String>,
) -> Result<dev_orch::PublicAdvertListing, String> {
    dev_orch::check_advert_metadata(&public_host, &region, &contact, tls_pin_sha256.as_deref()).map_err(|e| {
        audit("refused", "dev_orch_advert");
        e.message().to_string()
    })?;
    with_client(move |c| {
        dev_orch::read_advert_listing_draft(c, &public_host, &region, &contact, tls_pin_sha256.as_deref())
    })
    .await
}

// ---------------------------------------------------------------------------------------------------------------
// Routing pages (M9/M10)
// ---------------------------------------------------------------------------------------------------------------

/// The preset names for the "start from" menu.
#[tauri::command]
pub fn routing_pages_presets() -> Vec<&'static str> {
    routing_pages::PRESETS.to_vec()
}

/// One preset, filled in (model names are examples the person replaces).
#[tauri::command]
pub fn routing_pages_preset(name: String) -> Result<Setup, String> {
    routing_pages::preset(&name).ok_or_else(|| "unknown preset".to_string())
}

/// The setup saved on the sidecar, with its digest and live budgets. `None` when nothing is saved.
#[tauri::command]
pub async fn routing_pages_get() -> Result<Option<routing_pages::SavedSetup>, String> {
    with_client(routing_pages::read_saved).await
}

/// Validates in the IDE first (closed shape, caps), then asks the gateway to check without saving.
#[tauri::command]
pub async fn routing_pages_check(setup: Value) -> Result<routing_pages::CheckAnswer, String> {
    let s = parse_setup(&setup)?;
    with_client(move |c| routing_pages::check_remote(c, &s)).await
}

/// Validates, then saves. Only from the person's click.
#[tauri::command]
pub async fn routing_pages_save(setup: Value) -> Result<(), String> {
    let mut s = parse_setup(&setup)?;
    audit("routing_pages", "save");
    with_client(move |c| routing_pages::save_remote(c, &mut s)).await
}

/// Where a test request would go. The prompt goes to the loopback sidecar only and is not kept.
#[tauri::command]
pub async fn routing_pages_dry_run(
    model: String,
    prompt: String,
    has_tools: bool,
    trust: String,
) -> Result<routing_pages::DryRun, String> {
    // The core validates model, prompt and trust again; failing early keeps the message fixed.
    routing_pages::dry_run_body(&model, &prompt, has_tools, &trust).map_err(str::to_string)?;
    with_client(move |c| routing_pages::dry_run(c, &model, &prompt, has_tools, &trust)).await
}

/// SECURITY: the setup is re-serialised through the core's closed type and validated (unknown fields refused, size
/// capped at 64 KiB) before it is checked or saved (CWE-20).
fn parse_setup(v: &Value) -> Result<Setup, String> {
    let bytes = serde_json::to_vec(v).map_err(|_| "the setup is not valid".to_string())?;
    Setup::parse(&bytes).map_err(|m| {
        audit("refused", "routing_setup");
        m.to_string()
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Codex-style local sandbox (M8/M12)
// ---------------------------------------------------------------------------------------------------------------

/// The Codex sandbox settings and whether it can run here now.
#[derive(Serialize)]
pub struct CodexboxView {
    pub settings: codexbox::Settings,
    pub availability: codexbox::Availability,
    /// The backend names the person may allow on nodes, per OS.
    pub linux_backends: Vec<&'static str>,
    pub windows_backends: Vec<&'static str>,
}

fn codex_view(app: &AppHandle, state: &State<'_, AppState>) -> Result<CodexboxView, String> {
    let dir = data_dir(app)?;
    Ok(CodexboxView {
        settings: codexbox::load(&dir),
        availability: codexbox::availability(&dir, std::env::consts::OS, ws_root(state).as_deref()),
        linux_backends: codexbox::LINUX_BACKENDS.to_vec(),
        windows_backends: codexbox::WINDOWS_BACKENDS.to_vec(),
    })
}

#[tauri::command]
pub fn codexbox_get(app: AppHandle, state: State<'_, AppState>) -> Result<CodexboxView, String> {
    codex_view(&app, &state)
}

/// Saves the Codex sandbox settings (off by default; helper pinned by path and SHA-256). Only from the person's click.
#[tauri::command]
pub fn codexbox_set(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: codexbox::Settings,
) -> Result<CodexboxView, String> {
    codexbox::save(&data_dir(&app)?, &settings).map_err(|e| {
        audit("refused", "codexbox_settings");
        e.message().to_string()
    })?;
    audit("codexbox", "settings");
    codex_view(&app, &state)
}

/// The flow-settings body for the backends the owner allows on nodes (checked against the fixed names). The view
/// shows it; saving it to a project's flow settings is the existing project flow.
#[tauri::command]
pub fn codexbox_backends_body(linux: Vec<String>, windows: Vec<String>) -> Result<Value, String> {
    codexbox::flow_backends_body(&linux, &windows).map_err(|e| e.message().to_string())
}

/// Used by `run.rs`: the `codex-local` runner's status for the runner list.
pub(crate) fn codex_runner_status(app: &AppHandle, state: &State<'_, AppState>) -> codexbox::Availability {
    match data_dir(app) {
        Ok(dir) => codexbox::availability(&dir, std::env::consts::OS, ws_root(state).as_deref()),
        Err(_) => codexbox::Availability {
            available: false,
            backend: codexbox::backend_for(std::env::consts::OS),
            reason: "the app's data folder is not available".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_pass_the_shell_check() {
        for n in routing_pages::PRESETS {
            let s = routing_pages::preset(n).unwrap();
            let v = serde_json::to_value(&s).unwrap();
            assert!(parse_setup(&v).is_ok(), "{n}");
        }
    }

    #[test]
    fn a_setup_with_an_unknown_field_or_bad_model_is_refused() {
        let mut v = serde_json::to_value(routing_pages::preset("ollama-fallback").unwrap()).unwrap();
        v["evil"] = serde_json::json!(1);
        assert!(parse_setup(&v).is_err());
        let mut v = serde_json::to_value(routing_pages::preset("ollama-fallback").unwrap()).unwrap();
        v["ollama"]["combos"][0]["models"][0] = serde_json::json!("a; rm -rf /");
        assert!(parse_setup(&v).is_err());
    }

    #[test]
    fn a_setup_over_the_size_cap_is_refused() {
        let v = serde_json::json!({"version": 1, "junk": "x".repeat(70_000)});
        assert!(parse_setup(&v).is_err());
    }

    #[test]
    fn unknown_preset_and_bad_backends_are_refused() {
        assert!(routing_pages_preset("../x".into()).is_err());
        assert!(codexbox_backends_body(vec!["rm".into()], vec![]).is_err());
        assert!(codexbox_backends_body(vec!["container".into()], vec!["vm".into()]).is_ok());
    }

    #[test]
    fn setup_steps_refuse_hostile_hosts_and_raised_caps() {
        assert!(devorch_setup_steps("x; reboot".into(), BTreeMap::new()).is_err());
        assert!(devorch_setup_steps("gw.example.org".into(), BTreeMap::new()).is_ok());
        let mut raised = BTreeMap::new();
        raised.insert("tools".to_string(), 99u32);
        assert!(devorch_setup_steps("gw.example.org".into(), raised).is_err());
    }

    #[test]
    fn advert_validate_enforces_closed_schema_and_caps() {
        let open_slots: serde_json::Map<String, Value> =
            dev_orch::OPEN_SLOT_CAPS.iter().map(|(k, _)| ((*k).to_string(), serde_json::json!(1))).collect();
        let valid = serde_json::json!({
            "public_host": "orch.example.org",
            "role": "dev-orchestrator",
            "offers_public": false,
            "region": "eu",
            "contact": "ops@example.org",
            "open_slots": open_slots,
            "sandbox_os": ["linux"],
            "operator_verified": false
        });
        assert!(devorch_advert_validate(valid.clone()).is_ok());
        let mut extra = valid.clone();
        extra["evil"] = serde_json::json!(1);
        assert!(devorch_advert_validate(extra).is_err());
        let mut bad_pub = valid;
        bad_pub["offers_public"] = serde_json::json!(true);
        assert!(devorch_advert_validate(bad_pub).is_err());
        assert!(devorch_advert_validate(serde_json::json!({"junk": "x".repeat(5000)})).is_err());
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Picking a program to pin (UIX-31)
// ---------------------------------------------------------------------------------------------------------------

/// A program the person picked, with the digest of the file as it is now.
#[derive(Serialize)]
pub struct PickedProgram {
    pub path: String,
    pub sha256: String,
}

/// Lets the person pick a program in the OS dialog and reads its SHA-256, so that nobody has to work the digest out by hand.
/// `None` when cancelled. Nothing is saved or started: the settings views show both values and save them on a click.
///
/// `name`: `Program` or `Helper`; it only chooses the window's title (allow-list, CWE-20).
///
/// Security: the path comes from the dialog only, never from the webview, so a page cannot read digests of files it names
/// (CWE-200, CWE-22). The file is held to the rules of a run: regular file, no link, not writable by others, not in the open
/// folder, size cap (CWE-59, CWE-732, CWE-426, CWE-400). The run checks all of that and the digest again (CWE-494).
#[tauri::command]
pub async fn pick_program(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
) -> Result<Option<PickedProgram>, String> {
    let title = match name.as_str() {
        "Program" => "Choose the gateway program",
        "Helper" => "Choose the sandbox helper program",
        _ => return Err("that value is not allowed".to_string()),
    };
    let root = ws_root(&state);
    let Some(p) = app.dialog().file().set_title(title).blocking_pick_file() else {
        return Ok(None);
    };
    let p = p.into_path().map_err(|_| "that file cannot be used".to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        codexbox::pin_of(&p, root.as_deref())
            .map_err(|_| "choose a plain program file that only you can change, outside the open folder".to_string())
    })
    .await
    .map_err(|_| busy())?
    .map(|(path, sha256)| Some(PickedProgram { path, sha256 }))
}
