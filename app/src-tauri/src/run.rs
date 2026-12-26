//! run.rs -- the shell's commands for the Run and test view (phases I5b and I5c, docs/features/run-and-test.md).
//!
//! Purpose: the person runs the project's tests (a framework from a fixed list) or one program on the open folder,
//! on a runner they pick: the active gateway's sandbox (I5b, p2p_ide_core::runner::gateway_run: the folder is sent
//! to the linked project and the step runs on the node's copy) or the local OS sandbox (I5c,
//! p2p_ide_core::localbox::run: a copy of the folder on this computer, confined by namespaces, Landlock and seccomp
//! on Linux). Both run on a snapshot with no network, and the result has the same shape.
//!
//! Trust boundaries: the request comes from the webview (checked by `runner::check`); the gateway's answer is
//! untrusted text, cleaned and capped in the core and rendered by React as text (CWE-79, CWE-150).
//!
//! Security controls:
//!   * The person's click is the intent; no shell, an argument list or a framework name only (CWE-78).
//!   * Shares the one-at-a-time flag with push, collect and pull, so two uploads never race (CWE-400, CWE-362).
//!   * The runner is chosen here from a fixed list (`gateway`, `local-os`, `container`), and a container image
//!     from the core's fixed, digest-pinned list; anything else is refused, never guessed (deny by default).
//!   * Images are downloaded or built only by `container_prepare`, which the person starts with **Get image**.
//!   * SHP-8: `run_start` also streams which tests passed or failed (`p2p_ide_core::test_rail`): self-reported by the
//!     program, bounded in the core, shown as text. The verdict is the exit status in the result, never the rail.
//!   * Audit lines with fixed words only, never commands or output: run started (NIST AU-3, CWE-117, CWE-532).
//!
//! Dependencies: tauri, p2p-ide-core.

use crate::missions::linked;
use crate::net::data_dir;
use crate::{audit, AppState};
use p2p_ide_core::runner::{self, RunInput, RunResult};
use p2p_ide_core::test_rail::{Rail, RailUpdate};
use p2p_ide_core::{codexbox, container, localbox};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};

/// Holds the shared push-and-run flag until dropped (works from a worker thread too).
pub(crate) struct RunBusy(std::sync::Arc<AtomicBool>);

impl RunBusy {
    /// Takes the flag, or says that another send, pull or run is going on.
    pub(crate) fn take(flag: &std::sync::Arc<AtomicBool>) -> Result<RunBusy, String> {
        if flag.swap(true, Ordering::SeqCst) {
            return Err("a send, pull or run is still going on; wait for it to end".into());
        }
        Ok(RunBusy(flag.clone()))
    }
}

impl Drop for RunBusy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// One runner the view can offer.
#[derive(Serialize)]
pub struct RunnerView {
    /// `gateway`, `local-os` or `container`.
    pub id: &'static str,
    pub available: bool,
    /// Fixed words when not available.
    pub reason: String,
}

/// Which runners can be used for the open folder now.
#[tauri::command]
pub async fn runners_list(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<RunnerView>, String> {
    let gateway = linked(&app, &state).map(|_| ()).map_err(|e| e.to_string());
    let (local, cont) = tauri::async_runtime::spawn_blocking(|| (localbox::available(), container::available()))
        .await
        .map_err(|_| "internal error".to_string())?;
    let codex = crate::devorch::codex_runner_status(&app, &state);
    Ok(vec![
        RunnerView { id: "gateway", available: gateway.is_ok(), reason: gateway.err().unwrap_or_default() },
        RunnerView { id: localbox::RUNNER, available: local.available, reason: local.reason },
        RunnerView { id: container::RUNNER, available: cont.available, reason: cont.reason },
        // M8/M12: opt-in, off until the person turns it on in the Codex sandbox panel.
        RunnerView { id: codexbox::RUNNER, available: codex.available, reason: codex.reason },
    ])
}

/// A runner ready to use: takes a checked request and a stage callback, gives the result or a fixed message.
pub(crate) type RunFnBox =
    Box<dyn FnMut(&runner::RunRequest, &mut dyn FnMut(&'static str)) -> Result<RunResult, String> + Send>;

/// Runs a checked request on `runner` (`gateway`, `local-os` or `container`); `stage` gets each stage's word.
/// Blocking: call it from a worker thread. Used by the view and by the chat's approved runs.
///
/// * `image` -- for `container` commands: an image id from the core's list (tests pick their own).
/// * `rail` -- gets the program's output while it runs (SHP-8). The gateway sends output only when the run is over, so
///   there the rail is filled at the end.
pub(crate) fn run_on(
    app: &AppHandle,
    state: &State<'_, AppState>,
    runner: &str,
    image: &str,
    rail: Option<Rail>,
) -> Result<RunFnBox, String> {
    match runner {
        "gateway" => {
            let (client, pid, ws) = linked(app, state)?;
            Ok(Box::new(move |req, stage| {
                let r = runner::gateway_run(&client, &ws, &pid, req, stage).map_err(|e| e.message())?;
                if let Some(rail) = &rail {
                    rail.feed(0, r.stdout.as_bytes());
                    rail.feed(1, r.stderr.as_bytes());
                }
                Ok(r)
            }))
        }
        localbox::RUNNER => {
            let ws = state
                .workspace
                .lock()
                .map_err(|_| "internal error".to_string())?
                .clone()
                .ok_or("open a folder first")?;
            let dir = data_dir(app)?;
            Ok(Box::new(move |req, stage| localbox::run_rail(&ws, req, &dir, stage, rail.clone())))
        }
        codexbox::RUNNER => {
            let ws = state
                .workspace
                .lock()
                .map_err(|_| "internal error".to_string())?
                .clone()
                .ok_or("open a folder first")?;
            let dir = data_dir(app)?;
            // SECURITY: the core re-checks the switch, the pinned helper (path, SHA-256, owner rights, not inside the
            // folder) or sandbox-exec on every run; the OS name comes from the build, never the webview (CWE-426).
            Ok(Box::new(move |req, stage| {
                let sx = std::path::Path::new(codexbox::SANDBOX_EXEC);
                codexbox::run_rail(&ws, req, &dir, std::env::consts::OS, sx, stage, rail.clone())
            }))
        }
        container::RUNNER => {
            let ws = state
                .workspace
                .lock()
                .map_err(|_| "internal error".to_string())?
                .clone()
                .ok_or("open a folder first")?;
            let dir = data_dir(app)?;
            // SECURITY: only an id from the fixed list; checked again by container::image_for (CWE-20).
            let image = container::IMAGES.iter().find(|i| i.id == image).map(|i| i.id).unwrap_or("python");
            Ok(Box::new(move |req, stage| container::run_rail(&ws, req, image, &dir, stage, rail.clone())))
        }
        // SECURITY: deny by default; only built runners are accepted (NIST CM-7).
        _ => Err("this runner is not available yet".into()),
    }
}

/// Runs tests or a command for the person.
///
/// * `runner` -- `gateway` (I5b), `local-os` (I5c) or `container` (I5d).
/// * `input` -- what to run (see `runner::RunInput`).
/// * `image` -- for `container` commands: `python`, `node`, `go` or `rust` (default `python`).
/// * `on_stage` -- gets `sending`, `copying`, `running` as each stage starts.
/// * `on_rail` -- gets the tests that ended, in small batches (at most ten a second), the last one before this returns.
///
/// Returns the cleaned result; errors are fixed messages.
#[tauri::command]
pub async fn run_start(
    app: AppHandle,
    state: State<'_, AppState>,
    runner: String,
    input: RunInput,
    image: Option<String>,
    on_stage: Channel<String>,
    on_rail: Channel<RailUpdate>,
) -> Result<RunResult, String> {
    let ws = state.workspace.lock().map_err(|_| "internal error".to_string())?.clone().ok_or("open a folder first")?;
    let req = runner::check(&ws, &input).map_err(str::to_string)?;
    let (rail, rail_end) = Rail::start(&req.framework, move |u| {
        let _ = on_rail.send(u);
    });
    let mut run = run_on(&app, &state, &runner, image.as_deref().unwrap_or("python"), Some(rail))?;
    let busy = RunBusy::take(&state.sync_busy)?;
    audit("run", "started");
    let dir = data_dir(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _busy = busy;
        let _rail_end = rail_end;
        let r = run(&req, &mut |s| {
            let _ = on_stage.send(s.to_string());
        })?;
        crate::records::receipt(&dir, &req, &r);
        Ok(r)
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

/// The container images and whether each is on this computer (phase I5d).
#[tauri::command]
pub async fn container_images() -> Result<Vec<container::ImageView>, String> {
    tauri::async_runtime::spawn_blocking(container::images).await.map_err(|_| "internal error".to_string())
}

/// Gets one container image (pull by digest, or build the Rust image from its pinned base) when the person presses
/// **Get image**. `on_stage` gets `pulling` or `building`.
///
/// Security: the id must be in the core's fixed list (checked there); shares the one-at-a-time flag, so a download
/// never races a run (CWE-400); audit words only (NIST AU-3).
#[tauri::command]
pub async fn container_prepare(
    state: State<'_, AppState>,
    id: String,
    on_stage: Channel<String>,
) -> Result<(), String> {
    let busy = RunBusy::take(&state.sync_busy)?;
    audit("container", "image");
    tauri::async_runtime::spawn_blocking(move || {
        let _busy = busy;
        container::prepare(&id, &mut |s| {
            let _ = on_stage.send(s.to_string());
        })
    })
    .await
    .map_err(|_| "internal error".to_string())?
}
