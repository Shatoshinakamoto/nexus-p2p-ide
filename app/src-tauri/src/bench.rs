//! bench.rs -- the shell's commands for benchmark scores and minimum scores (NBS-51,
//! docs/features/benchmark-scores.md).
//!
//! Purpose: lets the person choose the two files nexus-engine's `nexus-bench` writes, name this computer's class, set
//! minimum scores per kind of work and pick a model's entry by hand; tells the model picker what is known about each
//! model; and decides, before a chat, an agent turn or a mission starts, whether the model is good enough
//! ([`admit`]). The rules are p2p_ide_core::bench_scores; this file adds the OS file dialog and the active gateway.
//!
//! Trust boundaries: every argument is webview input and is checked by the core. The two files are chosen in the OS
//! dialog, never typed by the webview (CWE-73). Model names come from a gateway and are only looked up.
//!
//! Security controls:
//!   * [`admit`] runs in Rust for every send, whatever the webview shows, and fails closed: damaged settings, a file
//!     that can't be read or a gateway that can't check a benchmark minimum all stop the send (CWE-636, CWE-602).
//!   * Files are read off the UI thread, capped, and parsed strictly by the core (CWE-400, CWE-20).
//!   * Audit lines with fixed words only: changed, refused (NIST AU-2, AU-3, CWE-117, CWE-532).
//!
//! Dependencies: tauri, tauri-plugin-dialog, serde, p2p-ide-core.

use crate::audit;
use crate::net::{active_entry, data_dir};
use p2p_ide_core::bench_scores::{runs_here, BenchError, BenchStore, FileKind, Floor, Hit, ModelView, Role, Status};
use p2p_ide_core::client::Client;
use std::path::PathBuf;
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

/// Most models the picker asks about at once: the most a gateway's list can hold (client.rs).
const MAX_ASKED: usize = 1000;

fn store(app: &AppHandle) -> Result<BenchStore, String> {
    Ok(BenchStore::new(&data_dir(app)?))
}

fn said(e: BenchError) -> String {
    e.message().to_string()
}

/// Runs file reading and parsing off the UI thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, BenchError> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| "internal error".to_string())?.map_err(said)
}

/// Saves a change, audits it and answers with the panel's new data.
async fn change(
    app: &AppHandle,
    f: impl FnOnce(&BenchStore) -> Result<(), BenchError> + Send + 'static,
) -> Result<Status, String> {
    let s = store(app)?;
    let r = blocking(move || f(&s).and_then(|()| s.book()).map(|b| b.status())).await;
    audit(if r.is_ok() { "bench_scores" } else { "refused" }, if r.is_ok() { "changed" } else { "bench_input" });
    r
}

/// The settings panel's data: both files, the class, what a minimum can be set on, and the minimums.
#[tauri::command]
pub async fn bench_status(app: AppHandle) -> Result<Status, String> {
    let s = store(&app)?;
    blocking(move || s.book().map(|b| b.status())).await
}

/// What is known about each model of the picker, and why one is not good enough for a kind of work.
#[tauri::command]
pub async fn bench_models(app: AppHandle, models: Vec<String>) -> Result<Vec<ModelView>, String> {
    let s = store(&app)?;
    // Values measured on this kind of computer are shown only when the active gateway runs its models here.
    let here = active_entry(&app).is_ok_and(|g| runs_here(g.kind, &g.url));
    blocking(move || {
        let b = s.book()?;
        // SECURITY: at most one gateway list's worth of names (CWE-400).
        Ok(models.iter().take(MAX_ASKED).map(|m| b.view(m, here)).collect())
    })
    .await
}

/// Chooses a benchmark file in the OS dialog. `None` when the person cancelled.
#[tauri::command]
pub async fn bench_pick_file(app: AppHandle, kind: FileKind) -> Result<Option<Status>, String> {
    let title = match kind {
        FileKind::Scores => "Choose the scores file (nexus-bench export)",
        FileKind::Hardware => "Choose the results per kind of computer (nexus-bench host export)",
    };
    // SECURITY: the path comes from the OS dialog, not from the page (CWE-73).
    let Some(picked) = app.dialog().file().set_title(title).add_filter("JSON", &["json"]).blocking_pick_file() else {
        return Ok(None);
    };
    let path: PathBuf = picked.into_path().map_err(|_| said(BenchError::Unreadable))?;
    change(&app, move |s| s.set_file(kind, Some(path))).await.map(Some)
}

/// Forgets a benchmark file. Minimums that need it then refuse every model until they are removed.
#[tauri::command]
pub async fn bench_clear_file(app: AppHandle, kind: FileKind) -> Result<Status, String> {
    change(&app, move |s| s.set_file(kind, None)).await
}

/// Names this computer's class as the hardware file spells it; empty clears it.
#[tauri::command]
pub async fn bench_set_class(app: AppHandle, class: String) -> Result<Status, String> {
    change(&app, move |s| s.set_class(&class)).await
}

/// Replaces the minimum scores of one kind of work; an empty list removes them.
#[tauri::command]
pub async fn bench_set_floors(app: AppHandle, role: Role, floors: Vec<Floor>) -> Result<Status, String> {
    change(&app, move |s| s.set_floors(role, floors)).await
}

/// Picks a model's entry by hand, or (with no entry) matches it by name again.
#[tauri::command]
pub async fn bench_set_pick(app: AppHandle, model: String, entry: Option<String>) -> Result<Status, String> {
    change(&app, move |s| s.set_pick(&model, entry.as_deref())).await
}

/// Entries of the scores file whose id or name holds every word of `text`.
#[tauri::command]
pub async fn bench_search(app: AppHandle, text: String) -> Result<Vec<Hit>, String> {
    let s = store(&app)?;
    blocking(move || s.book().map(|b| b.search(&text))).await
}

/// Forgets every benchmark setting, also when the saved ones are damaged.
#[tauri::command]
pub async fn bench_reset(app: AppHandle) -> Result<Status, String> {
    change(&app, BenchStore::reset).await
}

/// Decides whether `model` may do the work of `role`, before anything is sent, and returns the client to use
/// ([`BenchStore::admit`]). Call it off the UI thread, right before the work starts.
///
/// # Errors
/// A sentence for the person. Nothing of the conversation was sent.
///
/// Security: runs in the shell for every send, whatever the webview showed (CWE-602); a refusal leaves an audit line.
pub(crate) fn admit(app: &AppHandle, role: Role, model: &str, client: Client) -> Result<Client, String> {
    store(app)?.admit(role, model, client).inspect_err(|_| audit("refused", "min_score"))
}
