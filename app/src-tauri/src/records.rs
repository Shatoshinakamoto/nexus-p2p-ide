//! records.rs -- the shell's side of the IDE's own records: activity and run receipts (p2p_ide_core::records).
//!
//! Purpose: `crate::audit` hands every audit word to [`note`]; run.rs and agent.rs hand every finished run to
//! [`receipt`]; the window reads both with `records_get`.
//! Trust boundary: the webview can only read the overview. It cannot add, change or remove a record (NIST AU-9).
//! Security: fixed words and masked commands only (CWE-532). A record that cannot be written never stops the work; it is
//! counted and shown (NIST AU-5).

use crate::net::data_dir;
use p2p_ide_core::records::{self, Activity, Overview};
use p2p_ide_core::runner::{RunRequest, RunResult};
use serde::Serialize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tauri::AppHandle;

/// This start's activity chain; `None` until [`start`], or when the data folder cannot be used.
static ACTIVITY: Mutex<Option<Activity>> = Mutex::new(None);
/// Events and receipts that could not be written.
static LOST: AtomicU64 = AtomicU64::new(0);

/// Starts the activity record. Called once, before the window opens.
pub fn start(app: &AppHandle) {
    let started = data_dir(app).and_then(|d| Activity::start(&d));
    match (started, ACTIVITY.lock()) {
        (Ok(a), Ok(mut slot)) => *slot = Some(a),
        _ => {
            LOST.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Adds one audit word pair to the chain.
pub fn note(event: &'static str, kind: &'static str, now_unix: u64) {
    match ACTIVITY.lock().as_mut().map(|a| a.as_mut()) {
        Ok(Some(a)) => a.add(event, kind, now_unix),
        _ => {
            LOST.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Adds the receipt of a finished run. Call it from a worker thread: it may wait for another window.
pub fn receipt(dir: &Path, req: &RunRequest, r: &RunResult) {
    if records::add_receipt(dir, req, r).is_err() {
        LOST.fetch_add(1, Ordering::Relaxed);
        crate::audit("run", "receipt_failed");
    }
}

/// What the window shows.
#[derive(Serialize)]
pub struct RecordsView {
    #[serde(flatten)]
    pub overview: Overview,
    /// Records of this start that could not be written.
    pub lost: u64,
}

/// Reads and checks the records.
#[tauri::command]
pub async fn records_get(app: AppHandle) -> Result<RecordsView, String> {
    let dir = data_dir(&app)?;
    let chain = ACTIVITY.lock().ok().and_then(|a| a.as_ref().map(|a| a.lost)).unwrap_or(0);
    let overview = tauri::async_runtime::spawn_blocking(move || records::overview(&dir))
        .await
        .map_err(|_| "internal error".to_string())?;
    Ok(RecordsView { overview, lost: LOST.load(Ordering::Relaxed) + chain })
}
