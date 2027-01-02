//! community.rs -- the shell's Community commands (CSH-23, docs/features/community-panel.md).
//!
//! Purpose: lets the Community panel search the community sharing hub on the active gateway, open one item (signed
//! manifest checked in the core, safe text preview, install plan), and install a text package into the open folder
//! from a package folder the person picks in the OS dialog (normally the one NEXUS fetched it to). The work is done
//! by `p2p_ide_core::community`; this file adds the gateway client, the dialog, the blocking pool and audit lines.
//!
//! Trust boundaries: every argument is webview input and is checked in the core (search values, CIDs). The source
//! folder comes from the OS dialog, never from the webview (CWE-73). Gateway answers are untrusted (core checks).
//!
//! Security controls:
//!   * Installs only on the person's click, one at a time (CWE-400), after the manifest is fetched and verified again
//!     (CID + signature) inside the same command, so the webview cannot hand in a different manifest (CWE-345).
//!   * Nothing is executed; scripts need the person's explicit tick (`scripts_ok`), MCP servers are never started.
//!   * Audit lines with fixed words only (install_started, installed, install_refused), never paths or text
//!     (NIST AU-2, CWE-117, CWE-532).
//!
//! Dependencies: tauri, tauri-plugin-dialog, p2p-ide-core.

use crate::{audit, AppState};
use p2p_ide_core::bench_scores::BenchStore;
use p2p_ide_core::community::{self, HubItem, InstallPlan, Installed, Search, VerifiedManifest};
use p2p_ide_core::community_scores::{self, ItemScores, Source};
use p2p_ide_core::training_lineage::{self, Lineage};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

static INSTALLING: AtomicBool = AtomicBool::new(false);

/// Search values from the panel.
#[derive(Deserialize)]
pub struct SearchArgs {
    text: String,
    kind: String,
    category: String,
    verified_only: bool,
    mature: bool,
    offset: u32,
}

/// Searches the hub on the active gateway.
#[tauri::command]
pub async fn community_search(app: AppHandle, args: SearchArgs) -> Result<Vec<HubItem>, String> {
    let client = crate::net::active_client(&app)?;
    let s = Search {
        text: args.text,
        kind: args.kind,
        category: args.category,
        verified_only: args.verified_only,
        mature: args.mature,
        limit: 50,
        offset: args.offset,
    };
    tauri::async_runtime::spawn_blocking(move || community::search(&client, &s))
        .await
        .map_err(|_| "internal error".to_string())?
        .map_err(|e| e.message())
}

/// One item: the verified manifest view and its install plan.
#[derive(Serialize)]
pub struct ItemView {
    manifest: VerifiedManifest,
    plan: InstallPlan,
}

/// Fetches and verifies one item's manifest.
#[tauri::command]
pub async fn community_item(app: AppHandle, cid: String) -> Result<ItemView, String> {
    let client = crate::net::active_client(&app)?;
    let (manifest, _) = tauri::async_runtime::spawn_blocking(move || community::fetch_manifest(&client, &cid))
        .await
        .map_err(|_| "internal error".to_string())?
        .map_err(|e| e.message())?;
    let plan = community::install_plan(&manifest);
    Ok(ItemView { manifest, plan })
}

/// How good an item is, as far as anybody knows (CSH-33): benchmark scores from the person's scores file, the replay
/// score of a pack, or the gateway's vote counts.
///
/// Security: only the CID comes from the webview; the manifest is fetched and verified here again, so a score is never
/// shown for another item than the one named (CWE-345).
#[tauri::command]
pub async fn community_scores(app: AppHandle, cid: String) -> Result<ItemScores, String> {
    let client = crate::net::active_client(&app)?;
    let store = BenchStore::new(&crate::net::data_dir(&app)?);
    tauri::async_runtime::spawn_blocking(move || {
        let (m, _) = community::fetch_manifest(&client, &cid).map_err(|e| e.message())?;
        match community_scores::source(&m.kind) {
            Source::Benchmarks => {
                store.book().map(|b| community_scores::benchmarks(&b, &m)).map_err(|e| e.message().to_string())
            }
            _ => community_scores::from_gateway(&client, &m).map_err(|e| e.message()),
        }
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

/// Which model taught an adapter, and who measured it again (DST-11), from the active gateway's training board.
///
/// Security: only the CID comes from the webview; the manifest is fetched and verified here again (CWE-345).
#[tauri::command]
pub async fn community_lineage(app: AppHandle, cid: String) -> Result<Lineage, String> {
    let client = crate::net::active_client(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        let (m, _) = community::fetch_manifest(&client, &cid)?;
        training_lineage::lineage(&client, &m)
    })
    .await
    .map_err(|_| "internal error".to_string())?
    .map_err(|e| e.message())
}

/// Installs a text package into the open folder from a package folder the person picks. `None` when the dialog was
/// cancelled.
#[tauri::command]
pub async fn community_install(
    app: AppHandle,
    state: State<'_, AppState>,
    cid: String,
    scripts_ok: bool,
) -> Result<Option<Installed>, String> {
    let ws = state.workspace.lock().map_err(|_| "internal error".to_string())?.clone().ok_or("open a folder first")?;
    // SECURITY: one install at a time (CWE-400).
    if INSTALLING.swap(true, Ordering::SeqCst) {
        return Err("another install is running".into());
    }
    let result = async {
        let client = crate::net::active_client(&app)?;
        let c2 = cid.clone();
        // SECURITY: the manifest is fetched and verified here again; nothing from the webview but the CID is used.
        let (manifest, _) = tauri::async_runtime::spawn_blocking(move || community::fetch_manifest(&client, &c2))
            .await
            .map_err(|_| "internal error".to_string())?
            .map_err(|e| e.message())?;
        let Some(picked) =
            app.dialog().file().set_title("Pick the package folder NEXUS fetched").blocking_pick_folder()
        else {
            return Ok(None);
        };
        let source = picked.into_path().map_err(|_| "that folder cannot be used".to_string())?;
        audit("community", "install_started");
        let out = tauri::async_runtime::spawn_blocking(move || {
            community::install_into_workspace(&ws, &manifest, &source, scripts_ok)
        })
        .await
        .map_err(|_| "internal error".to_string())?;
        match out {
            Ok(i) => {
                audit("community", "installed");
                Ok(Some(i))
            }
            Err(e) => {
                audit("community", "install_refused");
                Err(e.message())
            }
        }
    }
    .await;
    INSTALLING.store(false, Ordering::SeqCst);
    result
}
