//! settings_io.rs (Tauri shell) -- Settings export / import commands (HX-16, first part).
//!
//! Purpose: lets the person save the IDE's gateways (without keys), routing choices and Open VSX extension ids to a
//! JSON file and load such a file on another computer. Logic and checks live in `p2p_ide_core::settings_io`.
//! Page: docs/features/settings-export.md.
//!
//! Security:
//!   - Both files are chosen with the OS dialog, never by a path from the webview (CWE-22, CWE-73).
//!   - Read capped at 256 KiB from a regular file (CWE-400, CWE-59); the core parser validates every field.
//!   - Apply re-parses the bundle text, so the webview cannot skip validation; it adds gateways without keys
//!     and never installs extensions (CWE-522, CWE-494). Exports and imports are audited without contents (AU-2).
use std::io::Read;

use p2p_ide_core::{extensions::ExtStore, gateways::GatewayStore, routing::RoutingStore, settings_io};
use serde::Serialize;
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

use crate::net::{data_dir, Keychain};

/// Open VSX ids of extensions installed from Open VSX (local .vsix installs are not exported).
fn installed_ids(app: &AppHandle) -> Vec<String> {
    data_dir(app)
        .ok()
        .and_then(|d| ExtStore::new(d.join("extensions")).list().ok())
        .map(|l| l.into_iter().filter(|e| !e.local).map(|e| e.id).collect())
        .unwrap_or_default()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Saves the settings bundle to a file the person picks. Returns false when they cancel.
#[tauri::command]
pub async fn settings_export(app: AppHandle) -> Result<bool, String> {
    let dir = data_dir(&app)?;
    let list = GatewayStore::new(&dir).load().map_err(|e| e.message().to_string())?;
    let routes = RoutingStore::new(&dir).load().map_err(|e| e.message().to_string())?;
    let bundle = settings_io::export(&list, &routes, &installed_ids(&app), now());
    let bytes = serde_json::to_vec_pretty(&bundle).map_err(|_| "internal error".to_string())?;
    let Some(picked) = app
        .dialog()
        .file()
        .set_title("Export IDE settings")
        .set_file_name("p2p-ide-settings.json")
        .add_filter("JSON", &["json"])
        .blocking_save_file()
    else {
        return Ok(false);
    };
    let path = picked.into_path().map_err(|_| "that place cannot be written".to_string())?;
    std::fs::write(&path, bytes).map_err(|_| "that place cannot be written".to_string())?;
    crate::audit("settings", "exported");
    Ok(true)
}

/// Result of picking a file to import.
#[derive(Serialize)]
pub struct ImportPick {
    /// The validated bundle text, passed back to `settings_import_apply` (re-validated there).
    bundle: String,
    preview: settings_io::Preview,
}

/// Lets the person pick a settings file and shows what Apply would do. Nothing changes yet.
#[tauri::command]
pub async fn settings_import_preview(app: AppHandle) -> Result<Option<ImportPick>, String> {
    let Some(picked) =
        app.dialog().file().set_title("Import IDE settings").add_filter("JSON", &["json"]).blocking_pick_file()
    else {
        return Ok(None);
    };
    let path = picked.into_path().map_err(|_| "that file cannot be read".to_string())?;
    // SECURITY: a regular file, read through a capped reader (CWE-59, CWE-400).
    let meta = std::fs::symlink_metadata(&path).map_err(|_| "that file cannot be read".to_string())?;
    if !meta.is_file() {
        return Err("that file cannot be read".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(settings_io::MAX_BUNDLE as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| "that file cannot be read".to_string())?;
    let bundle = settings_io::parse(&bytes).map_err(|e| e.message())?;
    let dir = data_dir(&app)?;
    let list = GatewayStore::new(&dir).load().map_err(|e| e.message().to_string())?;
    let preview = settings_io::preview(&bundle, &list, &installed_ids(&app));
    let bundle = serde_json::to_string(&bundle).map_err(|_| "internal error".to_string())?;
    Ok(Some(ImportPick { bundle, preview }))
}

/// Adds the previewed gateways (without keys). Started only by the person's Apply.
#[tauri::command]
pub async fn settings_import_apply(app: AppHandle, bundle: String) -> Result<usize, String> {
    // SECURITY: re-validate; the webview's copy is not trusted to be the one we checked (CWE-602).
    let bundle = settings_io::parse(bundle.as_bytes()).map_err(|e| e.message())?;
    let dir = data_dir(&app)?;
    let r = settings_io::apply(&bundle, &GatewayStore::new(&dir), &Keychain, &RoutingStore::new(&dir));
    crate::audit("settings", if r.is_ok() { "imported" } else { "import_refused" });
    r.map_err(|e| e.message())
}

/// What the person keeps after making a share code (HX-16 part 2). Shown once in the UI, never logged.
#[derive(Serialize)]
pub struct ShareMade {
    code: String,
    revoke_token: String,
    expires_at: i64,
    max_uses: u32,
}

/// Encrypts the settings bundle and stores it on the active gateway's settings-share relay.
///
/// Security: end-to-end encrypted (core settings_share.rs); the gateway sees the lookup id and ciphertext only.
/// `days` 1..=30, `max_uses` 1..=10 (allow-listed, CWE-20).
#[tauri::command]
pub async fn settings_share_create(app: AppHandle, days: u32, max_uses: u32) -> Result<ShareMade, String> {
    use p2p_ide_core::settings_share as ss;
    if !(1..=ss::MAX_DAYS).contains(&days) || !(1..=10).contains(&max_uses) {
        return Err("bad input".into());
    }
    let dir = data_dir(&app)?;
    let list = GatewayStore::new(&dir).load().map_err(|e| e.message().to_string())?;
    let routes = RoutingStore::new(&dir).load().map_err(|e| e.message().to_string())?;
    let plain = serde_json::to_vec(&settings_io::export(&list, &routes, &installed_ids(&app), now()))
        .map_err(|_| "internal error".to_string())?;
    let client = crate::net::active_client(&app)?;
    let expires_at = now() + i64::from(days) * 86_400;
    let made = tauri::async_runtime::spawn_blocking(move || -> Result<ShareMade, String> {
        let code = ss::ShareCode::random().map_err(str::to_string)?;
        let env = ss::seal(&plain, &code).map_err(str::to_string)?;
        let (token, hash) = ss::revoke_token().map_err(str::to_string)?;
        client.share_put(&code.lookup_id(), &env, expires_at, max_uses, &hash).map_err(|e| e.message())?;
        Ok(ShareMade { code: code.display(), revoke_token: token, expires_at, max_uses })
    })
    .await
    .map_err(|_| "internal error".to_string())?;
    crate::audit("settings", if made.is_ok() { "share_created" } else { "share_refused" });
    made
}

/// Fetches and opens a share code from the active gateway and previews it (uses one of the code's uses).
#[tauri::command]
pub async fn settings_share_open(app: AppHandle, code: String) -> Result<ImportPick, String> {
    use p2p_ide_core::settings_share as ss;
    let code = ss::ShareCode::parse(&code).map_err(str::to_string)?;
    let client = crate::net::active_client(&app)?;
    let env = tauri::async_runtime::spawn_blocking(move || client.share_get(&code.lookup_id()).map(|e| (e, code)))
        .await
        .map_err(|_| "internal error".to_string())?
        .map_err(|e| e.message())?;
    let (env, code) = env;
    let env = env.ok_or("no share for that code here (wrong code, expired, used up, or made on another gateway)")?;
    let plain = ss::open(&env, &code).map_err(str::to_string)?;
    let bundle = settings_io::parse(&plain).map_err(|e| e.message())?;
    let dir = data_dir(&app)?;
    let list = GatewayStore::new(&dir).load().map_err(|e| e.message().to_string())?;
    let preview = settings_io::preview(&bundle, &list, &installed_ids(&app));
    crate::audit("settings", "share_opened");
    let bundle = serde_json::to_string(&bundle).map_err(|_| "internal error".to_string())?;
    Ok(ImportPick { bundle, preview })
}

/// Removes a share early (needs the revoke token shown when it was made).
#[tauri::command]
pub async fn settings_share_revoke(app: AppHandle, code: String, token: String) -> Result<bool, String> {
    use p2p_ide_core::settings_share as ss;
    let id = ss::ShareCode::parse(&code).map_err(str::to_string)?.lookup_id();
    let token = token.trim().to_ascii_lowercase();
    let client = crate::net::active_client(&app)?;
    let r = tauri::async_runtime::spawn_blocking(move || client.share_delete(&id, &token))
        .await
        .map_err(|_| "internal error".to_string())?
        .map_err(|e| e.message());
    crate::audit("settings", if r.is_ok() { "share_revoked" } else { "share_revoke_refused" });
    r
}

/// The build's distribution profile, as the Settings panel shows it (I9 / G-12).
#[derive(Serialize)]
pub struct ProfileView {
    name: String,
    links: Vec<p2p_ide_core::profile::Link>,
    /// The preset as an import preview; Apply goes through `settings_import_apply` (re-validated there).
    pick: Option<ImportPick>,
}

/// The profile file embedded at build time. The public build ships an empty one; a downstream build (P2P-AI-Private
/// master IDE) replaces `app/src-tauri/profile/profile.json` in its pinned copy (consume, do not fork).
const PROFILE: &[u8] = include_bytes!("../profile/profile.json");

/// Returns the build's profile, or None for the plain public build. Changes nothing.
///
/// Security: the embedded file is validated by `profile::parse` (strict schema, https links, settings checks);
/// a bad file shows an error instead of being half used (fail closed, CWE-20).
#[tauri::command]
pub async fn profile_get(app: AppHandle) -> Result<Option<ProfileView>, String> {
    use p2p_ide_core::profile;
    let p = profile::parse(PROFILE)?;
    if p.is_empty() {
        return Ok(None);
    }
    let pick = match &p.settings {
        Some(b) => {
            let dir = data_dir(&app)?;
            let list = GatewayStore::new(&dir).load().map_err(|e| e.message().to_string())?;
            let preview = settings_io::preview(b, &list, &installed_ids(&app));
            let bundle = serde_json::to_string(b).map_err(|_| "internal error".to_string())?;
            Some(ImportPick { bundle, preview })
        }
        None => None,
    };
    Ok(Some(ProfileView { name: p.name, links: p.links, pick }))
}
