//! uacl_jarvis.rs (Tauri shell) -- Typed Tauri commands for:
//!   * Granular & fine-grained UACL Master Gateway opt-in (`uacl_policy_get`, `uacl_policy_grant`,
//!     `uacl_policy_revoke`, `uacl_policy_opt_in_all`)
//!   * Local JARVIS/OpenSky voice + live accessibility captions + Send-Lock + OpenBot/NuboBot staff
//!     slots (`jarvis_assistant_get`, `jarvis_assistant_save`)
//!   * Colibri/NorthPole Bandwidth-Over-Capacity Fit Advisor (`bandwidth_fit_advise`)
//!
//! Security:
//!   * All persistence uses the OS app-data folder (`crate::net::data_dir(&app)`), never a webview path (CWE-22, CWE-73).
//!   * Every mutation is validated in `p2p_ide_core` and recorded in the stderr security audit trail without secrets (NIST AU-2, CWE-532).
//!
//!   * A grant is never the webview's decision (CWE-269, CWE-285, NIST AC-6): `uacl_policy_grant` and
//!     `uacl_policy_opt_in_all` show a native dialog of the operating system that names the right, and save nothing
//!     unless the person presses Allow there. Taking a right away needs no question. Nothing enforces these grants yet.

use p2p_ide_core::{
    bandwidth_fit_advisor::advise_bandwidth_bottleneck,
    jarvis_and_openbot_ide::{validate_jarvis_config, IdeAssistantStore, IdeJarvisConfig},
    uacl_opt_in::{UaclOptInPolicy, UaclScope, OPT_IN_ALL_WARNING},
};
use serde::Serialize;
use tauri::AppHandle;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

use crate::net::data_dir;

#[derive(Serialize)]
pub struct BandwidthAdviceView {
    pub verdict: String,
}

#[tauri::command]
pub fn uacl_policy_get(app: AppHandle) -> Result<UaclOptInPolicy, String> {
    let dir = data_dir(&app)?;
    UaclOptInPolicy::load_or_default(&dir).map_err(|e| e.message().to_string())
}

/// Asks the person in a native dialog. True only when they pressed Allow. Call from an async command (it waits).
///
/// Security: drawn by the operating system, so web content can neither answer nor cover it (CWE-1021).
fn person_allows(app: &AppHandle, text: String) -> bool {
    app.dialog()
        .message(text)
        .title("Change permissions")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom("Allow".into(), "Cancel".into()))
        .blocking_show()
}

const NOT_ALLOWED: &str = "nothing was changed: the permission was not allowed";

#[tauri::command]
pub async fn uacl_policy_grant(
    app: AppHandle,
    scope: UaclScope,
    service: Option<String>,
    metric_or_feature: Option<String>,
) -> Result<UaclOptInPolicy, String> {
    let dir = data_dir(&app)?;
    let mut pol = UaclOptInPolicy::load_or_default(&dir).map_err(|e| e.message().to_string())?;
    let mut limit = String::new();
    match (service.as_deref(), metric_or_feature.as_deref()) {
        (Some(svc), Some(feat)) if !svc.trim().is_empty() && !feat.trim().is_empty() => {
            if !pol.grant_resource(scope, svc, feat) {
                return Err("that service or feature name is not allowed".into());
            }
            limit = format!(" only for {} : {}", svc.trim(), feat.trim());
        }
        _ => pol.grant(scope),
    }
    if !person_allows(&app, format!("Allow the permission {scope:?}{limit}? It stays on until you take it away.")) {
        crate::audit("uacl", "grant_declined");
        return Err(NOT_ALLOWED.into());
    }
    pol.save_atomic(&dir).map_err(|e| e.message().to_string())?;
    crate::audit("uacl", "granted");
    Ok(pol)
}

#[tauri::command]
pub fn uacl_policy_revoke(app: AppHandle, scope: UaclScope) -> Result<UaclOptInPolicy, String> {
    let dir = data_dir(&app)?;
    let mut pol = UaclOptInPolicy::load_or_default(&dir).map_err(|e| e.message().to_string())?;
    pol.revoke(scope);
    pol.save_atomic(&dir).map_err(|e| e.message().to_string())?;
    crate::audit("uacl", "revoked");
    Ok(pol)
}

#[tauri::command]
pub async fn uacl_policy_opt_in_all(app: AppHandle) -> Result<UaclOptInPolicy, String> {
    if !person_allows(&app, format!("{OPT_IN_ALL_WARNING}\n\nAllow every permission?")) {
        crate::audit("uacl", "grant_declined");
        return Err(NOT_ALLOWED.into());
    }
    let dir = data_dir(&app)?;
    let pol = UaclOptInPolicy::opt_in_all_not_recommended();
    pol.save_atomic(&dir).map_err(|e| e.message().to_string())?;
    crate::audit("uacl", "opt_in_all_warning");
    Ok(pol)
}

#[tauri::command]
pub fn jarvis_assistant_get(app: AppHandle) -> Result<IdeAssistantStore, String> {
    let dir = data_dir(&app)?;
    IdeAssistantStore::load_or_default(&dir).map_err(|e| e.message().to_string())
}

#[tauri::command]
pub fn jarvis_assistant_save(
    app: AppHandle,
    jarvis: IdeJarvisConfig,
    bot_id: Option<String>,
    role: Option<String>,
    model_tier: Option<String>,
) -> Result<IdeAssistantStore, String> {
    validate_jarvis_config(&jarvis)?;
    let dir = data_dir(&app)?;
    let mut store = IdeAssistantStore::load_or_default(&dir).map_err(|e| e.message().to_string())?;
    store.jarvis = jarvis;
    if let (Some(id), Some(r), Some(tier)) = (bot_id, role, model_tier) {
        if !id.trim().is_empty() {
            store.upsert_staff_slot(id.trim(), r.trim(), tier.trim())?;
        }
    }
    store.save_atomic(&dir).map_err(|e| e.message().to_string())?;
    crate::audit("jarvis", "saved");
    Ok(store)
}

#[tauri::command]
pub fn bandwidth_fit_advise(
    vram_bw_gb_s: f64,
    ram_bw_gb_s: f64,
    hot_gb: f64,
    warm_gb: f64,
) -> Result<BandwidthAdviceView, String> {
    if !vram_bw_gb_s.is_finite() || !ram_bw_gb_s.is_finite() || !hot_gb.is_finite() || !warm_gb.is_finite() {
        return Err("bandwidth and residency parameters must be finite numbers".into());
    }
    Ok(BandwidthAdviceView {
        verdict: advise_bandwidth_bottleneck(vram_bw_gb_s, ram_bw_gb_s, hot_gb, warm_gb).to_string(),
    })
}
