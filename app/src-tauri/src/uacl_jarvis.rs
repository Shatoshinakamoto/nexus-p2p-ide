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
//! SECURITY-WARNING (CWE-269 / CWE-285, NIST AC-6 — privilege escalation across the webview trust
//! boundary): `#[tauri::command]`s are callable from the webview, which is the UNTRUSTED side. The
//! grant commands below (`uacl_policy_grant`, and especially `uacl_policy_opt_in_all`, which opts
//! into every scope) therefore let the webview grant itself any capability with no native user
//! confirmation. Today the impact is contained because NOTHING enforces a UACL grant yet
//! (`authorize_ide_unattended_autopilot` / `polyglot_lan_and_autopilot::authorize_*` are never
//! called), so a grant changes a stored flag that gates nothing.
//! TODO(security): BEFORE any code begins to ENFORCE these grants, every privilege-raising command
//! here must be moved behind a NATIVE confirmation dialog (tauri-plugin-dialog) that the OS shows
//! and the human approves — a parameter or flag passed in from the webview is NOT human approval.
//! Until then, do not wire enforcement. Tracked in docs/SECURITY-LOG.md (2026-12-19).

use p2p_ide_core::{
    bandwidth_fit_advisor::advise_bandwidth_bottleneck,
    jarvis_and_openbot_ide::{validate_jarvis_config, IdeAssistantStore, IdeJarvisConfig},
    uacl_opt_in::{UaclOptInPolicy, UaclScope},
};
use serde::Serialize;
use tauri::AppHandle;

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

#[tauri::command]
pub fn uacl_policy_grant(
    app: AppHandle,
    scope: UaclScope,
    service: Option<String>,
    metric_or_feature: Option<String>,
) -> Result<UaclOptInPolicy, String> {
    let dir = data_dir(&app)?;
    let mut pol = UaclOptInPolicy::load_or_default(&dir).map_err(|e| e.message().to_string())?;
    match (service.as_deref(), metric_or_feature.as_deref()) {
        (Some(svc), Some(feat)) if !svc.trim().is_empty() && !feat.trim().is_empty() => {
            pol.grant_resource(scope, svc, feat);
        }
        _ => pol.grant(scope),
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
pub fn uacl_policy_opt_in_all(app: AppHandle) -> Result<UaclOptInPolicy, String> {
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
