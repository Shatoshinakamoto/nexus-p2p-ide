//! licence -- licence awareness for gateway answers (roadmap I8b / HX-9, owner goal G-25, 2026-12-08).
//!
//! Purpose: the P2P-AI gateway checks model licences against the project's accepted set (P2P-AI
//! `docs/features/licence-routing.md`, ADR-047 / ADR-056). It answers a refused request with a fixed error code and,
//! on a served answer, may send the model's licence as receipt headers. This module turns both into things the IDE
//! can show the person: an actionable sentence for each refusal (never a raw body or stack trace) and a small
//! receipt ("Model licence: Apache-2.0 · obligations: attribution").
//!
//! Gateway contract (P2P-AI-Gateways/Go, checked 2026-12-08 at P2P-AI 13015894):
//!   * 403 `licence_conflict` -- the model's licence forbids serving it on a shared network (rule L0).
//!   * 503 `licence_denied` / `licence_unknown` / `licence_pool_denied` / `licence_unsatisfied` /
//!     `no_licence_compatible` -- no model in the request's licence set can run; 503 `licence_unresolved` -- the
//!     project's licence policy could not be read, routing fails closed (P2P-AI 58df9f76).
//!   * `GET /v1/projects/{id}/licence` (P2P-AI 58df9f76, `licence_view.go`): the project's effective accepted set,
//!     read by [`project_view`] for the read-only "Allowed model licences" display (HX-9).
//!   * Body shape `{"error":{"message":..., "code":...}}`; headers `X-P2P-Model-License` (SPDX) and
//!     `X-P2P-License-Obligations` (comma list).
//!
//! Inputs: status code, capped body and response headers (network, untrusted).
//! Outputs: a fixed `&'static str` message, or a [`Receipt`] whose fields passed allow-lists.
//! Security controls:
//!   * Only the error *code* is matched against a fixed table; the message text of the body is never shown
//!     (CWE-209, CWE-117, CWE-79). The body is capped by the caller at `routing::MAX_REFUSAL_BYTES` (CWE-400).
//!   * A 403 without a licence code stays "the gateway refused the key", so a hostile gateway cannot turn an auth
//!     failure into a misleading licence hint, and vice versa the licence answer is no longer misread as a key problem.
//!   * Receipt values: SPDX expression characters only (letters, digits, `.-+:()` and spaces), at most 128 bytes;
//!     obligations at most 16 entries of `[a-z0-9-]` up to 40 bytes (CWE-20, CWE-113). Anything else is dropped.
//!   * The licence is shown as the gateway reports it; the IDE makes no legal claim about it.
//!
//! Dependencies: serde / serde_json (already in the crate).

use serde::Serialize;
use serde_json::Value;

/// The model licence a gateway reported for a served answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receipt {
    /// SPDX expression, e.g. `Apache-2.0` or `MIT OR Apache-2.0`.
    pub spdx: String,
    /// Registry obligation flags, e.g. `attribution`, `share-alike`.
    pub obligations: Vec<String>,
}

/// Gateway licence codes and the IDE's own, actionable words for them.
const CODES: [(&str, &str); 7] = [
    (
        "licence_conflict",
        "this model's licence does not allow serving it on a shared network; pick another model or use your own gateway",
    ),
    (
        "licence_denied",
        "no model on this gateway fits your project's accepted licences for this use; widen the accepted set in the project's licence settings or pick another model",
    ),
    (
        "licence_unknown",
        "the only models available have an unknown licence and your project does not allow unknown; allow it for this request in the licence settings or pick a model with a known licence",
    ),
    (
        "licence_unsatisfied",
        "no model on this gateway satisfies your project's licence requirements; check the accepted and required licences in the project's licence settings",
    ),
    (
        "licence_pool_denied",
        "the model is acceptable, but a dataset or component it needs is not licensed for this use; pick another model or change the project's licence settings",
    ),
    (
        "licence_unresolved",
        "the gateway could not read this project's licence settings, so it refuses model requests until they are fixed; check the licence block in the project's flow file",
    ),
    (
        "no_licence_compatible",
        "no model in this lane is compatible with your project's licences; pick another gateway or widen the accepted set",
    ),
];

/// Maps a refused answer to a fixed, actionable message when it is a licence refusal. Status must be 403 or 503.
pub fn refusal(status: u16, body: &[u8]) -> Option<&'static str> {
    if !(status == 403 || status == 503) || body.len() > 4096 {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    let code = v.get("error").and_then(|e| e.get("code")).and_then(Value::as_str)?;
    let msg = CODES.iter().find(|(c, _)| *c == code).map(|(_, m)| *m)?;
    // L0 is the only licence refusal sent as 403; the others are 503. Anything else is not trusted as licence.
    match (status, code) {
        (403, "licence_conflict") => Some(msg),
        (503, c) if c != "licence_conflict" => Some(msg),
        _ => None,
    }
}

fn spdx_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" .-+:()".contains(&b))
        && s.bytes().any(|b| b.is_ascii_alphanumeric())
}

fn obligation_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Builds a receipt from the two header values (either may be missing). Returns `None` without a valid licence.
pub fn receipt(license: Option<&str>, obligations: Option<&str>) -> Option<Receipt> {
    let spdx = license?.trim();
    if !spdx_ok(spdx) {
        return None;
    }
    let obligations = obligations
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|o| obligation_ok(o))
        .take(16)
        .map(str::to_string)
        .collect();
    Some(Receipt { spdx: spdx.to_string(), obligations })
}

/// One registry entry the project view names (display only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistryEntry {
    pub id: String,
    pub spdx: String,
    pub flags: Vec<String>,
}

/// A project's effective licence acceptance, as the gateway's routing applies it (HX-9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectLicence {
    /// False: the project has no licence block; the gateway's built-in rules still apply.
    pub active: bool,
    pub required_flags: Vec<String>,
    pub required_licences: Vec<String>,
    pub accepted_licences: Vec<String>,
    pub uses: Vec<String>,
    pub allow_unknown: bool,
    pub redistribute: bool,
    pub registry: Vec<RegistryEntry>,
}

/// Most entries kept from any list of the view (CWE-400).
pub const MAX_VIEW_LIST: usize = 64;

/// Licence ids, flags and uses: lower-case registry tokens (`apache-2.0`, `commercial-allowed`, `train`).
fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._+".contains(&b))
}

fn tokens(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter().filter_map(Value::as_str).filter(|s| token_ok(s)).take(MAX_VIEW_LIST).map(str::to_string).collect()
        })
        .unwrap_or_default()
}

/// Parses `GET /v1/projects/{id}/licence`. None when it is not a `project.licence` object.
///
/// Security: untrusted gateway answer; only allow-listed tokens and SPDX text are kept, lists capped at
/// [`MAX_VIEW_LIST`] (CWE-20, CWE-400); shown as text only (CWE-79). Display only: the gateway enforces.
pub fn project_view(v: &Value) -> Option<ProjectLicence> {
    if v.get("object").and_then(Value::as_str) != Some("project.licence") {
        return None;
    }
    let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
    let registry = v
        .get("registry")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter(|(id, _)| token_ok(id))
                .filter_map(|(id, e)| {
                    let spdx = e.get("spdx").and_then(Value::as_str).filter(|s| spdx_ok(s))?;
                    Some(RegistryEntry { id: id.clone(), spdx: spdx.to_string(), flags: tokens(e, "flags") })
                })
                .take(MAX_VIEW_LIST)
                .collect()
        })
        .unwrap_or_default();
    Some(ProjectLicence {
        active: b("active"),
        required_flags: tokens(v, "required_flags"),
        required_licences: tokens(v, "required_licences"),
        accepted_licences: tokens(v, "accepted_licences"),
        uses: tokens(v, "uses"),
        allow_unknown: b("allow_unknown"),
        redistribute: b("redistribute"),
        registry,
    })
}

/// Reads the linked project's licence view from the gateway (`pid` must already pass `projects::id_ok`).
pub fn fetch_project(client: &crate::client::Client, pid: &str) -> Result<ProjectLicence, crate::client::NetError> {
    use crate::client::NetError;
    if !crate::projects::id_ok(pid) {
        return Err(NetError::BadRequest("bad project id"));
    }
    let v = client.api("GET", &format!("/v1/projects/{pid}/licence"), None)?;
    project_view(&v).ok_or(NetError::BadAnswer)
}

/// Reads the receipt headers from an HTTP response's header map.
pub fn receipt_from(h: &ureq::http::HeaderMap) -> Option<Receipt> {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok());
    receipt(get("X-P2P-Model-License"), get("X-P2P-License-Obligations"))
}

/// Per-file byte cap and file count cap for local workspace licence detection (CWE-400).
pub const MAX_DETECT_BYTES: u64 = 256 * 1024;
pub const MAX_DETECT_FILES: usize = 8;

/// `(registry_id, canonical_spdx, choosealicense_preset, plain_summary)` for the 25 non-sentinel licences.
const REGISTRY: [(&str, &str, &str, &str); 25] = [
    ("agpl-3.0", "AGPL-3.0-or-later", "copyleft", "Strong copyleft; network distribution triggers source disclosure."),
    ("lgpl-3.0", "LGPL-3.0-or-later", "copyleft", "Weak copyleft library licence; commercial linking permitted."),
    ("gpl-3.0", "GPL-3.0-or-later", "copyleft", "Strong copyleft; derivatives must remain GPL-3.0 compatible."),
    ("apache-2.0", "Apache-2.0", "permissive", "Permissive with patent grant and NOTICE attribution."),
    ("mit", "MIT", "permissive", "Simple permissive licence; attribution notice only."),
    ("bsd-3-clause", "BSD-3-Clause", "permissive", "Permissive with attribution and non-endorsement clause."),
    ("cc0-1.0", "CC0-1.0", "permissive", "Public domain dedication; no attribution required."),
    ("cc-by-nc-sa-4.0", "CC-BY-NC-SA-4.0", "non-commercial", "Non-commercial with share-alike and attribution."),
    ("cc-by-nc-4.0", "CC-BY-NC-4.0", "non-commercial", "Non-commercial with attribution."),
    ("cc-by-sa-4.0", "CC-BY-SA-4.0", "share-alike", "Commercial allowed; adaptations require share-alike."),
    ("cc-by-4.0", "CC-BY-4.0", "permissive", "Permissive with attribution."),
    ("openrail++", "LicenseRef-OpenRAIL++", "open-weights", "Responsible AI licence with behavioral use restrictions."),
    (
        "creativeml-openrail-m",
        "LicenseRef-CreativeML-OpenRAIL-M",
        "open-weights",
        "CreativeML OpenRAIL-M with field-of-use restrictions.",
    ),
    (
        "llama3.2",
        "LicenseRef-Llama-3.2-Community",
        "open-weights",
        "Llama 3.2 community terms with output naming & MAU limits.",
    ),
    (
        "llama3.1",
        "LicenseRef-Llama-3.1-Community",
        "open-weights",
        "Llama 3.1 community terms with output naming & MAU limits.",
    ),
    ("llama3.3", "LicenseRef-Llama-3.3-Community", "open-weights", "Llama 3.3 community terms with use restrictions."),
    ("llama4", "LicenseRef-Llama-4-Community", "open-weights", "Llama 4 community terms with use restrictions."),
    ("qwen-research", "LicenseRef-Qwen-Research-License", "non-commercial", "Qwen research-only non-commercial terms."),
    ("qwen", "LicenseRef-Qwen-License", "open-weights", "Qwen licence with attribution & output-naming terms."),
    (
        "stabilityai-ai-community",
        "LicenseRef-Stability-AI-Community",
        "open-weights",
        "Stability AI community licence with commercial threshold.",
    ),
    ("deepseek", "LicenseRef-DeepSeek-License", "open-weights", "DeepSeek open-weights licence with RAIL terms."),
    ("mnpl-0.1", "LicenseRef-MNPL-0.1", "non-commercial", "Mistral non-production licence (no commercial/hosted use)."),
    ("mrl", "LicenseRef-Mistral-Research-License", "non-commercial", "Mistral research-only non-commercial licence."),
    ("gemma", "LicenseRef-Gemma-Terms", "open-weights", "Gemma Terms of Use (hosting counts as distribution)."),
    (
        "flux-1-dev-non-commercial-license",
        "LicenseRef-FLUX.1-dev-NC",
        "non-commercial",
        "FLUX.1-dev non-commercial research licence.",
    ),
];

/// Most specific phrases first; matched against lowercase single-space-normalized text.
const FINGERPRINTS: [(&str, &[&str]); 25] = [
    ("agpl-3.0", &["gnu affero general public license", "version 3"]),
    ("lgpl-3.0", &["gnu lesser general public license", "version 3"]),
    ("gpl-3.0", &["gnu general public license", "version 3"]),
    ("apache-2.0", &["apache license", "version 2.0"]),
    ("mit", &["permission is hereby granted, free of charge"]),
    ("bsd-3-clause", &["redistribution and use in source and binary forms", "neither the name of"]),
    ("cc0-1.0", &["cc0 1.0 universal"]),
    ("cc-by-nc-sa-4.0", &["attribution-noncommercial-sharealike 4.0"]),
    ("cc-by-nc-4.0", &["attribution-noncommercial 4.0"]),
    ("cc-by-sa-4.0", &["attribution-sharealike 4.0"]),
    ("cc-by-4.0", &["attribution 4.0 international"]),
    ("openrail++", &["openrail++"]),
    ("creativeml-openrail-m", &["creativeml open rail-m"]),
    ("llama3.2", &["llama 3.2 community license"]),
    ("llama3.1", &["llama 3.1 community license"]),
    ("llama3.3", &["llama 3.3 community license"]),
    ("llama4", &["llama 4 community license"]),
    ("qwen-research", &["qwen research license agreement"]),
    ("qwen", &["qwen license agreement"]),
    ("stabilityai-ai-community", &["stability ai community license agreement"]),
    ("deepseek", &["deepseek license agreement"]),
    ("mnpl-0.1", &["mistral ai non-production license"]),
    ("mrl", &["mistral ai research license"]),
    ("gemma", &["gemma terms of use"]),
    ("flux-1-dev-non-commercial-license", &["flux.1 [dev] non-commercial license"]),
];

const LICENCE_TEXT_FILES: [&str; 9] = [
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "LICENCE",
    "LICENCE.md",
    "LICENCE.txt",
    "COPYING",
    "COPYING.md",
    "COPYING.txt",
];

const CANDIDATE_FILES: [&str; 12] = [
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "LICENCE",
    "LICENCE.md",
    "LICENCE.txt",
    "COPYING",
    "COPYING.md",
    "COPYING.txt",
    "package.json",
    "Cargo.toml",
    "pyproject.toml",
];

/// Local workspace licence detection result (ADR-056 P3): never contains raw file text or host paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceDetection {
    pub id: String,
    pub spdx: Option<String>,
    pub preset: &'static str,
    pub summary: &'static str,
    pub sources: Vec<String>,
    pub conflict: bool,
}

fn registry_entry(id: &str) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    REGISTRY.iter().copied().find(|(rid, _, _, _)| *rid == id)
}

fn subsumed_by(child: &str, matched: &[&str]) -> bool {
    matched.iter().any(|parent| {
        matches!(
            (*parent, child),
            ("agpl-3.0", "gpl-3.0")
                | ("lgpl-3.0", "gpl-3.0")
                | ("cc-by-nc-sa-4.0", "cc-by-4.0" | "cc-by-sa-4.0" | "cc-by-nc-4.0")
                | ("cc-by-nc-4.0", "cc-by-4.0")
                | ("cc-by-sa-4.0", "cc-by-4.0")
                | ("qwen-research", "qwen")
                | ("mnpl-0.1", "mrl")
        )
    })
}

/// Identifies a single licence from a static licence file body; returns `None` if unrecognised or ambiguous.
pub fn identify_licence_text(text: &str) -> Option<&'static str> {
    if text.as_bytes().contains(&0) {
        return None;
    }
    let mut end = text.len().min(MAX_DETECT_BYTES as usize);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let norm = text[..end].to_ascii_lowercase().split_whitespace().collect::<Vec<_>>().join(" ");
    let hits: Vec<&'static str> =
        FINGERPRINTS.iter().filter(|(_, ps)| ps.iter().all(|p| norm.contains(p))).map(|(id, _)| *id).collect();
    let kept: Vec<&'static str> = hits.iter().copied().filter(|id| !subsumed_by(id, &hits)).collect();
    if kept.len() == 1 {
        Some(kept[0])
    } else {
        None
    }
}

/// Maps one single declared identifier or SPDX id to its canonical registry id; rejects compound expressions.
pub fn resolve_declared_id(declared: &str) -> Option<&'static str> {
    let d = declared.trim().to_ascii_lowercase();
    if d.is_empty() || d.len() > 128 {
        return None;
    }
    REGISTRY.iter().find(|(id, spdx, _, _)| *id == d || spdx.eq_ignore_ascii_case(&d)).map(|(id, _, _, _)| *id)
}

fn package_json_declared(text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    if let Some(s) = v.get("license").and_then(Value::as_str) {
        return Some(s.to_string());
    }
    v.get("license").and_then(|o| o.get("type")).and_then(Value::as_str).map(str::to_string)
}

fn toml_declared(text: &str) -> Option<String> {
    let mut in_table = false;
    for raw in text.lines().take(5000) {
        let t = raw.trim();
        if t.starts_with('[') {
            in_table = matches!(t, "[package]" | "[project]" | "[tool.poetry]");
            continue;
        }
        let Some((k, v)) = t.split_once('=') else { continue };
        if !in_table || k.trim() != "license" {
            continue;
        }
        let v = v.trim();
        if let Some(inner) = v.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            for part in inner.split(',') {
                if let Some((ik, iv)) = part.split_once('=') {
                    if ik.trim() == "text" {
                        return Some(iv.trim().trim_matches(['"', '\'']).to_string());
                    }
                }
            }
            return None;
        }
        return Some(v.trim_matches(['"', '\'']).to_string());
    }
    None
}

/// Evaluates client-local `(basename, text)` pairs (capped); fail-closed to `"unknown"` on conflict or ambiguity.
pub fn detect_files(files: &[(&str, &str)]) -> WorkspaceDetection {
    let mut found: Vec<&'static str> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    let mut unresolved = false;

    for (raw_name, raw_text) in files.iter().take(MAX_DETECT_FILES) {
        let base = raw_name.rsplit(['/', '\\']).next().unwrap_or("");
        let mut end = raw_text.len().min(MAX_DETECT_BYTES as usize);
        while end > 0 && !raw_text.is_char_boundary(end) {
            end -= 1;
        }
        let text = &raw_text[..end];
        let low = base.to_ascii_lowercase();
        let resolved: Option<&'static str> = if low == "package.json" {
            let Some(dec) = package_json_declared(text).filter(|s| !s.trim().is_empty()) else { continue };
            sources.push("package.json".to_string());
            let r = resolve_declared_id(&dec);
            if r.is_none() {
                unresolved = true;
            }
            r
        } else if low == "cargo.toml" || low == "pyproject.toml" {
            let Some(dec) = toml_declared(text).filter(|s| !s.trim().is_empty()) else { continue };
            sources.push(if low == "cargo.toml" { "Cargo.toml" } else { "pyproject.toml" }.to_string());
            let r = resolve_declared_id(&dec);
            if r.is_none() {
                unresolved = true;
            }
            r
        } else if LICENCE_TEXT_FILES.iter().any(|n| n.eq_ignore_ascii_case(base)) {
            if text.trim().is_empty() {
                continue;
            }
            sources.push(base.chars().take(32).collect());
            let r = identify_licence_text(text);
            if r.is_none() {
                unresolved = true;
            }
            r
        } else {
            continue;
        };
        if let Some(id) = resolved {
            if !found.contains(&id) {
                found.push(id);
            }
        }
    }

    if !unresolved && found.len() == 1 {
        if let Some((id, spdx, preset, summary)) = registry_entry(found[0]) {
            return WorkspaceDetection {
                id: id.to_string(),
                spdx: Some(spdx.to_string()),
                preset,
                summary,
                sources,
                conflict: false,
            };
        }
    }
    WorkspaceDetection {
        id: "unknown".to_string(),
        spdx: None,
        preset: "unknown",
        summary: "No single canonical licence resolved; fail-closed unless an explicit SPDX id is set.",
        sources,
        conflict: found.len() > 1,
    }
}

/// Detects the open workspace's project licence locally without following symlinks or exposing paths/contents.
pub fn detect_workspace(ws: &crate::workspace::Workspace) -> WorkspaceDetection {
    let mut loaded: Vec<(&'static str, String)> = Vec::new();
    let mut unreadable = false;
    for name in CANDIDATE_FILES {
        if loaded.len() >= MAX_DETECT_FILES {
            break;
        }
        match ws.read_bytes(name, MAX_DETECT_BYTES) {
            Ok((bytes, _)) => match String::from_utf8(bytes) {
                Ok(text) => loaded.push((name, text)),
                Err(_) => unreadable = true,
            },
            Err(crate::workspace::WsError::TooLarge | crate::workspace::WsError::NotText) => unreadable = true,
            Err(_) => {}
        }
    }
    if unreadable {
        return WorkspaceDetection {
            id: "unknown".to_string(),
            spdx: None,
            preset: "unknown",
            summary: "A licence file was oversized or unreadable; fail-closed as unknown.",
            sources: loaded.iter().map(|(n, _)| (*n).to_string()).collect(),
            conflict: false,
        };
    }
    let refs: Vec<(&str, &str)> = loaded.iter().map(|(n, s)| (*n, s.as_str())).collect();
    detect_files(&refs)
}

/// Validates an optional SPDX id or registry id and normalizes it to its canonical registry SPDX string.
/// Empty strings map to `Ok(None)`. Only single canonical registry licences pass (CWE-20, CWE-113).
pub fn check_project_license(spdx: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(raw) = spdx.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 128 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("choose one canonical licence SPDX id");
    }
    let Some(id) = resolve_declared_id(raw) else {
        return Err("choose one canonical licence SPDX id");
    };
    let Some((_, canon, _, _)) = registry_entry(id) else {
        return Err("choose one canonical licence SPDX id");
    };
    Ok(Some(canon.to_string()))
}

/// Builds the opt-in `X-P2P-Project-License` header when a valid canonical SPDX id is set (only the SPDX id leaves).
pub fn project_license_headers(spdx: Option<&str>) -> Vec<(&'static str, String)> {
    match check_project_license(spdx) {
        Ok(Some(canon)) => vec![("X-P2P-Project-License", canon)],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_map_codes_not_text() {
        let b = br#"{"error":{"message":"<script>x</script> secret node-7","code":"licence_unsatisfied"}}"#;
        let m = refusal(503, b).unwrap();
        assert!(m.contains("licence settings") && !m.contains("script") && !m.contains("node-7"));
        assert!(refusal(403, br#"{"error":{"message":"x","code":"licence_conflict"}}"#).is_some());
        // A licence_conflict must be a 403; other codes must be 503.
        assert!(refusal(503, br#"{"error":{"code":"licence_conflict"}}"#).is_none());
        assert!(refusal(403, br#"{"error":{"code":"licence_denied"}}"#).is_none());
        // Unknown codes, bad JSON, wrong status, huge body: not a licence refusal.
        assert!(refusal(503, br#"{"error":{"code":"no_capacity"}}"#).is_none());
        assert!(refusal(503, b"not json").is_none());
        assert!(refusal(400, br#"{"error":{"code":"licence_denied"}}"#).is_none());
        assert!(refusal(503, &vec![b' '; 5000]).is_none());
        for (c, _) in CODES {
            let st = if c == "licence_conflict" { 403 } else { 503 };
            assert!(refusal(st, format!(r#"{{"error":{{"code":"{c}"}}}}"#).as_bytes()).is_some(), "{c}");
        }
    }

    #[test]
    fn receipts_are_allow_listed() {
        let r = receipt(Some("MIT OR Apache-2.0"), Some("attribution, share-alike,BAD Value,<x>")).unwrap();
        assert_eq!(r.spdx, "MIT OR Apache-2.0");
        assert_eq!(r.obligations, vec!["attribution", "share-alike"]);
        assert!(receipt(Some("MIT\r\nX-Evil: 1"), None).is_none());
        assert!(receipt(Some("<script>"), None).is_none());
        assert!(receipt(Some(""), None).is_none());
        assert!(receipt(Some("   "), None).is_none());
        assert!(receipt(None, Some("attribution")).is_none());
        assert!(receipt(Some(&"A".repeat(129)), None).is_none());
        let many = (0..40).map(|i| format!("o{i}")).collect::<Vec<_>>().join(",");
        assert_eq!(receipt(Some("MIT"), Some(&many)).unwrap().obligations.len(), 16);
    }

    #[test]
    fn project_view_keeps_allow_listed_tokens_hx9() {
        let v = serde_json::json!({"object": "project.licence", "project_id": "p1", "active": true,
            "required_flags": ["commercial-allowed", "<b>x</b>"], "required_licences": [],
            "accepted_licences": ["apache-2.0", "mit", "Bad Id"], "uses": ["train"], "allow_unknown": false,
            "redistribute": true, "registry": {"apache-2.0": {"spdx": "Apache-2.0", "flags": ["permissive", "attribution"]},
            "mit": {"spdx": "<script>", "flags": []}}});
        let p = project_view(&v).unwrap();
        assert!(p.active && p.redistribute && !p.allow_unknown);
        assert_eq!(p.required_flags, vec!["commercial-allowed"]);
        assert_eq!(p.accepted_licences, vec!["apache-2.0", "mit"]);
        assert_eq!(
            p.registry,
            vec![RegistryEntry {
                id: "apache-2.0".into(),
                spdx: "Apache-2.0".into(),
                flags: vec!["permissive".into(), "attribution".into()]
            }]
        );
        assert!(project_view(&serde_json::json!({"object": "project"})).is_none());
        let many: Vec<String> = (0..100).map(|i| format!("l{i}")).collect();
        let p = project_view(&serde_json::json!({"object": "project.licence", "accepted_licences": many})).unwrap();
        assert_eq!(p.accepted_licences.len(), MAX_VIEW_LIST);
    }

    /// Real gateway (P2P-AI 58df9f76+): `P2PIDE_REAL_LICENCE_GW`, `P2PIDE_REAL_LICENCE_KEY` (owner key of the
    /// project), `P2PIDE_REAL_LICENCE_PID`, `P2PIDE_REAL_LICENCE_OTHER_KEY` (a key without access). Skipped otherwise.
    /// Driver: scripts/project_licence_e2e.sh.
    #[test]
    fn real_gateway_project_licence_hx9() {
        let (Ok(url), Ok(key), Ok(pid), Ok(other)) = (
            std::env::var("P2PIDE_REAL_LICENCE_GW"),
            std::env::var("P2PIDE_REAL_LICENCE_KEY"),
            std::env::var("P2PIDE_REAL_LICENCE_PID"),
            std::env::var("P2PIDE_REAL_LICENCE_OTHER_KEY"),
        ) else {
            return;
        };
        let gw = crate::gateways::Gateway {
            id: "g".into(),
            name: "g".into(),
            url,
            kind: crate::gateways::Kind::Manual,
            ca_pem: None,
            account: None,
        };
        let c = crate::client::Client::new(&gw, Some(key)).unwrap();
        let p = fetch_project(&c, &pid).unwrap();
        // A new project has no licence block: inactive, unknown refused.
        assert!(!p.active && !p.allow_unknown && p.accepted_licences.is_empty());
        println!(
            "PASS real gateway: project licence view parsed (active={}, accepted={:?})",
            p.active, p.accepted_licences
        );
        let o = crate::client::Client::new(&gw, Some(other)).unwrap();
        assert!(fetch_project(&o, &pid).is_err());
        println!("PASS real gateway: a key without access cannot read it");
        assert!(fetch_project(&c, "../x").is_err());
        println!("PASS bad project id never reaches the network");
    }

    #[test]
    fn shared_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/licence.json")).unwrap();
        for c in v["refusals"].as_array().unwrap() {
            let got = refusal(c["status"].as_u64().unwrap() as u16, c["body"].as_str().unwrap().as_bytes());
            assert_eq!(got, c["want"].as_str(), "{}", c["why"]);
        }
        for c in v["receipts"].as_array().unwrap() {
            let got = receipt(c["license"].as_str(), c["obligations"].as_str());
            let want = if c["want"].is_null() {
                None
            } else {
                Some(serde_json::from_value::<serde_json::Value>(c["want"].clone()).unwrap())
            };
            assert_eq!(got.map(|r| serde_json::to_value(r).unwrap()), want, "{}", c["why"]);
        }
    }

    #[test]
    fn detect_identifies_single_licences_and_fails_closed_p3() {
        let mit = detect_files(&[(
            "LICENSE",
            "MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy.",
        )]);
        assert_eq!(mit.id, "mit");
        assert_eq!(mit.spdx.as_deref(), Some("MIT"));
        assert_eq!(mit.preset, "permissive");
        assert!(!mit.conflict);

        let cargo = detect_files(&[("Cargo.toml", "[package]\nname = \"x\"\nlicense = \"Apache-2.0\"\n")]);
        assert_eq!(cargo.id, "apache-2.0");
        assert_eq!(cargo.spdx.as_deref(), Some("Apache-2.0"));

        let expr = detect_files(&[("package.json", r#"{"license": "MIT OR Apache-2.0"}"#)]);
        assert_eq!(expr.id, "unknown");
        assert_eq!(expr.spdx, None);

        let conflict = detect_files(&[
            ("LICENSE", "Permission is hereby granted, free of charge"),
            ("package.json", r#"{"license": "Apache-2.0"}"#),
        ]);
        assert_eq!(conflict.id, "unknown");
        assert_eq!(conflict.spdx, None);
        assert!(conflict.conflict);

        assert_eq!(check_project_license(Some("gpl-3.0")).unwrap().as_deref(), Some("GPL-3.0-or-later"));
        assert_eq!(check_project_license(None).unwrap(), None);
        assert!(check_project_license(Some("MIT\r\nEvil: 1")).is_err());
        assert!(check_project_license(Some("MIT OR Apache-2.0")).is_err());
        assert_eq!(project_license_headers(Some("mit")), vec![("X-P2P-Project-License", "MIT".to_string())]);
        assert!(project_license_headers(Some("not-a-licence")).is_empty());
    }
}
