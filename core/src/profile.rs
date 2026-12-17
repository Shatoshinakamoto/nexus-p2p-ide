//! profile.rs -- distribution profiles: an organization's preset baked into a build of the IDE (I9 / G-12).
//!
//! Purpose: lets a downstream build (the owner's private master IDE in P2P-AI-Private, or any team) ship the SAME
//! public IDE source with a small JSON file that names the build, offers its gateways and extension list as a
//! settings preset, and lists a few web links (for example the master Boards page). The private side never forks
//! this code (P2P-AI-Private ADR-051 RS-2: consume, do not fork); it only replaces `app/src-tauri/profile/profile.json`
//! in a pinned copy. Page: docs/features/distribution-profile.md; format: docs/files/ide-profile-v1.md.
//!
//! Inputs: the profile file embedded at build time (trusted by whoever built it, but still validated, because a
//! mistake there would otherwise reach every install). Outputs: a validated [`Profile`]; nothing is applied here.
//!
//! Security:
//!   - Strict schema, unknown fields refused, size capped at [`MAX_PROFILE`] (CWE-20, CWE-400).
//!   - The preset is a normal `p2p-ide-settings/v1` bundle checked by `settings_io::parse` (https gateways only,
//!     loopback http for dev, no keys by construction; CWE-522, CWE-918). Applying it still needs the person's Apply
//!     on a preview, and it adds gateways WITHOUT keys (same path as importing a settings file).
//!   - Links: `https://` only (loopback `http://` for dev), host checked by `gateways::check_url`, path limited to an
//!     allow-listed character set, no query, fragment or user info, at most [`MAX_LINKS`] (CWE-601, CWE-79). The UI
//!     shows them as text to copy; the IDE never opens them itself.
//!   - No secrets in a profile: there is no field for one, and the private build fills only public URLs.
//!
//! Dependencies: serde, serde_json (already pinned).
use serde::{Deserialize, Serialize};

use crate::{gateways, settings_io};

/// Schema tag of version 1.
pub const SCHEMA: &str = "p2p-ide-profile/v1";
/// Largest profile accepted (the settings bundle inside has its own 256 KiB cap).
pub const MAX_PROFILE: usize = 300 << 10;
/// Most links in a profile.
pub const MAX_LINKS: usize = 8;
/// Longest build name or link label, in characters.
pub const MAX_LABEL: usize = 40;

/// One web link the build offers (shown as text to copy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub label: String,
    pub url: String,
}

/// The profile file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema: String,
    /// Build name shown in Settings, for example "P2P-AI master". Empty = the plain public build.
    #[serde(default)]
    pub name: String,
    /// Optional settings preset (gateways without keys, routing choices, extension ids).
    #[serde(default)]
    pub settings: Option<settings_io::Bundle>,
    #[serde(default)]
    pub links: Vec<Link>,
}

impl Profile {
    /// True for the plain public build (nothing to show).
    pub fn is_empty(&self) -> bool {
        self.name.is_empty() && self.settings.is_none() && self.links.is_empty()
    }
}

/// Checks a label or build name: trimmed, 1..=[`MAX_LABEL`] characters, no control characters.
fn check_label(s: &str) -> Option<String> {
    let t = s.trim();
    // SECURITY: no control characters (log/terminal injection, CWE-117), bounded length (CWE-400).
    if t.is_empty() || t.chars().count() > MAX_LABEL || t.chars().any(char::is_control) {
        return None;
    }
    Some(t.to_string())
}

/// Checks a link URL: `https://host[:port][/path]` (loopback `http://` allowed for dev).
///
/// SECURITY: the scheme and host go through the gateway URL allow-list parser; the path may only hold
/// `A-Z a-z 0-9 / - _ . ~` and no `..` segment, so there is no query, fragment, user info, encoding or
/// `javascript:` trick (CWE-601, CWE-79, CWE-20).
pub fn check_link_url(url: &str) -> Option<String> {
    let u = url.trim();
    if u.len() > 300 {
        return None;
    }
    let after_scheme = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://"))?;
    let split = after_scheme.find('/').unwrap_or(after_scheme.len());
    let (hostport, path) = after_scheme.split_at(split);
    let scheme_len = u.len() - after_scheme.len();
    let origin = gateways::check_url(&u[..scheme_len + hostport.len()]).ok()?;
    if !path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~')) {
        return None;
    }
    if path.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(format!("{origin}{path}"))
}

/// Parses and fully validates a profile. Returns the normalised profile.
pub fn parse(bytes: &[u8]) -> Result<Profile, String> {
    let bad = || "the build's profile file is not valid".to_string();
    if bytes.len() > MAX_PROFILE {
        return Err(bad());
    }
    let mut p: Profile = serde_json::from_slice(bytes).map_err(|_| bad())?;
    if p.schema != SCHEMA {
        return Err(bad());
    }
    if !p.name.is_empty() {
        p.name = check_label(&p.name).ok_or_else(bad)?;
    }
    if p.links.len() > MAX_LINKS {
        return Err(bad());
    }
    for l in &mut p.links {
        l.label = check_label(&l.label).ok_or_else(bad)?;
        l.url = check_link_url(&l.url).ok_or_else(bad)?;
    }
    if let Some(b) = &p.settings {
        // SECURITY: the preset gets exactly the checks of an imported settings file (re-serialised so nothing
        // skips `settings_io::parse`, CWE-602).
        let text = serde_json::to_vec(b).map_err(|_| bad())?;
        p.settings = Some(settings_io::parse(&text).map_err(|e| e.message())?);
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(json: &str) -> Profile {
        parse(json.as_bytes()).expect("valid profile")
    }
    fn bad(json: &str) {
        assert!(parse(json.as_bytes()).is_err(), "should refuse: {json}");
    }

    #[test]
    fn default_profile_is_empty() {
        let p = ok(include_str!("../../app/src-tauri/profile/profile.json"));
        assert!(p.is_empty());
    }

    #[test]
    fn full_profile_is_normalised() {
        let p = ok(r#"{"schema":"p2p-ide-profile/v1","name":"  P2P-AI master ",
            "settings":{"schema":"p2p-ide-settings/v1","exported_at":0,
              "gateways":[{"name":"Master","url":"https://Master.Example.org/","kind":"manual"}],
              "extensions":["rust-lang.rust-analyzer"]},
            "links":[{"label":"Boards","url":"https://master.example.org/boards"},
                     {"label":"Dev","url":"http://127.0.0.1:5173/"}]}"#);
        assert_eq!(p.name, "P2P-AI master");
        assert_eq!(p.settings.as_ref().unwrap().gateways[0].url, "https://master.example.org");
        assert_eq!(p.links[0].url, "https://master.example.org/boards");
        assert_eq!(p.links[1].url, "http://127.0.0.1:5173/");
        assert!(!p.is_empty());
    }

    #[test]
    fn hostile_links_are_refused() {
        for url in [
            "javascript:alert(1)",
            "http://example.org/",         // plain http off loopback (NIST SC-8)
            "https://user@example.org/",   // user info hides the host
            "https://example.org/a?b=c",   // query
            "https://example.org/a#x",     // fragment
            "https://example.org/%2e%2e/", // encoding
            "https://example.org/a/../b",  // traversal segment
            "https://example.org\\@evil/", // backslash trick
            "data:text/html,hi",
        ] {
            assert!(check_link_url(url).is_none(), "{url}");
            bad(&format!(
                r#"{{"schema":"p2p-ide-profile/v1","links":[{{"label":"x","url":"{}"}}]}}"#,
                url.replace('\\', "\\\\")
            ));
        }
    }

    #[test]
    fn schema_limits_and_unknown_fields() {
        bad(r#"{"schema":"p2p-ide-profile/v2"}"#);
        bad(r#"{"schema":"p2p-ide-profile/v1","token":"x"}"#);
        bad(r#"{"schema":"p2p-ide-profile/v1","name":"a\u0007b"}"#);
        bad(&format!(r#"{{"schema":"p2p-ide-profile/v1","name":"{}"}}"#, "x".repeat(41)));
        let links: Vec<String> = (0..9).map(|i| format!(r#"{{"label":"l{i}","url":"https://e.org/{i}"}}"#)).collect();
        bad(&format!(r#"{{"schema":"p2p-ide-profile/v1","links":[{}]}}"#, links.join(",")));
        bad(&" ".repeat(MAX_PROFILE + 1));
    }

    #[test]
    fn preset_gets_settings_checks() {
        // An http gateway off loopback and an unknown key field are refused exactly as in a settings file.
        bad(r#"{"schema":"p2p-ide-profile/v1","settings":{"schema":"p2p-ide-settings/v1","exported_at":0,
            "gateways":[{"name":"M","url":"http://example.org","kind":"manual"}]}}"#);
        bad(r#"{"schema":"p2p-ide-profile/v1","settings":{"schema":"p2p-ide-settings/v1","exported_at":0,
            "gateways":[{"name":"M","url":"https://example.org","kind":"manual","api_key":"k"}]}}"#);
    }
}
