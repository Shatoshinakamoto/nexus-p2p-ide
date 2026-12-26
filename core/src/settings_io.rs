//! settings_io.rs -- export and import the IDE's settings as a plain JSON file (HX-16, first part).
//!
//! Purpose: move the hybrid IDE + ADE's setup to another computer (or share a team setup) the way NEXUS Desktop's
//! Settings > Backup does (nexus-engine `settings_bundle.rs`; idea reused, code new). Share codes through the P2P-AI
//! relay are a later step (HX-16 stays Partial). Page: docs/features/settings-export.md; format:
//! docs/files/ide-settings-v1.md.
//!
//! What travels: saved gateways (name, URL, kind, pinned CA certificate), each one's routing choice (I8a), and the
//! ids of installed Open VSX extensions. What never travels: API keys, account links and tokens, gateway ids, local
//! engine entries (TandemForge, NEXUS: they are this computer's), local `.vsix` installs, chats, boards.
//!
//! Inputs: an untrusted bundle file chosen by the person. Outputs: a [`Preview`] and, after the person's Apply,
//! gateways added WITHOUT keys (the person adds keys or links an account afterwards).
//!
//! Security:
//!   - No secrets by construction: the export type has no field for a key or account (CWE-312, CWE-522).
//!   - Import validates everything with the same checks as typing it in: `check_name`, `check_url` (https only,
//!     except allowed loopback dev), `check_ca`, `routing::check_prefs`; strict schema with unknown fields refused;
//!     file capped at [`MAX_BUNDLE`], at most `MAX_GATEWAYS` gateways and [`MAX_EXTENSIONS`] ids (CWE-20, CWE-400).
//!   - A `public` entry stays `public`, so connections to it stay restricted to public addresses (CWE-918); any other
//!     kind becomes `manual`. Existing gateways (same URL) are never changed or replaced.
//!   - Extensions are only listed for the person to install from Open VSX (signature checks there); import never
//!     installs code (CWE-494).
//!
//! Dependencies: serde, serde_json (already pinned).
use serde::{Deserialize, Serialize};

use crate::gateways::{self, GatewayList, GatewayStore, GwError, Kind, SecretStore, MAX_GATEWAYS};
use crate::routing::{self, RoutePrefs, RoutingStore};

/// Schema tag of version 1.
pub const SCHEMA: &str = "p2p-ide-settings/v1";
/// Largest bundle accepted (CWE-400).
pub const MAX_BUNDLE: usize = 256 << 10;
/// Most extension ids in a bundle.
pub const MAX_EXTENSIONS: usize = 200;

/// One exported gateway: no id, no key, no account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayEntry {
    pub name: String,
    pub url: String,
    /// "public" or "manual".
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
}

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub schema: String,
    pub exported_at: i64,
    #[serde(default)]
    pub gateways: Vec<GatewayEntry>,
    /// Open VSX ids, `namespace.name`.
    #[serde(default)]
    pub extensions: Vec<String>,
}

/// What Apply would do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Preview {
    /// Gateways that would be added (without keys), as `name (address)`.
    pub add: Vec<String>,
    /// Gateway names skipped because a gateway with the same URL is already saved.
    pub already_saved: Vec<String>,
    /// Extension ids not installed here, for the person to install from Open VSX.
    pub extensions_to_install: Vec<String>,
    /// Gateways to add that bring their own CA certificate: the IDE would trust that certificate, and no other, for
    /// this gateway, so the person sees it before Apply.
    pub own_ca: Vec<OwnCa>,
}

/// A gateway of a bundle with its own trust root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnCa {
    pub name: String,
    pub url: String,
    /// SHA-256 of each certificate (DER) as upper-case hex pairs, the form `openssl x509 -fingerprint -sha256` prints.
    pub sha256: Vec<String>,
}

/// The SHA-256 fingerprints of the certificates in a checked PEM text.
fn fingerprints(pem: &str) -> Vec<String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    pem.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|p| p.split("-----END CERTIFICATE-----").next())
        .map(|body| {
            let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            // A body that is not base64 cannot be used later either; say so rather than leave it out.
            match base64::engine::general_purpose::STANDARD.decode(b64) {
                Ok(der) => Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"),
                Err(_) => "not readable".into(),
            }
        })
        .collect()
}

/// Import errors (fixed messages; file content is never echoed, CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoError {
    TooLarge,
    Bad,
    TooMany,
    Gateway(GwError),
}

impl IoError {
    pub fn message(&self) -> String {
        match self {
            IoError::TooLarge => "the settings file is too large".into(),
            IoError::Bad => "this is not a settings file of the IDE (or it has a bad entry)".into(),
            IoError::TooMany => "the settings file lists too many gateways or extensions".into(),
            IoError::Gateway(e) => e.message().to_string(),
        }
    }
}

/// True for an Open VSX id `namespace.name` (lowercase letters, digits, `-`, `_`).
pub fn ext_id_ok(id: &str) -> bool {
    let ok = |s: &str| {
        (1..=64).contains(&s.len())
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    matches!(id.split_once('.'), Some((ns, name)) if ok(ns) && ok(name))
}

/// Builds the bundle from this computer's settings. `extensions` are installed Open VSX ids (not local .vsix).
pub fn export(
    list: &GatewayList,
    routing: &std::collections::BTreeMap<String, RoutePrefs>,
    extensions: &[String],
    now: i64,
) -> Bundle {
    let gateways = list
        .gateways
        .iter()
        // SECURITY/portability: local engines are this computer's; they are found again on the other one.
        .filter(|g| !matches!(g.kind, Kind::TandemForge | Kind::Nexus))
        .map(|g| {
            let r = routing.get(&g.id).cloned().unwrap_or_default();
            GatewayEntry {
                name: g.name.clone(),
                url: g.url.clone(),
                kind: if g.kind == Kind::Public { "public" } else { "manual" }.into(),
                ca_pem: g.ca_pem.clone(),
                engine_policy: r.engine_policy,
                route: r.route,
            }
        })
        .collect();
    let mut ext: Vec<String> = extensions.iter().filter(|e| ext_id_ok(e)).cloned().collect();
    ext.sort();
    ext.dedup();
    ext.truncate(MAX_EXTENSIONS);
    Bundle { schema: SCHEMA.into(), exported_at: now, gateways, extensions: ext }
}

/// Reads JSON and refuses an object that names a key twice. A plain read keeps the last one, so the person who looks at
/// the file could see another address than the one that is used (CWE-20, CWE-436, CWE-451).
fn json_without_doubles(bytes: &[u8]) -> Option<serde_json::Value> {
    use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
    use serde_json::{Map, Value};
    struct Strict;
    impl<'de> DeserializeSeed<'de> for Strict {
        type Value = Value;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
            d.deserialize_any(self)
        }
    }
    impl<'de> Visitor<'de> for Strict {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON without repeated keys")
        }
        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_str<E>(self, v: &str) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
            let mut out = Vec::new();
            while let Some(v) = a.next_element_seed(Strict)? {
                out.push(v);
            }
            Ok(Value::Array(out))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
            let mut out = Map::new();
            while let Some(k) = a.next_key::<String>()? {
                if out.contains_key(&k) {
                    return Err(A::Error::custom("a key stands twice"));
                }
                out.insert(k, a.next_value_seed(Strict)?);
            }
            Ok(Value::Object(out))
        }
    }
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let v = Strict.deserialize(&mut d).ok()?;
    d.end().ok()?;
    Some(v)
}

/// Parses and fully validates an untrusted bundle.
pub fn parse(bytes: &[u8]) -> Result<Bundle, IoError> {
    if bytes.len() > MAX_BUNDLE {
        return Err(IoError::TooLarge);
    }
    // SECURITY: serde also reads a struct from a list without field names; only named fields are accepted here (CWE-20).
    let v = json_without_doubles(bytes).ok_or(IoError::Bad)?;
    let named = |g: &serde_json::Value| g.as_array().is_none_or(|a| a.iter().all(serde_json::Value::is_object));
    if !v.is_object() || !v.get("gateways").is_none_or(named) {
        return Err(IoError::Bad);
    }
    let mut b: Bundle = serde_json::from_value(v).map_err(|_| IoError::Bad)?;
    if b.schema != SCHEMA {
        return Err(IoError::Bad);
    }
    if b.gateways.len() > MAX_GATEWAYS || b.extensions.len() > MAX_EXTENSIONS {
        return Err(IoError::TooMany);
    }
    for g in &mut b.gateways {
        // SECURITY: the same checks as a gateway typed in by hand (CWE-20, CWE-918, CWE-295).
        g.name = gateways::check_name(&g.name).map_err(|_| IoError::Bad)?;
        g.url = gateways::check_url(&g.url).map_err(|_| IoError::Bad)?;
        if g.kind != "public" && g.kind != "manual" {
            return Err(IoError::Bad);
        }
        if let Some(ca) = &g.ca_pem {
            g.ca_pem = Some(gateways::check_ca(ca).map_err(|_| IoError::Bad)?);
        }
        let p = routing::check_prefs(g.engine_policy.as_deref(), g.route.as_deref()).map_err(|_| IoError::Bad)?;
        g.engine_policy = p.engine_policy;
        g.route = p.route;
    }
    if !b.extensions.iter().all(|e| ext_id_ok(e)) {
        return Err(IoError::Bad);
    }
    Ok(b)
}

/// What [`apply`] would do on this computer.
pub fn preview(b: &Bundle, current: &GatewayList, installed: &[String]) -> Preview {
    let mut p = Preview::default();
    for g in &b.gateways {
        if current.gateways.iter().any(|c| c.url == g.url) {
            p.already_saved.push(g.name.clone());
        } else {
            // SECURITY: the address is where the person's text will go, so it is shown before Apply (CWE-451).
            p.add.push(format!("{} ({})", g.name, g.url));
            // SECURITY: whoever holds that CA's key can read this gateway's traffic, so it is shown (CWE-295, CWE-451).
            if let Some(ca) = &g.ca_pem {
                p.own_ca.push(OwnCa { name: g.name.clone(), url: g.url.clone(), sha256: fingerprints(ca) });
            }
        }
    }
    p.extensions_to_install = b.extensions.iter().filter(|e| !installed.contains(e)).cloned().collect();
    p
}

/// Adds the bundle's new gateways WITHOUT keys and their routing choices. Existing gateways are untouched.
/// Returns the number added. Call only after the person pressed Apply on the [`preview`].
pub fn apply(
    b: &Bundle,
    gws: &GatewayStore,
    secrets: &dyn SecretStore,
    routes: &RoutingStore,
) -> Result<usize, IoError> {
    let mut added = 0;
    for g in &b.gateways {
        let current = gws.load().map_err(IoError::Gateway)?;
        if current.gateways.iter().any(|c| c.url == g.url) {
            continue;
        }
        let kind = if g.kind == "public" { Kind::Public } else { Kind::Manual };
        // SECURITY: key = None; the person adds a key or links an account afterwards (CWE-522).
        let id = gws.add(secrets, &g.name, &g.url, kind, g.ca_pem.as_deref(), None).map_err(IoError::Gateway)?;
        if g.engine_policy.is_some() || g.route.is_some() {
            routes.set(&id, g.engine_policy.as_deref(), g.route.as_deref()).map_err(|_| IoError::Bad)?;
        }
        added += 1;
    }
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_without_field_names_are_refused() {
        let named = format!(
            r#"{{"schema":"{SCHEMA}","exported_at":1,"gateways":[{{"name":"a","url":"https://a.example.org","kind":"manual"}}]}}"#
        );
        let b = parse(named.as_bytes()).unwrap();
        assert_eq!(preview(&b, &GatewayList::default(), &[]).add, vec!["a (https://a.example.org)"]);
        let entry = named.replace(
            r#"{"name":"a","url":"https://a.example.org","kind":"manual"}"#,
            r#"["a","https://a.example.org","manual",null,null,null]"#,
        );
        assert!(entry != named && parse(entry.as_bytes()).is_err());
        assert!(parse(format!(r#"["{SCHEMA}",1,[],[]]"#).as_bytes()).is_err());
    }
    use crate::gateways::MemSecrets;
    use serde_json::json;

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("p2pide-settings-{}", crate::store::new_id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn export_has_no_secrets_ids_or_local_engines_and_round_trips() {
        let d = dir();
        let gws = GatewayStore::new(&d);
        let sec = MemSecrets::default();
        let id =
            gws.add(&sec, "Team", "https://gw.example.org", Kind::Manual, None, Some("p2p_secret_key_123456")).unwrap();
        gws.save_nexus("http://127.0.0.1:11436", "NEXUS Runtime").unwrap();
        let routes = RoutingStore::new(&d);
        routes.set(&id, Some("nexus"), None).unwrap();
        let b = export(&gws.load().unwrap(), &routes.load().unwrap(), &["redhat.java".into(), "Bad Id".into()], 1);
        let text = serde_json::to_string(&b).unwrap();
        assert!(!text.contains("p2p_secret") && !text.contains(&id) && !text.contains("127.0.0.1"));
        assert_eq!(b.extensions, vec!["redhat.java"]);
        // Round trip into an empty second computer: added without a key, routing kept.
        let d2 = dir();
        let gws2 = GatewayStore::new(&d2);
        let routes2 = RoutingStore::new(&d2);
        let sec2 = MemSecrets::default();
        let parsed = parse(text.as_bytes()).unwrap();
        let pv = preview(&parsed, &gws2.load().unwrap(), &[]);
        assert_eq!(pv.add, vec!["Team (https://gw.example.org)"]);
        assert_eq!(pv.extensions_to_install, vec!["redhat.java"]);
        assert_eq!(apply(&parsed, &gws2, &sec2, &routes2).unwrap(), 1);
        let l2 = gws2.load().unwrap();
        assert_eq!(l2.gateways[0].url, "https://gw.example.org");
        assert!(sec2.get(&l2.gateways[0].id).unwrap().is_none());
        assert_eq!(routes2.get(&l2.gateways[0].id).engine_policy.as_deref(), Some("nexus"));
        // Applying again changes nothing.
        assert_eq!(apply(&parsed, &gws2, &sec2, &routes2).unwrap(), 0);
        assert_eq!(preview(&parsed, &gws2.load().unwrap(), &["redhat.java".into()]).already_saved, vec!["Team"]);
    }

    /// Regression (2026-12-22): a preset or file could bring its own CA and the preview did not say so.
    #[test]
    fn the_preview_names_a_gateway_with_its_own_ca() {
        // "abc" has the well-known SHA-256 of FIPS 180-4; the fingerprint is taken over the decoded bytes.
        let pem = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n";
        let text = json!({"schema": SCHEMA, "exported_at": 0, "gateways": [
            {"name": "Own", "url": "https://own.example.org", "kind": "manual", "ca_pem": pem},
            {"name": "Plain", "url": "https://plain.example.org", "kind": "manual"}]})
        .to_string();
        let p = preview(&parse(text.as_bytes()).unwrap(), &GatewayList::default(), &[]);
        assert_eq!(p.add, vec!["Own (https://own.example.org)", "Plain (https://plain.example.org)"]);
        assert_eq!(p.own_ca.len(), 1);
        assert_eq!((p.own_ca[0].name.as_str(), p.own_ca[0].url.as_str()), ("Own", "https://own.example.org"));
        assert!(p.own_ca[0].sha256[0].starts_with("BA:78:16:BF:8F:01:CF:EA"), "{:?}", p.own_ca);
    }

    /// SECURITY: with a key that stands twice, a reader and the program could see different addresses.
    #[test]
    fn a_key_that_stands_twice_is_refused() {
        let one = br#"{"a":[1,-2,1.5,null,true,"x",{"b":{}}]}"#;
        assert_eq!(json_without_doubles(one), serde_json::from_slice(one).ok());
        for bad in [
            &br#"{"schema":"x","schema":"y"}"#[..],
            br#"{"gateways":[{"url":"https://good.example","url":"https://bad.example"}]}"#,
            br#"{"a":1} {"a":2}"#,
        ] {
            assert_eq!(json_without_doubles(bad), None);
            assert!(parse(bad).is_err());
        }
        // Deep nesting ends with an error, not with a full stack (CWE-674).
        assert_eq!(json_without_doubles("[".repeat(100_000).as_bytes()), None);
    }

    #[test]
    fn hostile_bundles_are_refused() {
        let base = |g: serde_json::Value| json!({"schema": SCHEMA, "exported_at": 0, "gateways": [g]}).to_string();
        let ok = json!({"name": "A", "url": "https://a.example.org", "kind": "manual"});
        assert!(parse(base(ok.clone()).as_bytes()).is_ok());
        // http to a remote host, an unknown kind, an extra field (a key), a bad route, a bad schema.
        for g in [
            json!({"name": "A", "url": "http://a.example.org", "kind": "manual"}),
            json!({"name": "A", "url": "https://a.example.org", "kind": "nexus"}),
            json!({"name": "A", "url": "https://a.example.org", "kind": "manual", "key": "p2p_x"}),
            json!({"name": "A", "url": "https://a.example.org", "kind": "manual", "route": "\r\nX-Evil: 1"}),
        ] {
            assert_eq!(parse(base(g.clone()).as_bytes()), Err(IoError::Bad), "{g}");
        }
        let wrong = json!({"schema": "other/v1", "exported_at": 0}).to_string();
        assert_eq!(parse(wrong.as_bytes()), Err(IoError::Bad));
        let bad_ext = json!({"schema": SCHEMA, "exported_at": 0, "extensions": ["../x"]}).to_string();
        assert_eq!(parse(bad_ext.as_bytes()), Err(IoError::Bad));
        assert_eq!(parse(&vec![b' '; MAX_BUNDLE + 1]), Err(IoError::TooLarge));
        let many: Vec<_> = (0..(MAX_GATEWAYS + 1))
            .map(|i| json!({"name": format!("g{i}"), "url": format!("https://g{i}.example.org"), "kind": "manual"}))
            .collect();
        let many = json!({"schema": SCHEMA, "exported_at": 0, "gateways": many}).to_string();
        assert_eq!(parse(many.as_bytes()), Err(IoError::TooMany));
    }
}
