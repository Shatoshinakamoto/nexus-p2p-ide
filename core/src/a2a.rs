//! a2a -- Agent2Agent (A2A) 1.0 dispatch of ADE board items to outside agents (plan A2A-3; owner decision
//! "Full core opt in", 2026-12-21).
//!
//! Purpose: the person can hand one Agent workspace item to an allow-listed A2A agent (another vendor's agent, or a
//! NEXUS P2P gateway with `GATEWAY_A2A=true`), follow the remote task, and answer the write questions it raises. The
//! remote task's state comes back as a board note written as the *model* actor, so it can never approve, record a
//! check or mark work done (`ade.rs` rules). Same allow-list format and checks as NEXUS's `nexus a2a`
//! (nexus-engine `claude-rust/core/src/a2a_client.rs`); design record: nexus-p2p-network
//! `docs/features/a2a-protocol-support.md`.
//!
//! Adopt from directory (plan A2A-4a, IDE side, 2026-12-22): a NEXUS hub on the allow-list can publish a signed list
//! of its federation members' cards and keys (`GATEWAY_A2A_DIRECTORY`). `Net::directory` fetches it from the hub's
//! verified card host and checks it with the hub's pinned key and the clock; the person then picks a member, and
//! the member joins the allow-list only after its own card verifies with the listed key.
//!
//! OPT-IN: off unless `NEXUS_A2A_CLIENT=1` and the local NEXUS runtime says Offline Mode is off (an unreachable
//! runtime counts as on). Nothing else in the crate calls this module.
//!
//! Inputs: webview requests (agent name, item text, ids), remote Agent Cards and JSON-RPC answers (untrusted), the
//! allow-list file. Outputs: JSON for the view; notes on the ADE board (via the caller); the allow-list file.
//!
//! Security controls (CWE / NIST / OWASP):
//!   * Off by default, refused in Offline Mode (CISA Secure by Design, NIST CM-7, SC-7, CWE-1188).
//!   * Only allow-listed agents; each card must carry a JWS EdDSA signature over its RFC 8785 form that verifies with
//!     the pinned Ed25519 key (no "alg":"none"); re-checked on every call (CWE-345, CWE-347, NIST SC-8, SC-13).
//!   * https only (http only on this computer), no redirects, no proxy for loopback; JSON-RPC only on the card's
//!     host (CWE-319, CWE-601, CWE-918).
//!   * Tokens only from `NEXUS_A2A_TOKEN_*` environment variables at call time, never stored or returned
//!     (CWE-522, CWE-532, CWE-798).
//!   * Remote text cleaned of control, zero-width and bidi characters, capped, and labelled untrusted; it only
//!     becomes a note, never an instruction or a check (CWE-74, CWE-150, OWASP LLM01).
//!   * A task that holds a known secret shape is refused before any network traffic (FQK-13, CWE-201).
//!   * Hub directories: signed with the hub's pinned key, at most 2 h valid, expired lists refused, every entry
//!     re-checked; adopting still verifies the member's own card first (CWE-294, CWE-347, CWE-613).
//!   * Answers capped at 4 MiB with timeouts (CWE-400); the allow-list file is read capped, links refused, written
//!     atomically and owner-only, and any bad entry refuses the whole file (CWE-20, CWE-59, CWE-732).
//!
//! Dependencies: ureq, ed25519-dalek, base64, serde_json, getrandom (all already in the crate); `store` for IO.

use crate::store::{self, StoreError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Environment switch shared with NEXUS (`nexus a2a`): off unless "1", "on" or "true".
pub const ENV_GATE: &str = "NEXUS_A2A_CLIENT";
/// The only protocol version spoken (owner decision D4).
pub const A2A_VERSION: &str = "1.0";
/// Largest answer read from an agent.
pub const MAX_ANSWER_BYTES: u64 = 4 * 1024 * 1024;
/// Largest allow-list file.
const MAX_REGISTRY_BYTES: u64 = 256 * 1024;
/// Most agents on the allow-list.
pub const MAX_AGENTS: usize = 64;
/// Longest task text sent.
pub const MAX_TASK_BYTES: usize = 64 * 1024;
/// Longest remote text kept.
const MAX_PRINT_CHARS: usize = 12_000;

/// True when the person switched A2A on for this computer.
pub fn gate_on() -> bool {
    matches!(std::env::var(ENV_GATE).as_deref().map(str::trim), Ok("1" | "on" | "true"))
}

// RFC 8785 canonical JSON and card signatures.

/// Encodes `v` as RFC 8785 (JCS) canonical JSON for the value kinds an Agent Card holds: objects (keys sorted by
/// UTF-16 code units), arrays, strings, booleans, null and integers.
/// @returns the canonical text, or an error for a non-integer number (refused rather than risk a form the signer
/// did not produce) or nesting deeper than 64.
pub fn canonical_json(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    jcs(v, &mut out, 0)?;
    Ok(out)
}

fn jcs(v: &Value, out: &mut String, depth: usize) -> Result<(), String> {
    // SECURITY: bounded recursion on untrusted JSON (CWE-674).
    if depth > 64 {
        return Err("the card is nested too deeply".into());
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err("the card holds a non-integer number".into());
            }
        }
        Value::String(s) => jcs_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(x, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            // RFC 8785 3.2.3: sort by UTF-16 code units, not by UTF-8 bytes.
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_string(k, out);
                out.push(':');
                jcs(&m[*k], out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// JCS string form: escapes only `"`, `\` and control characters (short forms where JSON has them).
fn jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses a pinned key: 64 hex digits (an Ed25519 public key).
pub fn parse_key(hex: &str) -> Result<[u8; 32], String> {
    let h = hex.trim();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the key must be 64 hex digits (an Ed25519 public key)".into());
    }
    let mut k = [0u8; 32];
    for (i, chunk) in h.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "bad key")?;
        k[i] = u8::from_str_radix(s, 16).map_err(|_| "bad key")?;
    }
    Ok(k)
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Checks an Agent Card against a pinned Ed25519 key; returns the card when one of its signatures verifies.
/// Security: JWS (A2A 1.0 section 8.4) over `protected + "." + b64url(JCS(card without "signatures"))`; only
/// "alg":"EdDSA" (CWE-347, CWE-327).
pub fn verify_card(raw: &[u8], key: &[u8; 32]) -> Result<Value, String> {
    let card: Value = serde_json::from_slice(raw).map_err(|_| "the Agent Card is not JSON".to_string())?;
    let obj = card.as_object().ok_or("the Agent Card is not a JSON object")?;
    let sigs = obj
        .get("signatures")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or("the Agent Card is not signed")?;
    let mut body: Map<String, Value> = obj.clone();
    body.remove("signatures");
    let payload = URL_SAFE_NO_PAD.encode(canonical_json(&Value::Object(body))?);
    let vk = VerifyingKey::from_bytes(key).map_err(|_| "the pinned key is not an Ed25519 key".to_string())?;
    for s in sigs.iter().take(8) {
        let (Some(prot), Some(sig)) =
            (s.get("protected").and_then(Value::as_str), s.get("signature").and_then(Value::as_str))
        else {
            continue;
        };
        let Ok(hdr_raw) = URL_SAFE_NO_PAD.decode(prot) else { continue };
        let Ok(sig_raw) = URL_SAFE_NO_PAD.decode(sig) else { continue };
        let Ok(hdr) = serde_json::from_slice::<Value>(&hdr_raw) else { continue };
        if hdr.get("alg").and_then(Value::as_str) != Some("EdDSA") {
            continue;
        }
        let Ok(sig) = Signature::from_slice(&sig_raw) else { continue };
        if vk.verify(format!("{prot}.{payload}").as_bytes(), &sig).is_ok() {
            return Ok(card);
        }
    }
    Err("the Agent Card is not signed with the pinned key".into())
}

// Addresses and untrusted text.

/// A checked agent address (scheme, host, port), parsed with the `http` crate that ureq already brings in, so no
/// extra URL dependency is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    scheme: String,
    host: String,
    port: u16,
    text: String,
}

impl Addr {
    /// `http` or `https`.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }
    /// The host, IPv6 literals in brackets.
    pub fn host_str(&self) -> Option<&str> {
        Some(&self.host)
    }
    /// The port, or 80/443 by scheme.
    pub fn port_or_known_default(&self) -> Option<u16> {
        Some(self.port)
    }
    /// The full address as given (trimmed).
    pub fn as_str(&self) -> &str {
        &self.text
    }
    /// Same scheme, host and port with an absolute path.
    pub fn with_path(&self, path: &str) -> String {
        format!("{}://{}:{}{}", self.scheme, self.host, self.port, path)
    }
}

fn is_loopback(u: &Addr) -> bool {
    matches!(u.host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// Checks an agent address: https anywhere, or http to this computer; no user info, no fragment.
/// Security: plain text never leaves the computer (CWE-319); no credentials in URLs (CWE-598).
pub fn check_url(raw: &str) -> Result<Addr, String> {
    let text = raw.trim();
    // SECURITY: refuse control characters, spaces and fragments before parsing (CWE-20).
    if text.is_empty() || text.len() > 2048 || text.chars().any(|c| c.is_control() || c == ' ' || c == '#') {
        return Err("not a URL".into());
    }
    let uri: ureq::http::Uri = text.parse().map_err(|_| "not a URL".to_string())?;
    let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
    let auth = uri.authority().ok_or("not a URL")?;
    if auth.as_str().contains('@') {
        return Err("the address must have no user name, password or fragment".into());
    }
    let host = auth.host().to_ascii_lowercase();
    let port = match (auth.port_u16(), scheme.as_str()) {
        (Some(p), _) => p,
        (None, "https") => 443,
        (None, "http") => 80,
        _ => 0,
    };
    let a = Addr { scheme, host, port, text: text.to_string() };
    let ok_scheme = a.scheme == "https" || (a.scheme == "http" && is_loopback(&a));
    if !ok_scheme || a.host.is_empty() {
        return Err("the address must be https (or http on this computer)".into());
    }
    Ok(a)
}

/// The JSON-RPC address a verified card names, protocol version 1.0, on the card's own host.
/// Security: a card cannot send the person's token to another host (CWE-918, CWE-522).
pub fn jsonrpc_url(card: &Value, card_url: &Addr) -> Result<Addr, String> {
    let ifs = card.get("supportedInterfaces").and_then(Value::as_array).ok_or("the card names no interfaces")?;
    for i in ifs {
        if i.get("protocolBinding").and_then(Value::as_str) != Some("JSONRPC") {
            continue;
        }
        let v = i.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
        if v != A2A_VERSION && !v.starts_with("1.0.") {
            continue;
        }
        let Some(raw) = i.get("url").and_then(Value::as_str) else { continue };
        let u = check_url(raw)?;
        if u.scheme() != card_url.scheme()
            || u.host_str() != card_url.host_str()
            || u.port_or_known_default() != card_url.port_or_known_default()
        {
            return Err("the card's JSON-RPC address is not on the card's own host".into());
        }
        return Ok(u);
    }
    Err("the card offers no A2A 1.0 JSON-RPC interface".into())
}

/// Most entries a hub directory may list (same cap as the NEXUS CLI and the gateway).
pub const MAX_DIR_ENTRIES: usize = 512;

/// One member of a hub's signed directory (plan A2A-4a): its id, cleaned display name, card address and key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub id: String,
    pub name: String,
    pub card_url: String,
    pub key: [u8; 32],
}

/// The directory address of a NEXUS hub: its card's JSON-RPC address with `/a2a/v1` replaced by `/a2a/directory`.
/// Security: derived from the verified card, so the request stays on the card's own host (CWE-918).
pub fn directory_url(card: &Value, card_url: &Addr) -> Result<Addr, String> {
    let rpc = jsonrpc_url(card, card_url)?;
    let uri: ureq::http::Uri = rpc.as_str().parse().map_err(|_| "not a URL".to_string())?;
    let base = uri.path().strip_suffix("/a2a/v1").ok_or("that agent is not a NEXUS gateway (no /a2a/v1 address)")?;
    check_url(&rpc.with_path(&format!("{base}/a2a/directory")))
}

/// Checks a hub directory against the hub's pinned key and the clock, and returns its entries.
/// Security: same JWS EdDSA check as a card (CWE-347); refused once `expiresAt` has passed, when it claims more
/// than two hours of validity or an issue time more than five minutes ahead (CWE-294, CWE-613); every entry is
/// re-checked (address rules of `check_url`, 64-hex key, plain id) and its name cleaned (CWE-20, CWE-150). Any bad
/// entry refuses the whole directory, so a half-trusted list is never shown.
pub fn verify_directory(raw: &[u8], hub_key: &[u8; 32], now_unix: i64) -> Result<Vec<DirEntry>, String> {
    let doc =
        verify_card(raw, hub_key).map_err(|_| "the directory is not signed with the hub's pinned key".to_string())?;
    if doc.get("version").and_then(Value::as_i64) != Some(1) {
        return Err("the directory has an unknown version".into());
    }
    let issued = doc.get("issuedAt").and_then(Value::as_i64).ok_or("the directory has no issuedAt")?;
    let expires = doc.get("expiresAt").and_then(Value::as_i64).ok_or("the directory has no expiresAt")?;
    if expires <= now_unix || issued > now_unix.saturating_add(300) || expires.saturating_sub(issued) > 7200 {
        return Err("the directory is expired or not yet valid (check this computer's clock)".into());
    }
    let list = doc.get("agents").and_then(Value::as_array).ok_or("the directory has no agents list")?;
    if list.len() > MAX_DIR_ENTRIES {
        return Err("the directory is too long".into());
    }
    let mut out = Vec::with_capacity(list.len());
    for e in list {
        let s = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("");
        let id = s("id");
        // SECURITY: allow-listed id characters only, so an id can't carry markup or control text (CWE-20).
        if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return Err("the directory has an entry with a bad id".into());
        }
        check_url(s("cardUrl"))?;
        out.push(DirEntry {
            id: id.to_string(),
            name: clean_remote(s("name"), 80),
            card_url: s("cardUrl").trim().to_string(),
            key: parse_key(s("key"))?,
        });
    }
    Ok(out)
}

/// Seconds since 1970 (0 if the clock is before it, which makes every directory look expired: fail closed).
pub fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------
// Untrusted text
// ---------------------------------------------------------------------------------------------------------------

/// Makes remote text safe to print: drops control characters other than newline and tab, zero-width and bidi
/// marks, and cuts it to `max` characters.
/// Security: a remote agent cannot move the cursor, rewrite earlier lines or hide text (CWE-150, CWE-74).
pub fn clean_remote(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, c) in s.chars().enumerate() {
        if n >= max {
            out.push_str(" [cut]");
            break;
        }
        let u = c as u32;
        let bad = (u < 0x20 && c != '\n' && c != '\t')
            || (0x7f..=0x9f).contains(&u)
            || (0x200b..=0x200f).contains(&u)
            || (0x202a..=0x202e).contains(&u)
            || (0x2066..=0x2069).contains(&u)
            || u == 0xfeff;
        if !bad {
            out.push(c);
        }
    }
    out
}

/// One allowed agent.
#[derive(Debug, Clone, PartialEq)]
pub struct Agent {
    /// Short name the person types: 1-32 of a-z, 0-9 and "-".
    pub name: String,
    /// The Agent Card address (https, or http on this computer).
    pub card_url: String,
    /// The pinned Ed25519 card key.
    pub key: [u8; 32],
    /// Name of the environment variable holding the bearer token, if the agent needs one.
    pub token_env: Option<String>,
}

/// Checks an agent name.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Checks a token variable name: `NEXUS_A2A_TOKEN_` then 1-40 of A-Z, 0-9 and "_".
/// Security: a fixed prefix means an entry cannot make NEXUS send another secret (for example a cloud key) to an
/// agent (CWE-522).
pub fn valid_token_env(n: &str) -> bool {
    n.strip_prefix("NEXUS_A2A_TOKEN_").is_some_and(|r| {
        !r.is_empty() && r.len() <= 40 && r.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    })
}

impl Agent {
    fn to_json(&self) -> Value {
        json!({"name": self.name, "card_url": self.card_url, "key": to_hex(&self.key), "token_env": self.token_env})
    }

    fn from_json(v: &Value) -> Result<Agent, String> {
        let name = v.get("name").and_then(Value::as_str).filter(|n| valid_name(n)).ok_or("an entry has a bad name")?;
        let card_url = v.get("card_url").and_then(Value::as_str).ok_or("an entry has no card_url")?;
        check_url(card_url)?;
        let key = parse_key(v.get("key").and_then(Value::as_str).unwrap_or(""))?;
        let token_env = match v.get("token_env") {
            None | Some(Value::Null) => None,
            Some(Value::String(t)) if valid_token_env(t) => Some(t.clone()),
            _ => return Err("an entry has a bad token_env".into()),
        };
        Ok(Agent { name: name.to_string(), card_url: card_url.to_string(), key, token_env })
    }
}

/// The allow-list file under the app's data folder.
pub fn registry_path(data_dir: &Path) -> PathBuf {
    data_dir.join("a2a").join("agents.json")
}

/// Reads the allow-list; a missing file is an empty list. Any bad entry refuses the whole file (fail closed).
pub fn load_agents(data_dir: &Path) -> Result<Vec<Agent>, String> {
    let bytes = match store::read_capped(&registry_path(data_dir), MAX_REGISTRY_BYTES) {
        Ok(b) => b,
        Err(StoreError::Missing) => return Ok(vec![]),
        Err(e) => return Err(e.message().to_string()),
    };
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| "the A2A allow-list is not JSON".to_string())?;
    if v.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("the A2A allow-list has an unknown version".into());
    }
    let arr = v.get("agents").and_then(Value::as_array).ok_or("the A2A allow-list has no agents array")?;
    if arr.len() > MAX_AGENTS {
        return Err("the A2A allow-list has too many agents".into());
    }
    let mut out: Vec<Agent> = vec![];
    for e in arr {
        let a = Agent::from_json(e)?;
        if out.iter().any(|o| o.name == a.name) {
            return Err("the A2A allow-list names an agent twice".into());
        }
        out.push(a);
    }
    Ok(out)
}

/// Writes the allow-list, owner-only, atomically.
pub fn save_agents(data_dir: &Path, agents: &[Agent]) -> Result<(), String> {
    let path = registry_path(data_dir);
    let dir = path.parent().ok_or("bad data folder")?;
    store::ensure_dir(dir).map_err(|e| e.message().to_string())?;
    let v = json!({"version": 1, "agents": agents.iter().map(Agent::to_json).collect::<Vec<_>>()});
    let text = serde_json::to_vec_pretty(&v).map_err(|_| "internal error".to_string())?;
    store::write_atomic(&path, &text).map_err(|e| e.message().to_string())
}

/// The agents as the view shows them (no token values; key shortened).
pub fn agents_view(agents: &[Agent]) -> Value {
    Value::Array(
        agents
            .iter()
            .map(|a| json!({"name": a.name, "card_url": a.card_url, "key": &to_hex(&a.key)[..16], "token_env": a.token_env}))
            .collect(),
    )
}

/// A fresh message id from the operating system's random source (`store::random_id`, CSPRNG; CWE-338).
pub fn message_id() -> String {
    format!("p2pide-{}", store::random_id())
}

/// The task text for one board item: its title, then its body.
pub fn item_task(title: &str, body: &str) -> String {
    if body.trim().is_empty() {
        title.to_string()
    } else {
        format!("{title}\n\n{body}")
    }
}

/// The parts of a task the view needs: id, state, cleaned texts, and a waiting write question.
pub fn task_view(task: &Value) -> Value {
    let t = task.get("task").unwrap_or(task);
    let c = |v: Option<&Value>, n: usize| clean_remote(v.and_then(Value::as_str).unwrap_or(""), n);
    let mut question = Value::Null;
    if let Some(parts) = t.pointer("/status/message/parts").and_then(Value::as_array) {
        if let Some(d) = parts.iter().find_map(|p| p.get("data").filter(|d| d.get("approvalId").is_some())) {
            let args = serde_json::to_string(d.get("arguments").unwrap_or(&Value::Null)).unwrap_or_default();
            question = json!({"approval_id": c(d.get("approvalId"), 128), "tool": c(d.get("tool"), 64),
                "access": c(d.get("access"), 32), "arguments": clean_remote(&args, 4000),
                "arguments_sha256": c(d.get("argumentsSha256"), 64), "expires_at": c(d.get("expiresAt"), 64)});
        }
    }
    json!({"id": c(t.get("id"), 128), "state": c(t.pointer("/status/state"), 64), "text": describe_task(task, None),
        "question": question, "untrusted": true})
}

/// `SendMessage` params for a new task.
/// @returns the params, or an error for an empty or oversized task, a bad tool name, or a task that holds a secret.
///
/// SECURITY (FQK-13, CWE-201): the check runs before any network traffic and the message never repeats the text.
pub fn send_params(
    text: &str,
    project: Option<&str>,
    model: Option<&str>,
    tools: &[String],
    wait: bool,
    message_id: &str,
) -> Result<Value, String> {
    if text.trim().is_empty() || text.len() > MAX_TASK_BYTES {
        return Err(format!("the task must be 1 to {MAX_TASK_BYTES} bytes"));
    }
    if crate::secret_redactor::contains_secret(text) {
        return Err("the task holds something that looks like a password or key; take it out before sending".into());
    }
    let id_ok = |s: &str| {
        !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
    };
    let mut nexus = Map::new();
    if let Some(p) = project {
        if !id_ok(p) {
            return Err("the project is not a project id".into());
        }
        nexus.insert("projectId".into(), json!(p));
    }
    if let Some(m) = model {
        if !id_ok(m) {
            return Err("the model is not a model name".into());
        }
        nexus.insert("model".into(), json!(m));
    }
    if !tools.is_empty() {
        if tools.len() > 32
            || !tools.iter().all(|t| {
                !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
        {
            return Err("tools must be up to 32 tool names".into());
        }
        nexus.insert("tools".into(), json!(tools));
    }
    let mut msg = json!({"messageId": message_id, "role": "ROLE_USER", "parts": [{"text": text}]});
    if !nexus.is_empty() {
        msg["metadata"] = json!({"nexus": Value::Object(nexus)});
    }
    Ok(
        json!({"message": msg, "configuration": {"acceptedOutputModes": ["text/plain", "application/json"], "returnImmediately": !wait}}),
    )
}

/// `SendMessage` params that answer a waiting write question.
pub fn decision_params(
    task: &str,
    approval: &str,
    sha256: &str,
    approve: bool,
    message_id: &str,
) -> Result<Value, String> {
    let ok = |s: &str| {
        !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    if !ok(task) || !ok(approval) {
        return Err("bad task or approval id".into());
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the arguments sha256 must be 64 hex digits".into());
    }
    let decision = if approve { "approve" } else { "reject" };
    Ok(json!({"message": {"messageId": message_id, "role": "ROLE_USER", "taskId": task, "contextId": task,
        "parts": [{"data": {"decision": decision, "approvalId": approval, "argumentsSha256": sha256.to_ascii_lowercase()}}]},
        "configuration": {"returnImmediately": false}}))
}

/// Builds the JSON-RPC 2.0 envelope.
pub fn rpc_body(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// Reads a JSON-RPC answer: the result, or the A2A error as a message for the person.
pub fn rpc_result(answer: &Value) -> Result<Value, String> {
    if let Some(e) = answer.get("error") {
        let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
        let msg = clean_remote(e.get("message").and_then(Value::as_str).unwrap_or(""), 300);
        return Err(format!("the agent refused ({code}): {msg}"));
    }
    answer.get("result").cloned().ok_or_else(|| "the agent's answer has no result".to_string())
}

/// Text lines describing a task; every remote string is cleaned. `agent` is the allow-list name, used for the
/// terminal answer command shown with a write question (`None` in the IDE, which shows buttons instead).
pub fn describe_task(task: &Value, agent: Option<&str>) -> String {
    let c = |v: Option<&Value>, n: usize| clean_remote(v.and_then(Value::as_str).unwrap_or(""), n);
    let t = task.get("task").unwrap_or(task);
    let id = c(t.get("id"), 128);
    let state = c(t.pointer("/status/state"), 64);
    let mut out = format!("task {id}\nstate {state}\n");
    if let Some(parts) = t.pointer("/status/message/parts").and_then(Value::as_array) {
        for p in parts.iter().take(8) {
            if let Some(tx) = p.get("text").and_then(Value::as_str) {
                out.push_str(&format!("[untrusted remote agent text]\n{}\n", clean_remote(tx, MAX_PRINT_CHARS)));
            }
            if let Some(d) = p.get("data").filter(|d| d.get("approvalId").is_some()) {
                let args = serde_json::to_string(d.get("arguments").unwrap_or(&Value::Null)).unwrap_or_default();
                out.push_str(&format!(
                    "the agent asks to run a write: tool {} ({})\n  arguments [untrusted]: {}\n  approval {}\n  arguments sha256 {}\n  expires {}\n",
                    c(d.get("tool"), 64),
                    c(d.get("access"), 32),
                    clean_remote(&args, 4000),
                    c(d.get("approvalId"), 128),
                    c(d.get("argumentsSha256"), 64),
                    c(d.get("expiresAt"), 64)
                ));
                // Only checked ids go into the suggested command, so it cannot carry remote shell text (CWE-78).
                let ap = c(d.get("approvalId"), 128);
                let sha = c(d.get("argumentsSha256"), 64);
                let safe =
                    |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                if let (Some(agent), true) = (agent, safe(&id) && safe(&ap) && safe(&sha)) {
                    out.push_str(&format!(
                        "  answer with: nexus a2a approve {agent} {id} --approval {ap} --sha256 {sha}   (or reject)\n"
                    ));
                }
            }
        }
    }
    if let Some(arts) = t.get("artifacts").and_then(Value::as_array) {
        for a in arts.iter().take(16) {
            for p in a.get("parts").and_then(Value::as_array).into_iter().flatten().take(8) {
                if let Some(tx) = p.get("text").and_then(Value::as_str) {
                    out.push_str(&format!("[untrusted remote agent answer]\n{}\n", clean_remote(tx, MAX_PRINT_CHARS)));
                }
            }
        }
    }
    out
}

/// The network side: one https-only agent and one for this computer.
pub struct Net {
    remote: ureq::Agent,
    local: ureq::Agent,
}

impl Default for Net {
    fn default() -> Self {
        Self::new()
    }
}

impl Net {
    /// Builds both agents (no proxy for loopback, no redirects, timeouts).
    pub fn new() -> Net {
        let mk = |https_only: bool, proxy: bool| -> ureq::Agent {
            let mut b = ureq::Agent::config_builder()
                // SECURITY: never follow a redirect (CWE-601, CWE-918); certificate checks stay on (CWE-295).
                .max_redirects(0)
                .https_only(https_only)
                .http_status_as_error(false)
                .timeout_connect(Some(Duration::from_secs(20)))
                .timeout_global(Some(Duration::from_secs(90)))
                .user_agent("p2p-ai-ide-a2a/0.1");
            if !proxy {
                b = b.proxy(None);
            }
            b.build().into()
        };
        Net { remote: mk(true, true), local: mk(false, false) }
    }

    fn agent_for(&self, u: &Addr) -> &ureq::Agent {
        if u.scheme() == "http" && is_loopback(u) {
            &self.local
        } else {
            &self.remote
        }
    }

    fn read(resp: ureq::http::Response<ureq::Body>) -> Result<(u16, Vec<u8>), String> {
        let status = resp.status().as_u16();
        let mut body = Vec::new();
        // SECURITY: read at most MAX_ANSWER_BYTES whatever the headers say (CWE-400).
        resp.into_body()
            .into_reader()
            .take(MAX_ANSWER_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|_| "the agent's answer was cut off".to_string())?;
        if body.len() as u64 > MAX_ANSWER_BYTES {
            return Err("the agent's answer is too large".into());
        }
        Ok((status, body))
    }

    /// Asks the local runtime whether Offline Mode is off. Anything but `offline_mode: false` counts as on.
    pub fn require_online(&self, runtime: &str) -> Result<(), String> {
        let u =
            check_url(runtime).ok().filter(is_loopback).ok_or("the NEXUS runtime address is not on this computer")?;
        let u = u.with_path("/v1/nexus/offline");
        let off = match self.local.get(&u).call().map_err(|_| ()).and_then(|r| Self::read(r).map_err(|_| ())) {
            Ok((200, b)) => {
                serde_json::from_slice::<Value>(&b).ok().and_then(|v| v.get("offline_mode").and_then(Value::as_bool))
                    == Some(false)
            }
            _ => false,
        };
        if off {
            Ok(())
        } else {
            Err("Offline Mode is on, or the NEXUS runtime cannot be asked; A2A stays off".into())
        }
    }

    /// Fetches and verifies an agent's card.
    pub fn card(&self, agent: &Agent) -> Result<(Value, Addr), String> {
        let u = check_url(&agent.card_url)?;
        let resp = self
            .agent_for(&u)
            .get(u.as_str())
            .header("Accept", "application/json")
            .call()
            .map_err(|_| "the agent did not answer".to_string())?;
        let (status, body) = Self::read(resp)?;
        if status != 200 {
            return Err(format!("the Agent Card answered HTTP {status}"));
        }
        Ok((verify_card(&body, &agent.key)?, u))
    }

    /// Fetches and verifies a NEXUS hub's signed agent directory (A2A-4a), with the hub's token if it has one.
    /// Security: the address comes from the hub's verified card (CWE-918) and the list must verify with the hub's
    /// pinned key (CWE-347); the token is read from the environment at call time (CWE-522).
    pub fn directory(&self, hub: &Agent) -> Result<Vec<DirEntry>, String> {
        let (card, card_url) = self.card(hub)?;
        let u = directory_url(&card, &card_url)?;
        let mut req = self.agent_for(&u).get(u.as_str()).header("Accept", "application/json");
        if let Some(var) = &hub.token_env {
            let tok = std::env::var(var).map_err(|_| format!("set {var} to the agent's token"))?;
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req.call().map_err(|_| "the hub did not answer".to_string())?;
        let (status, body) = Self::read(resp)?;
        if status != 200 {
            return Err(format!("the hub's directory answered HTTP {status} (is GATEWAY_A2A_DIRECTORY on?)"));
        }
        verify_directory(&body, &hub.key, now_unix())
    }

    /// One JSON-RPC call to a verified card's JSON-RPC address.
    pub fn call(&self, agent: &Agent, method: &str, params: Value) -> Result<Value, String> {
        let (card, card_url) = self.card(agent)?;
        let endpoint = jsonrpc_url(&card, &card_url)?;
        let body = serde_json::to_vec(&rpc_body(1, method, params)).map_err(|_| "internal error".to_string())?;
        let mut req = self
            .agent_for(&endpoint)
            .post(endpoint.as_str())
            .header("A2A-Version", A2A_VERSION)
            .header("Content-Type", "application/json");
        if let Some(var) = &agent.token_env {
            // SECURITY: the token comes from the environment at call time and is never stored or returned (CWE-522).
            let tok = std::env::var(var).map_err(|_| format!("set {var} to the agent's token"))?;
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req.send(&body[..]).map_err(|_| "the agent did not answer".to_string())?;
        let (status, bytes) = Self::read(resp)?;
        let answer: Value =
            serde_json::from_slice(&bytes).map_err(|_| format!("the agent answered HTTP {status} without JSON"))?;
        rpc_result(&answer)
    }
}
