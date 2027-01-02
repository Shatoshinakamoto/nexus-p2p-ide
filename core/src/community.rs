//! community -- the IDE side of the NEXUS community sharing hub (row CSH-23 of nexus-engine
//! `docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`; docs/features/community-panel.md here).
//!
//! Purpose: browse and search the hub listings a P2P-AI gateway serves (`GET /v1/hub/listings`, CSH-14), check one
//! item's signed `nexus-share-v1` manifest, show a safe text preview, plan where it goes, and install text packages
//! (skills, prompts, workflows, quorums, router setups, MCP toolkit descriptions) into the open workspace from a
//! package folder that NEXUS already fetched and verified (`swarm/share/installed/<manifest CID>/`). LoRA adapters,
//! models, datasets and packs open in NEXUS instead; the IDE never loads weights.
//!
//! Inputs and trust boundaries:
//!   * Gateway answers (listings, manifest text) are untrusted: only allow-listed fields are read, text is trimmed of
//!     control characters and capped, and the manifest is checked against its content id and its signature here.
//!   * The install source folder is untrusted: every file is read without following links, size-capped, and must
//!     match the SHA-256 and size the signed manifest names.
//!   * The workspace is written only through [`crate::workspace::Workspace`] (cap-std handles, CWE-22/CWE-59).
//!
//! Security controls:
//!   * CWE-345 / CWE-347 / NIST SI-7: the manifest text must hash to the listed CID (CIDv1, raw, sha2-256) and its
//!     Ed25519 signature must verify over the RFC 8785 canonical payload (v1), or over the hybrid message (v2). The
//!     ML-DSA-65 half of a v2 signature is NOT checked here (no ML-DSA code in the IDE); the view says so
//!     (`pq_checked: false`) and NEXUS checks it when it fetches the package. TODO(security): add ML-DSA-65 when a
//!     vetted crate is accepted for the IDE.
//!   * CWE-20: manifests above 256 KiB, with non-integer numbers or unknown kinds are refused; ids, names and versions
//!     follow the nexus-share allow-lists; file paths are relative, plain components only.
//!   * CWE-79: the preview is plain text fields only; the webview renders them as text, never as HTML.
//!   * CWE-94 / CWE-829: installing never runs anything. Packages labelled `contains_scripts` are installed only when
//!     the person ticks the warning; MCP toolkits are written as files and listed, never started.
//!   * CWE-400: listing answers capped by the gateway client (2 MiB), at most 200 listings shown, install source files
//!     at most 5 MiB each and 50 MiB in all, at most 500 files.
//!   * CWE-918: request paths are built here from checked values and percent-encoded; the gateway URL comes from the
//!     saved gateway (client.rs), never from the webview.
//!
//! Dependencies: serde, serde_json, sha2, ed25519-dalek, crate::client, crate::workspace (no new crates).

use crate::client::{Client, NetError};
use crate::workspace::Workspace;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

/// Largest manifest accepted (nexus-share `MAX_MANIFEST`).
pub const MAX_MANIFEST: usize = 256 * 1024;
/// Most listings kept from one answer.
pub const MAX_LISTINGS: usize = 200;
/// Largest single file installed into the workspace.
pub const MAX_INSTALL_FILE: u64 = 5 << 20;
/// Largest total installed into the workspace.
pub const MAX_INSTALL_TOTAL: u64 = 50 << 20;
/// Most files installed from one package.
pub const MAX_INSTALL_FILES: usize = 500;

/// Package kinds of nexus-share kinds.rs.
pub const KINDS: [&str; 14] = [
    "quorum",
    "lora",
    "skill",
    "router",
    "settings",
    "mcp",
    "prompt",
    "runtime",
    "embodied-pack",
    "nxdb-pack",
    "model",
    "workflow",
    "dataset",
    "collection",
];
/// Kinds the IDE installs into the workspace (text packages). Everything else opens in NEXUS.
pub const WORKSPACE_KINDS: [&str; 6] = ["skill", "prompt", "workflow", "quorum", "router", "mcp"];

const FORMAT: &str = "nexus-share-v1";
const HYBRID_PREFIX: &str = "NEXUS-HYBRID-SIG-V2\n";
const PQ_ALG: &str = "ml-dsa-65";

/// Why a community call failed. Messages are fixed text (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", content = "detail", rename_all = "snake_case")]
pub enum CommunityError {
    BadRequest(&'static str),
    Network(String),
    BadManifest(&'static str),
    CidMismatch,
    BadSignature,
    NotForWorkspace,
    ScriptsNotAccepted,
    BadSource(&'static str),
    Workspace(&'static str),
}

impl CommunityError {
    /// Fixed text for the panel.
    pub fn message(&self) -> String {
        match self {
            Self::BadRequest(m) | Self::BadManifest(m) | Self::BadSource(m) | Self::Workspace(m) => (*m).to_string(),
            Self::Network(m) => m.clone(),
            Self::CidMismatch => "the manifest does not match the listed content id".into(),
            Self::BadSignature => "the manifest signature does not verify".into(),
            Self::NotForWorkspace => "this kind of item opens in NEXUS, not in the workspace".into(),
            Self::ScriptsNotAccepted => "this package contains scripts; tick the warning to install it".into(),
        }
    }
}

impl From<NetError> for CommunityError {
    fn from(e: NetError) -> Self {
        CommunityError::Network(e.message())
    }
}

/// One listing as the panel shows it (allow-listed, plain-text fields).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HubItem {
    pub cid: String,
    pub kind: String,
    pub name: String,
    pub version: String,
    pub title: String,
    pub summary: String,
    pub licence: String,
    pub bytes: u64,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub publisher: String,
    pub pq: bool,
    pub verified_publisher: bool,
    pub mature: bool,
    pub contains_scripts: bool,
    pub providers: u64,
    pub from_federation: bool,
    pub opens_in: &'static str,
}

/// Search filters for [`search_path`].
#[derive(Debug, Clone, Default)]
pub struct Search {
    pub text: String,
    pub kind: String,
    pub category: String,
    pub verified_only: bool,
    pub mature: bool,
    pub limit: u32,
    pub offset: u32,
}

fn slug_ok(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'/')
}

/// Percent-encodes one query value (RFC 3986 unreserved characters kept).
fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Builds the gateway path of a search.
///
/// Security: every value is checked and percent-encoded, so nothing typed can add a host, path or parameter
/// (CWE-918, CWE-74).
pub fn search_path(s: &Search) -> Result<String, CommunityError> {
    if s.text.chars().count() > 200 || s.text.chars().any(char::is_control) {
        return Err(CommunityError::BadRequest("search text is at most 200 characters"));
    }
    if (!s.kind.is_empty() && !KINDS.contains(&s.kind.as_str()))
        || (!s.category.is_empty() && !slug_ok(&s.category, 64))
    {
        return Err(CommunityError::BadRequest("unknown kind or category"));
    }
    let limit = if s.limit == 0 { 50 } else { s.limit.min(MAX_LISTINGS as u32) };
    let mut p = format!("/v1/hub/listings?limit={limit}&offset={}", s.offset.min(1_000_000));
    for (k, v) in [("q", &s.text), ("kind", &s.kind), ("category", &s.category)] {
        if !v.is_empty() {
            p.push_str(&format!("&{k}={}", enc(v)));
        }
    }
    if s.verified_only {
        p.push_str("&verified=true");
    }
    if s.mature {
        p.push_str("&mature=true");
    }
    Ok(p)
}

/// Checks a CID in the nexus-share manifest form (`b` + 58 base32 lowercase).
pub fn cid_ok(c: &str) -> bool {
    c.len() == 59 && c.starts_with('b') && c[1..].bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// Plain text: control characters removed, at most `max` characters (CWE-79 is handled by text rendering; this keeps
/// layout and logs clean, CWE-117).
pub(crate) fn plain(v: Option<&Value>, max: usize) -> String {
    v.and_then(Value::as_str).unwrap_or("").chars().filter(|c| !c.is_control()).take(max).collect()
}

fn str_list(v: Option<&Value>, max: usize) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().take(max).map(|x| plain(Some(x), 64)).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

/// Where an item goes: `workspace` or `nexus`.
pub fn opens_in(kind: &str) -> &'static str {
    if WORKSPACE_KINDS.contains(&kind) {
        "workspace"
    } else {
        "nexus"
    }
}

/// Reads a gateway listings answer (`{"data": [...]}`) into panel items. Entries with a bad CID or kind are skipped.
pub fn parse_listings(v: &Value) -> Vec<HubItem> {
    let arr = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    arr.iter().take(MAX_LISTINGS).filter_map(parse_item).collect()
}

fn parse_item(o: &Value) -> Option<HubItem> {
    let cid = o.get("cid")?.as_str()?;
    let kind = o.get("kind")?.as_str()?;
    if !cid_ok(cid) || !KINDS.contains(&kind) {
        return None;
    }
    let publisher = plain(o.get("publisher"), 64);
    Some(HubItem {
        cid: cid.to_string(),
        kind: kind.to_string(),
        name: plain(o.get("name"), 64),
        version: plain(o.get("version"), 32),
        title: plain(o.get("title"), 120),
        summary: plain(o.get("summary"), 500),
        licence: plain(o.get("licence"), 64),
        bytes: o.get("bytes").and_then(Value::as_u64).unwrap_or(0),
        categories: str_list(o.get("categories"), 4),
        tags: str_list(o.get("tags"), 16),
        publisher: if publisher.len() == 64 && publisher.bytes().all(|b| b.is_ascii_hexdigit()) {
            publisher
        } else {
            String::new()
        },
        pq: o.get("pq").and_then(Value::as_bool).unwrap_or(false),
        verified_publisher: o.get("verified").and_then(Value::as_bool).unwrap_or(false),
        mature: o.get("mature").and_then(Value::as_bool).unwrap_or(false),
        contains_scripts: o.get("contains_scripts").and_then(Value::as_bool).unwrap_or(false),
        providers: o.get("availability").and_then(|a| a.get("providers")).and_then(Value::as_u64).unwrap_or(0),
        from_federation: o.get("from").is_some(),
        opens_in: opens_in(kind),
    })
}

/// Searches the hub on a saved gateway.
pub fn search(client: &Client, s: &Search) -> Result<Vec<HubItem>, CommunityError> {
    let v = client.api("GET", &search_path(s)?, None)?;
    Ok(parse_listings(&v))
}

/// CIDv1 (raw codec, sha2-256, base32 lowercase, `b` prefix) of bytes: the manifest CID.
pub fn cid_of(bytes: &[u8]) -> String {
    let mut raw = vec![0x01, 0x55, 0x12, 0x20];
    raw.extend_from_slice(&Sha256::digest(bytes));
    const A: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::from("b");
    let (mut buf, mut bits) = (0u32, 0u32);
    for b in raw {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// One file of a verified manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestFile {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    /// The file's content id, which benchmark scores of one bare file are kept under (CSH-33). Not sent to the page.
    #[serde(skip)]
    pub cid: Option<String>,
}

/// A manifest checked by [`verify_manifest`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifiedManifest {
    pub cid: String,
    pub kind: String,
    pub name: String,
    pub version: String,
    pub title: String,
    pub summary: String,
    pub licence: String,
    pub publisher: String,
    /// The manifest carries a hybrid (v2) signature.
    pub hybrid: bool,
    /// Whether the ML-DSA-65 half was checked here (always false; NEXUS checks it on fetch).
    pub pq_checked: bool,
    pub contains_scripts: bool,
    pub mature: bool,
    pub pointer_only: bool,
    pub files: Vec<ManifestFile>,
    pub readme: Option<String>,
    /// The base model an adapter names (`compat.base.name`): the publisher's claim (CSH-33). Not sent to the page.
    #[serde(skip)]
    pub base_name: Option<String>,
}

/// RFC 8785 canonical JSON for integer-only documents with ASCII keys (byte order equals UTF-16 order for them): keys
/// sorted, no spaces, JCS string escaping.
pub fn canonical(v: &Value) -> Result<String, CommunityError> {
    check_numbers(v, 0)?;
    let mut out = String::new();
    jcs(v, &mut out);
    Ok(out)
}

/// Writes RFC 8785 text. Keys are sorted here explicitly, so the result does not depend on whether serde_json keeps
/// insertion order (its `preserve_order` feature can be switched on by another crate in the app build).
fn jcs(v: &Value, out: &mut String) {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                jcs(&o[k.as_str()], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(x, out);
            }
            out.push(']');
        }
        // Strings: serde_json escapes exactly `"`, `\` and control characters (lowercase \u00xx), as JCS does.
        other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
    }
}

fn check_numbers(v: &Value, depth: usize) -> Result<(), CommunityError> {
    // SECURITY: nesting cap (CWE-674) and integers only, as the writer emits (a float would canonicalise differently).
    if depth > 16 {
        return Err(CommunityError::BadManifest("the manifest is nested too deeply"));
    }
    match v {
        Value::Number(n) if !(n.is_i64() || n.is_u64()) => {
            Err(CommunityError::BadManifest("the manifest has a non-integer number"))
        }
        Value::Array(a) => a.iter().try_for_each(|x| check_numbers(x, depth + 1)),
        Value::Object(o) => {
            if o.keys().any(|k| !k.is_ascii()) {
                return Err(CommunityError::BadManifest("the manifest has a non-ASCII key"));
            }
            o.values().try_for_each(|x| check_numbers(x, depth + 1))
        }
        _ => Ok(()),
    }
}

fn hex_bytes(s: &str, n: usize) -> Option<Vec<u8>> {
    if s.len() != n * 2 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    (0..n).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()).collect()
}

/// Checks the signature object of a signed document whose format id is `format`; returns the publisher key and whether it was hybrid.
///
/// Security: a partial post-quantum field set is never read as v1 (silent downgrade, CWE-757); the Ed25519 check uses
/// `verify` over the exact canonical bytes the writer signed (CWE-347).
pub(crate) fn verify_sig(obj: &Map<String, Value>, format: &str) -> Result<(String, bool), CommunityError> {
    let sig = obj.get("sig").and_then(Value::as_object).ok_or(CommunityError::BadSignature)?;
    if sig.keys().any(|k| !["public_key", "signature", "pq_alg", "pq_public_key", "pq_signature"].contains(&k.as_str()))
    {
        return Err(CommunityError::BadSignature);
    }
    let s = |k: &str| sig.get(k).and_then(Value::as_str);
    let pk = s("public_key").ok_or(CommunityError::BadSignature)?;
    let sg = s("signature").ok_or(CommunityError::BadSignature)?;
    let pkb: [u8; 32] = hex_bytes(pk, 32).and_then(|v| v.try_into().ok()).ok_or(CommunityError::BadSignature)?;
    let sgb: [u8; 64] = hex_bytes(sg, 64).and_then(|v| v.try_into().ok()).ok_or(CommunityError::BadSignature)?;
    let mut rest = obj.clone();
    rest.remove("sig");
    let payload = canonical(&Value::Object(rest))?;
    let key = VerifyingKey::from_bytes(&pkb).map_err(|_| CommunityError::BadSignature)?;
    let (alg, pqp, pqs) = (s("pq_alg"), s("pq_public_key"), s("pq_signature"));
    let (msg, hybrid) = match (alg, pqp, pqs) {
        (None, None, None) => (payload.into_bytes(), false),
        (Some(a), Some(p), Some(_)) if a == PQ_ALG => {
            let mut m = format!("{HYBRID_PREFIX}{format}\n{pk}\n{PQ_ALG}\n{p}\n").into_bytes();
            m.extend_from_slice(payload.as_bytes());
            (m, true)
        }
        _ => return Err(CommunityError::BadSignature),
    };
    key.verify(&msg, &Signature::from_bytes(&sgb)).map_err(|_| CommunityError::BadSignature)?;
    Ok((pk.to_string(), hybrid))
}

fn rel_path_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 512
        && !p.starts_with('/')
        && !p.chars().any(|c| c == '\\' || c == ':' || c.is_control())
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Checks one manifest text against the CID it was listed under and its signature.
///
/// * `text` -- the exact signed manifest text (from `GET /v1/hub/listings/{cid}` field `manifest`).
/// * `expected_cid` -- the listed CID.
///
/// Errors: `CidMismatch` when the text does not hash to the CID, `BadSignature`, or `BadManifest` with a fixed reason.
pub fn verify_manifest(text: &str, expected_cid: &str) -> Result<VerifiedManifest, CommunityError> {
    if text.len() > MAX_MANIFEST {
        return Err(CommunityError::BadManifest("the manifest is larger than 256 KiB"));
    }
    // SECURITY: content addressing first: the text must be exactly what was listed (CWE-345).
    if cid_of(text.as_bytes()) != expected_cid {
        return Err(CommunityError::CidMismatch);
    }
    let v: Value =
        serde_json::from_str(text).map_err(|_| CommunityError::BadManifest("the manifest is not valid JSON"))?;
    let obj = v.as_object().ok_or(CommunityError::BadManifest("the manifest is not an object"))?;
    if obj.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(CommunityError::BadManifest("not a nexus-share-v1 manifest"));
    }
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    if !KINDS.contains(&kind) {
        return Err(CommunityError::BadManifest("unknown package kind"));
    }
    let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
    let version = obj.get("version").and_then(Value::as_str).unwrap_or("");
    if !slug_ok(name, 64)
        || name.contains('/')
        || version.is_empty()
        || version.len() > 32
        || !version.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
    {
        return Err(CommunityError::BadManifest("bad name or version"));
    }
    let (publisher, hybrid) = verify_sig(obj, FORMAT)?;
    let mut files = Vec::new();
    for f in obj.get("files").and_then(Value::as_array).ok_or(CommunityError::BadManifest("no file list"))? {
        let path = f.get("path").and_then(Value::as_str).unwrap_or("");
        let sha = f.get("sha256").and_then(Value::as_str).unwrap_or("");
        let bytes = f.get("bytes").and_then(Value::as_u64).ok_or(CommunityError::BadManifest("bad file size"))?;
        if !rel_path_ok(path) || hex_bytes(sha, 32).is_none() {
            return Err(CommunityError::BadManifest("bad file entry"));
        }
        let cid = f.get("cid").and_then(Value::as_str).filter(|c| cid_ok(c)).map(str::to_string);
        files.push(ManifestFile { path: path.to_string(), bytes, sha256: sha.to_string(), cid });
    }
    let labels = obj.get("labels");
    let flag = |k: &str| labels.and_then(|l| l.get(k)).and_then(Value::as_bool).unwrap_or(false);
    Ok(VerifiedManifest {
        cid: expected_cid.to_string(),
        kind: kind.to_string(),
        name: name.to_string(),
        version: version.to_string(),
        title: plain(obj.get("title"), 120),
        summary: plain(obj.get("summary"), 500),
        licence: plain(obj.get("licence"), 64),
        publisher,
        hybrid,
        pq_checked: false,
        contains_scripts: flag("contains_scripts"),
        mature: flag("mature"),
        pointer_only: obj.get("pointer_only").and_then(Value::as_bool).unwrap_or(false),
        files,
        readme: obj.get("readme").and_then(Value::as_str).filter(|p| rel_path_ok(p)).map(str::to_string),
        base_name: Some(plain(obj.get("compat").and_then(|c| c.get("base")).and_then(|b| b.get("name")), 200))
            .filter(|n| !n.is_empty()),
    })
}

/// Fetches one listing's manifest from the gateway and verifies it.
pub fn fetch_manifest(client: &Client, cid: &str) -> Result<(VerifiedManifest, String), CommunityError> {
    if !cid_ok(cid) {
        return Err(CommunityError::BadRequest("not a manifest content id"));
    }
    let v = client.api("GET", &format!("/v1/hub/listings/{cid}"), None)?;
    let text =
        v.get("manifest").and_then(Value::as_str).ok_or(CommunityError::BadManifest("the gateway sent no manifest"))?;
    Ok((verify_manifest(text, cid)?, text.to_string()))
}

/// Where and how an item installs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InstallPlan {
    /// `workspace` or `nexus`.
    pub opens_in: &'static str,
    /// Workspace folder (relative) for workspace kinds.
    pub target: Option<String>,
    /// Warnings the person must read (scripts, MCP servers not started, post-quantum half not checked here).
    pub warnings: Vec<&'static str>,
    /// Whether installing needs the scripts warning ticked.
    pub needs_script_ok: bool,
}

/// Plans an install. Never touches the disk.
pub fn install_plan(m: &VerifiedManifest) -> InstallPlan {
    let mut warnings = Vec::new();
    if m.contains_scripts {
        warnings.push(
            "contains scripts: they are copied as files and never run by the IDE; read them before you run anything",
        );
    }
    if m.kind == "mcp" {
        warnings.push("MCP servers in this toolkit are listed, not started; add one to your MCP settings yourself after reading it");
    }
    if m.hybrid {
        warnings.push("post-quantum signature half is checked by NEXUS when it fetches the package, not by the IDE");
    }
    if m.pointer_only {
        warnings.push("pointer-only package: it names files hosted elsewhere and holds no bytes");
    }
    let ws = opens_in(&m.kind) == "workspace" && !m.pointer_only;
    InstallPlan {
        opens_in: if ws { "workspace" } else { "nexus" },
        target: ws.then(|| format!(".nexus/community/{}/{}-{}", m.kind, m.name, m.version)),
        warnings,
        needs_script_ok: m.contains_scripts,
    }
}

/// Result of an install.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Installed {
    pub target: String,
    pub files: Vec<String>,
    /// Files left out because they are not UTF-8 text (the IDE workspace install is text only).
    pub skipped_binary: Vec<String>,
}

/// Reads one file of the source folder: no links, size-capped (CWE-59, CWE-400).
pub(crate) fn read_source(dir: &Path, rel: &str, max: u64) -> Result<Vec<u8>, CommunityError> {
    let mut p = dir.to_path_buf();
    for part in rel.split('/') {
        p.push(part);
        // SECURITY: no link anywhere on the way (CWE-59).
        let m = std::fs::symlink_metadata(&p).map_err(|_| CommunityError::BadSource("a package file is missing"))?;
        if m.file_type().is_symlink() {
            return Err(CommunityError::BadSource("the package folder contains a link"));
        }
    }
    let f = std::fs::File::open(&p).map_err(|_| CommunityError::BadSource("a package file is missing"))?;
    let mut buf = Vec::new();
    f.take(max + 1).read_to_end(&mut buf).map_err(|_| CommunityError::BadSource("a package file could not be read"))?;
    if buf.len() as u64 > max {
        return Err(CommunityError::BadSource("a package file is too large"));
    }
    Ok(buf)
}

/// Installs a verified text package into the workspace from a folder NEXUS fetched it to.
///
/// * `ws` -- the open workspace. `m` -- the verified manifest. `source` -- the package folder (for example NEXUS
///   `swarm/share/installed/<cid>/`), chosen by the person. `scripts_ok` -- the person ticked the scripts warning.
///
/// Security: every file must match the signed size and SHA-256 before anything is written (CWE-345, CWE-494); nothing
/// is executed (CWE-94); writes go through the workspace handle into a new folder only (refused when the target
/// already exists, so nothing of the person's is overwritten, CWE-367/CWE-73).
pub fn install_into_workspace(
    ws: &Workspace,
    m: &VerifiedManifest,
    source: &Path,
    scripts_ok: bool,
) -> Result<Installed, CommunityError> {
    let plan = install_plan(m);
    let target = plan.target.ok_or(CommunityError::NotForWorkspace)?;
    if plan.needs_script_ok && !scripts_ok {
        return Err(CommunityError::ScriptsNotAccepted);
    }
    if m.files.len() > MAX_INSTALL_FILES || m.files.iter().map(|f| f.bytes).sum::<u64>() > MAX_INSTALL_TOTAL {
        return Err(CommunityError::BadSource("the package is too large for a workspace install"));
    }
    // SECURITY: check everything first, write afterwards (no half-installed package from a bad file).
    let mut texts = Vec::new();
    let mut skipped_binary = Vec::new();
    for f in &m.files {
        if f.bytes > MAX_INSTALL_FILE {
            return Err(CommunityError::BadSource("a package file is too large"));
        }
        let b = read_source(source, &f.path, MAX_INSTALL_FILE)?;
        let sha: String = Sha256::digest(&b).iter().map(|x| format!("{x:02x}")).collect();
        if b.len() as u64 != f.bytes || sha != f.sha256 {
            return Err(CommunityError::BadSource("a package file does not match the signed manifest"));
        }
        match String::from_utf8(b) {
            Ok(t) => texts.push((f.path.clone(), t)),
            Err(_) => skipped_binary.push(f.path.clone()),
        }
    }
    if ws.list_dir(&target).is_ok() {
        return Err(CommunityError::Workspace("this version is already installed in the workspace"));
    }
    let mut written = Vec::new();
    for (path, text) in &texts {
        let rel = format!("{target}/{path}");
        let parent = rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        ws.create_dirs(parent).map_err(|_| CommunityError::Workspace("could not create the package folder"))?;
        ws.write_text(&rel, text, None).map_err(|_| CommunityError::Workspace("could not write a package file"))?;
        written.push(rel);
    }
    Ok(Installed { target, files: written, skipped_binary })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_paths_are_encoded_and_checked() {
        let p = search_path(&Search {
            text: "sql & co?".into(),
            kind: "prompt".into(),
            verified_only: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(p, "/v1/hub/listings?limit=50&offset=0&q=sql%20%26%20co%3F&kind=prompt&verified=true");
        assert!(search_path(&Search { kind: "virus".into(), ..Default::default() }).is_err());
        assert!(search_path(&Search { category: "A B".into(), ..Default::default() }).is_err());
        assert!(search_path(&Search { text: "x".repeat(201), ..Default::default() }).is_err());
        assert!(search_path(&Search { limit: 9999, ..Default::default() }).unwrap().contains("limit=200"));
    }

    #[test]
    fn listings_keep_allow_listed_fields_only() {
        let v = serde_json::json!({"data": [
            {"cid": "bafkreiedj3wh56bgrymjglb5ddr72gudybacyylqqgb2f4ye2sm5jyw4vy", "kind": "skill", "name": "a", "title": "T\u{0007}x",
             "availability": {"providers": 2}, "verified": true, "from": "m-1", "uploader": "secret"},
            {"cid": "../etc", "kind": "skill"}, {"cid": "bafkreiedj3wh56bgrymjglb5ddr72gudybacyylqqgb2f4ye2sm5jyw4vy", "kind": "virus"}]});
        let l = parse_listings(&v);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].title, "Tx");
        assert!(l[0].verified_publisher && l[0].from_federation && l[0].providers == 2 && l[0].opens_in == "workspace");
        assert!(!serde_json::to_string(&l[0]).unwrap().contains("secret"));
        assert_eq!(opens_in("lora"), "nexus");
        // CSH-53: known, and only NEXUS shows what is in it.
        assert!(KINDS.contains(&"collection") && opens_in("collection") == "nexus");
    }
}
