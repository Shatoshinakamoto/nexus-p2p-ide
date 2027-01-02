//! develop_exchange -- the Agent workspace board in and out of NEXUS Develop's file format (FQK-42, FQK-8).
//!
//! Purpose: [`export_v2`] writes the board (`ade.rs`) as a `develop-export/v2` document and [`import`] reads one, or
//! an older `develop-export/v1`, back under the same ids. Both apps show different fields: what this board cannot show
//! (priority, dependencies, checklist, milestone, the states triage / blocked / cancelled, ...) is kept with the
//! record in `Exchange::held` exactly as it came and is sent back unchanged. `handoff.rs` puts the document in a
//! folder. Mapping: docs/features/develop-parity-contract.md. Plan: rows FQK-6, FQK-8 and FQK-42.
//!
//! Inputs: the board; a parsed JSON document from a file another program wrote (untrusted); the person's choices.
//! Outputs: a JSON document, or the changed board and a [`Report`] of what was added, differs, or would be deleted.
//! Trust boundary: a file from outside -> this module -> the board. Importing with no choices is the preview: call it on
//! a copy of the board.
//!
//! Security controls:
//!   * Nothing is overwritten or deleted silently (CWE-345, CWE-471): a record that differs from the one here stays as
//!     it is until the person picks a version, and an incoming deletion is only listed until the person confirms it.
//!     It never beats an edit made here after it. A record deleted here is not brought back by an older copy.
//!   * Nothing imported counts as the person's work (OWASP LLM01, NIST AC-6): the author becomes `imported` or `model`
//!     and the origin names the file, whatever the document says. `done` arrives as `review`. Check approvals and
//!     results are never read or written; a changed command loses its approval (CWE-345).
//!   * All or nothing: every record is checked before the board changes (CWE-20). Ids are `it_`/`ck_`/`nt_` + 16 hex,
//!     texts and lists capped, control and bidi characters refused (CWE-117), record count, held size and depth
//!     bounded (CWE-400, CWE-770).
//!   * What looks like a secret in a document is masked before anything else happens to it, held fields included, and the
//!     report names the records (FQK-13, CWE-312). Refusing the file would block the person for one unlucky sentence.
//!   * The export is scrubbed of known secrets, personal paths, addresses and names (CWE-200, CWE-201).
//!   * Messages are fixed words plus a checked record id, never text from the file (CWE-209).
//!
//! Spec cards and linked files (OMS-I3, OMS-I4) travel in the fields `spec` and `files`, which NEXUS does not know and
//! keeps. NEXUS shows a card as a plan with the card as text. An archived card is a record: no import changes it.
//!
//! Dependencies: serde / serde_json (crate feature `float_roundtrip`, so held numbers come back exactly), `ade`,
//! `secret_redactor`, `store`. Nothing new.

use crate::ade::{self, AdeError, Board, Check, Exchange, Item, Note, Tombstone};
use crate::ade_spec;
use crate::secret_redactor::{contains_secret, named_secret, redact, redact_export};
use crate::store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The two document versions.
pub const V1: &str = "develop-export/v1";
pub const V2: &str = "develop-export/v2";
/// Most records in one document, as in NEXUS (CWE-770).
pub const MAX_RECORDS: usize = 2_000;
/// Most deletions told in one export, newest first. They matter only until the other app has seen them.
const MAX_TOLD: usize = 300;
/// Deepest nesting inside a held field.
const MAX_DEPTH: usize = 8;
/// Most bytes of the fields of one record that the format does not name.
const MAX_FOREIGN: usize = 64 * 1024;
/// Longest list in a held field.
const MAX_LIST: usize = 64;
/// Highest revision read from a file, so that later edits here still count up. The same as in NEXUS.
const MAX_REV: u64 = 1 << 40;
/// Never written, and dropped when a file has them.
///
/// SECURITY: approvals and results are valid only where they were made (CWE-345); an origin in a file is its claim.
const NEVER: [&str; 6] = ["projectId", "approvedDigest", "lastRun", "approved", "passed", "origin"];

type Rec = Map<String, Value>;
type R<T> = Result<T, ImportError>;
/// How often each masking rule matched, by rule name.
pub type Counts = BTreeMap<String, u64>;

/// Why a document was refused: fixed words and at most a checked record id, safe to show (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportError(pub String);

impl From<AdeError> for ImportError {
    fn from(e: AdeError) -> Self {
        ImportError(e.message().into())
    }
}

fn no<T>(why: &str) -> R<T> {
    Err(ImportError(format!("{why}; nothing was imported")))
}

// ---- Export ---------------------------------------------------------------------------------------------------------

/// Fields that say when and by whom, not what: a difference there alone is no conflict.
const BOOKKEEPING: [&str; 8] = ["id", "projectId", "author", "source", "order", "rev", "createdAt", "updatedAt"];

fn ms(s: i64) -> Value {
    json!((s.max(0) as f64) * 1000.0)
}

/// The Develop record of one of ours: the held fields as they came, our own fields over them, and Develop's defaults
/// for what neither has.
fn wire(id: String, by: &str, at: i64, ex: &Exchange, own: Value, defaults: Value) -> Rec {
    let mut m = ex.held.clone();
    m.insert("id".into(), json!(id));
    // SECURITY: an unknown author is never passed on as the person (CWE-345).
    m.insert("author".into(), json!(if by.is_empty() { "model" } else { by }));
    m.insert("rev".into(), json!(ex.rev.max(1)));
    if ex.changed > 0 {
        m.insert("updatedAt".into(), ms(ex.changed));
    }
    for (k, v) in own.as_object().cloned().unwrap_or_default() {
        m.insert(k, v);
    }
    let common = json!({"createdAt": ms(at), "updatedAt": ms(at)});
    for d in [defaults, common] {
        for (k, v) in d.as_object().cloned().unwrap_or_default() {
            m.entry(k).or_insert(v);
        }
    }
    tidy(&mut m);
    m
}

/// Brings a record of an older board into the format: characters that NEXUS refuses, an empty title, `a//b` as a folder.
/// It happens before the texts are masked, so a hidden mark cannot split a key (CWE-117, CWE-200).
fn tidy(r: &mut Rec) {
    fn walk(v: &mut Value, one_line: bool) {
        match v {
            Value::String(s) if s.chars().any(|c| ade::forbidden(c, one_line)) => *s = ade::tidy(s, one_line),
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, one_line)),
            Value::Object(m) => m.values_mut().for_each(|x| walk(x, one_line)),
            _ => {}
        }
    }
    for (k, v) in r.iter_mut() {
        walk(v, ["title", "name", "milestone", "argv", "workdir", "sources", "checklist"].contains(&k.as_str()));
        match v {
            Value::String(s) if ["title", "name"].contains(&k.as_str()) && s.trim().is_empty() => {
                *v = json!("(no title)")
            }
            Value::String(s) if k == "workdir" => {
                *s = s.split('/').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("/");
            }
            _ => {}
        }
    }
}

fn item_wire(i: &Item, order: usize) -> Rec {
    let state = if i.state == "focus" { "now" } else { i.state.as_str() };
    let links: Vec<String> = i.checks.iter().map(|c| format!("ck_{c}")).collect();
    let mut own = json!({"title": i.title, "detail": i.body, "checkIds": links});
    let mut kind = i.kind.as_str();
    if !i.files.is_empty() {
        own["files"] = json!(i.files);
    }
    if let Some(s) = &i.spec {
        kind = "plan";
        own["detail"] = json!(ade_spec::as_text(s).chars().take(ade::MAX_BODY).collect::<String>());
        let card = ade_spec::to_wire(s, &i.body);
        // Programs refuse a file for a record with more unknown data than this. Such a card goes as text only, and an
        // import leaves the card here as it is.
        if card.to_string().len() + own["files"].to_string().len() < MAX_FOREIGN - 1_024 {
            own["spec"] = card;
        }
    }
    // `kind` and `state` are defaults: a held one ("roadmap", "blocked") is what the other app has.
    let defaults = json!({"kind": kind, "state": state, "priority": 1, "order": order as f64, "parentId": null,
        "dependsOn": [], "threadIds": [], "checklist": [], "milestone": ""});
    wire(format!("it_{}", i.id), &i.by, i.at, &i.ex, own, defaults)
}

fn check_wire(c: &Check) -> Rec {
    let own = json!({"name": c.title, "argv": c.argv, "workdir": c.workdir});
    let source = if c.by == "person" { "person" } else { "model" };
    let mut m = wire(format!("ck_{}", c.id), &c.by, 0, &c.ex, own, json!({"timeoutSecs": 600, "source": source}));
    m.remove("author"); // Develop's checks carry `source` instead.
    m
}

fn note_wire(id: &str, title: &str, body: &str, by: &str, at: i64, ex: &Exchange) -> Rec {
    let defaults = json!({"kind": "brainstorm", "sources": [], "threadId": null, "format": ""});
    wire(format!("nt_{id}"), by, at, ex, json!({"title": title, "body": body}), defaults)
}

/// The board as a `develop-export/v2` document for Develop project `project` (`pj_` + 16 hex).
///
/// * `private` -- words to mask as well: the account and computer name ([`crate::secret_redactor::local_names`]).
///
/// Returns the document and how often each rule matched, so the person can look before the file is written.
///
/// Security: never exports approvals, check results, instructions, credits or the activity list. Every string is
/// masked (CWE-200, CWE-201).
pub fn export_v2(b: &Board, project: &str, private: &[String]) -> Result<(Value, Counts), AdeError> {
    if !ade::project_ok(project) {
        return Err(AdeError::BadInput);
    }
    let mut items = vec![];
    let mut notes = vec![];
    for (order, i) in b.items.iter().enumerate() {
        if i.kind == "note" {
            notes.push(note_wire(&i.id, &i.title, &i.body, &i.by, i.at, &i.ex));
        } else {
            items.push(item_wire(i, order));
        }
    }
    notes.extend(b.notes.iter().map(|n| note_wire(&n.id, &n.title, &n.body, &n.by, n.at, &n.ex)));
    let mut checks: Vec<Rec> = b.checks.iter().map(check_wire).collect();
    for r in items.iter_mut().chain(&mut checks).chain(&mut notes) {
        r.insert("projectId".into(), json!(project));
    }
    let told = |t: &Tombstone| {
        let id = format!("{}_{}", prefix_of(&t.kind), t.id);
        json!({"id": id, "projectId": project, "kind": t.kind, "deletedAt": ms(t.at), "rev": t.rev})
    };
    let gone: Vec<Value> = b.deleted.iter().rev().take(MAX_TOLD).map(told).collect();
    let mut doc = json!({"schema": V2, "from": "p2p-ai-ide/ade-v2", "projectId": project,
        "items": items, "checks": checks, "notes": notes, "tombstones": gone});
    let mut counts = Counts::new();
    mask_records(&mut doc, private, &mut counts);
    Ok((doc, counts))
}

/// Masks every record of a document on its way out (v1 and v2).
pub(crate) fn mask_records(doc: &mut Value, private: &[String], counts: &mut Counts) {
    for list in ["items", "checks", "notes"] {
        for r in doc[list].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut) {
            tidy(r);
            mask_record(r, Some(private), counts);
        }
    }
}

/// Whether a folder has a part that usually holds keys. NEXUS opens none of these and refuses a file that names one
/// (same names as its `is_blocked`).
fn names_a_key_store(folder: &str) -> bool {
    const NAMES: [&str; 15] = [
        ".git",
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".npmrc",
        ".netrc",
        ".pypirc",
        ".git-credentials",
        "credentials",
        "credentials.json",
        ".htpasswd",
        ".env",
    ];
    const STARTS: [&str; 5] = [".env.", "id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"];
    const ENDS: [&str; 9] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".gpg", ".asc"];
    folder.split('/').map(str::to_ascii_lowercase).any(|p| {
        NAMES.contains(&p.as_str()) || STARTS.iter().any(|s| p.starts_with(s)) || ENDS.iter().any(|e| p.ends_with(e))
    })
}

/// Masks one record and makes sure that it still reads back: a masked word can make a text longer than allowed, break
/// a web link or make a folder name invalid. `private`: see [`scrub`].
fn mask_record(r: &mut Rec, private: Option<&[String]>, counts: &mut Counts) {
    let cut = |v: Option<&mut Value>, max: usize| {
        if let Some(Value::String(s)) = v {
            // Only what masking made longer: an overlong text of a file is refused, not shortened.
            if let Some((end, _)) = s.char_indices().nth(max).filter(|_| s.contains("[REDACTED:")) {
                s.truncate(end);
            }
        }
    };
    let workdir = r.get("workdir").cloned();
    let mut v = Value::Object(std::mem::take(r));
    scrub(&mut v, private, counts);
    if let Value::Object(m) = v {
        *r = m;
    }
    for (key, max) in [
        ("title", ade::MAX_TITLE),
        ("name", ade::MAX_TITLE),
        ("milestone", 120),
        ("detail", ade::MAX_BODY),
        ("body", ade::MAX_NOTE_BODY),
    ] {
        cut(r.get_mut(key), max);
    }
    if let Some(Value::Array(words)) = r.get_mut("argv") {
        words.iter_mut().for_each(|w| cut(Some(w), ade::MAX_ARG));
    }
    if let Some(Value::Array(lines)) = r.get_mut("checklist") {
        for l in lines {
            cut(if l.is_string() { Some(l) } else { l.get_mut("text") }, ade::MAX_TITLE);
        }
    }
    if let Some(card) = r.get_mut("spec") {
        cut(card.get_mut("body"), ade::MAX_BODY);
        let record = &mut card["record"];
        cut(record.get_mut("proposal"), ade::MAX_BODY);
        cut(record.get_mut("delta"), ade::MAX_BODY);
        for (list, max) in [("tasks", ade::MAX_TITLE), ("decisions", ade_spec::MAX_DECISION)] {
            for x in record.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
                cut(x.get_mut("text"), max);
            }
        }
    }
    // A link or a path with a masked part leads nowhere.
    for key in ["sources", "files"] {
        let Some(Value::Array(links)) = r.get_mut(key) else { continue };
        links.retain(|u| !u.as_str().is_some_and(|u| u.contains("[REDACTED:")));
    }
    // An empty folder would mean the project folder, so the command would run somewhere else.
    let closed = private.is_some() && workdir.as_ref().and_then(Value::as_str).is_some_and(names_a_key_store);
    if closed || r.get("workdir") != workdir.as_ref() {
        r.insert("workdir".into(), json!("masked-folder"));
    }
}

/// Scrubs every string of a document in place, names of held fields included, and adds up what was masked.
///
/// `private` -- the words to mask as well, for a document that leaves ([`redact_export`]). `None` for one that arrives:
/// then only texts that look like they hold a secret are changed ([`contains_secret`]).
///
/// A value is also looked at beside its name, and a word of a command beside the flag before it: `{"dbPassword": "x"}`
/// and `--password x` only look like a secret together.
pub(crate) fn scrub(v: &mut Value, private: Option<&[String]>, counts: &mut Counts) {
    fn clean(s: &str, private: Option<&[String]>, counts: &mut Counts) -> String {
        let r = match private {
            Some(words) => redact_export(s, words),
            None if contains_secret(s) => redact(s),
            None => return s.to_string(),
        };
        for (k, n) in &r.counts {
            *counts.entry((*k).into()).or_insert(0) += *n as u64;
        }
        r.text
    }
    fn hide(v: &mut Value, counts: &mut Counts) {
        *v = json!("[REDACTED:assigned-secret]");
        *counts.entry("assigned-secret".into()).or_insert(0) += 1;
    }
    match v {
        Value::String(s) => *s = clean(s, private, counts),
        Value::Array(a) => {
            for k in 1..a.len() {
                let flag = a[k - 1].as_str().filter(|f| f.starts_with('-')).map(str::to_string);
                if let (Some(f), Some(s)) = (flag, a[k].as_str()) {
                    if named_secret(f.trim_start_matches('-'), s) {
                        hide(&mut a[k], counts);
                    }
                }
            }
            a.iter_mut().for_each(|x| scrub(x, private, counts));
        }
        Value::Object(m) => {
            for (k, mut x) in std::mem::take(m) {
                if x.as_str().is_some_and(|s| named_secret(&k, s)) {
                    hide(&mut x, counts);
                }
                scrub(&mut x, private, counts);
                m.insert(clean(&k, private, counts), x);
            }
        }
        _ => {}
    }
}

// ---- Import ---------------------------------------------------------------------------------------------------------

/// A text of one line with `min` to `max` characters, not only spaces when one is needed.
fn line(v: &Value, min: usize, max: usize) -> bool {
    v.as_str().is_some_and(|s| {
        s.trim().len() >= min && s.chars().count() <= max && !s.chars().any(|c| ade::forbidden(c, true))
    })
}

/// An id as every NEXUS program writes it: two lowercase letters, `_`, 16 hex digits.
fn is_id(v: &Value) -> bool {
    let parts = v.as_str().and_then(|s| s.split_once('_'));
    parts.is_some_and(|(p, hex)| p.len() == 2 && p.bytes().all(|b| b.is_ascii_lowercase()) && store::id_ok(hex))
}

/// An `http` or `https` link with a host, at most 2,048 characters and no spaces.
/// SECURITY: no `javascript:`, `file:` or `data:` links (CWE-79, CWE-601).
fn is_link(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        let rest = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://"));
        let host = rest.and_then(|r| r.split(['/', '?', '#']).next()).and_then(|h| h.rsplit('@').next());
        s.chars().count() <= 2_048
            && !s.chars().any(char::is_whitespace)
            && host.is_some_and(|h| h.starts_with(|c: char| c.is_alphanumeric() || c == '['))
    })
}

/// What the person picked in the preview, by Develop id. Everything not named stays as it is here.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Choices {
    /// Records to take from the file.
    pub theirs: BTreeSet<String>,
    /// Records to keep as they are here.
    pub mine: BTreeSet<String>,
    /// Records whose deletion the person confirmed.
    pub delete: BTreeSet<String>,
}

/// One record as the person sees it before anything is applied.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Shown {
    pub id: String,
    /// `item`, `check` or `note`.
    pub what: &'static str,
    pub title: String,
    /// The detail, the note, or the command.
    pub text: String,
    /// Names of the fields that travel along but are not shown on this board.
    pub held: Vec<String>,
}

/// A field that differs between the record here and the one in the file.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Difference {
    pub field: String,
    pub mine: String,
    pub theirs: String,
}

/// A record that differs: both versions, for the person to pick one.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Conflict {
    pub id: String,
    pub what: &'static str,
    pub title: String,
    pub fields: Vec<Difference>,
}

/// What an import did, or would do.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Report {
    pub project: String,
    pub added: Vec<Shown>,
    /// Differs and nobody picked yet: kept as it is here.
    pub conflicts: Vec<Conflict>,
    /// Deleted in the other app and not confirmed: still here.
    pub deletions: Vec<Shown>,
    /// Records of the file that are the same here.
    pub same: usize,
    pub took_theirs: usize,
    pub kept_mine: usize,
    pub deleted: usize,
    /// In the file, but deleted here and not edited since.
    pub stay_deleted: usize,
    /// Deleted in the file, but edited here since.
    pub newer_here: usize,
    /// Items that came as done, or changed after they were done, and now wait for review.
    pub to_review: usize,
    /// Checks whose command changed, so the approval is gone.
    pub approvals_cleared: usize,
    /// Titles of the records in which something that looks like a password or key was masked.
    pub masked: Vec<String>,
}

fn prefix_of(kind: &str) -> &'static str {
    match kind {
        "item" => "it",
        "check" => "ck",
        _ => "nt",
    }
}

fn rev_of(r: &Rec) -> u64 {
    r.get("rev").and_then(Value::as_u64).unwrap_or(1).clamp(1, MAX_REV)
}

/// Takes the record id out of `r`: `prefix_` + 16 hex. Anything else refuses the document (CWE-20).
fn take_id(r: &mut Rec, prefix: &str) -> R<String> {
    let id = r.remove("id");
    let id = id.as_ref().and_then(Value::as_str).and_then(|s| s.strip_prefix(prefix)?.strip_prefix('_'));
    match id.filter(|s| store::id_ok(s)) {
        Some(s) => Ok(s.to_string()),
        None => no("a record has no valid id"),
    }
}

/// One record being read: its id for messages and the fields not taken yet, which end up in `held`.
struct Reader {
    id: String,
    rest: Rec,
}

impl Reader {
    fn new(r: &Rec, prefix: &'static str) -> R<Reader> {
        let mut rest = r.clone();
        let hex = take_id(&mut rest, prefix)?;
        for k in NEVER {
            rest.remove(k);
        }
        Ok(Reader { id: format!("{prefix}_{hex}"), rest })
    }

    fn refuse<T>(&self, why: &str) -> R<T> {
        no(&format!("{} {why}", self.id))
    }

    fn hex(&self) -> String {
        self.id[3..].to_string()
    }

    /// Takes a text. Unlike typed input it is not trimmed or changed, so an untouched record goes back as it came.
    fn text(&mut self, key: &str, max: usize, one_line: bool, required: bool) -> R<String> {
        let s = match self.rest.remove(key) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s,
            Some(_) => return self.refuse("has a field of the wrong type"),
        };
        if s.chars().count() > max || (required && s.trim().is_empty()) {
            return self.refuse("has a text that is missing or too long");
        }
        self.clean(&s, one_line)?;
        Ok(s)
    }

    /// SECURITY: refuses hidden characters (CWE-117, CWE-1007) and secrets (CWE-312).
    fn clean(&self, s: &str, one_line: bool) -> R<()> {
        if s.chars().any(|c| ade::forbidden(c, one_line)) {
            return self.refuse("has characters that are not allowed");
        }
        if contains_secret(s) {
            return self.refuse("looks like it holds a password or key");
        }
        Ok(())
    }

    /// SECURITY: a held value that is only a secret beside its name (`{"dbPassword": "..."}`, CWE-312).
    fn named(&self, k: &str, v: &Value) -> R<()> {
        match v.as_str() {
            Some(s) if named_secret(k, s) => self.refuse("looks like it holds a password or key"),
            _ => Ok(()),
        }
    }

    /// Takes a word of a closed list, or `default` when the field is missing.
    fn word(&mut self, key: &str, list: &[&str], default: &str) -> R<String> {
        match self.rest.remove(key) {
            None | Some(Value::Null) => Ok(default.into()),
            Some(Value::String(s)) if list.contains(&s.as_str()) => Ok(s),
            Some(_) => self.refuse("has a kind or state this version does not know"),
        }
    }

    fn list(&mut self, key: &str, max: usize) -> R<Vec<String>> {
        let v = match self.rest.remove(key) {
            None | Some(Value::Null) => return Ok(vec![]),
            Some(Value::Array(a)) if a.len() <= max => a,
            Some(_) => return self.refuse("has a list that is too long or of the wrong type"),
        };
        let words: Option<Vec<String>> = v.into_iter().map(|x| x.as_str().map(str::to_string)).collect();
        words.map_or_else(|| self.refuse("has a list that is too long or of the wrong type"), Ok)
    }

    fn rev(&mut self) -> u64 {
        let rev = rev_of(&self.rest);
        self.rest.remove("rev");
        rev
    }

    /// When the record was made, in whole seconds. The exact value stays in `held`.
    fn at(&self, now: i64) -> i64 {
        let t = self.rest.get("createdAt").and_then(Value::as_f64).unwrap_or(0.0) / 1000.0;
        if t >= 1.0 && t <= now as f64 {
            t as i64
        } else {
            now
        }
    }

    /// SECURITY: never the person, whatever the file says (OWASP LLM01).
    fn author(&mut self) -> String {
        let model = self.rest.remove("author").is_some_and(|a| a == "model");
        if model { "model" } else { "imported" }.into()
    }

    /// Whether a held field keeps the limits of the shared format; `None` for a field that the format does not name.
    /// NEXUS refuses a whole file for one value outside them, so such a value must not get onto the board.
    fn in_format(&self, key: &str, v: &Value) -> Option<bool> {
        let whole = |max: u64| v.as_u64().is_some_and(|n| n <= max);
        let list = |of: fn(&Value) -> bool| v.as_array().is_some_and(|a| a.len() <= MAX_LIST && a.iter().all(of));
        Some(match (&self.id[..2], key) {
            (_, "createdAt" | "updatedAt") => true,
            ("ck", "source") => ["person", "model", "github-actions", "imported"].iter().any(|s| v == s),
            ("it", "priority") => whole(3),
            ("it", "order") => v.as_f64().is_some_and(|n| n.abs() <= 1e12),
            ("it", "parentId") | ("nt", "threadId") => v == "" || is_id(v),
            ("it", "dependsOn" | "threadIds") => list(is_id),
            ("nt", "sources") => list(is_link),
            ("it", "checklist") => list(|l| line(if l.is_string() { l } else { &l["text"] }, 1, ade::MAX_TITLE)),
            ("it", "milestone") => line(v, 0, 120),
            ("ck", "timeoutSecs") => whole(3_600) && v != 0,
            ("nt", "format") => ["", "markdown", "code", "text", "json", "mermaid", "csv"].iter().any(|f| v == f),
            _ => return None,
        })
    }

    /// Checks every text inside a value of the file, and how deep it goes (CWE-400).
    fn walk(&self, v: &Value, depth: usize) -> R<()> {
        match v {
            Value::String(s) => self.clean(s, false),
            Value::Array(_) | Value::Object(_) if depth == 0 => self.refuse("is nested too deeply"),
            Value::Array(a) => a.iter().try_for_each(|x| self.walk(x, depth - 1)),
            Value::Object(m) => m.iter().try_for_each(|(k, x)| {
                self.clean(k, true)?;
                self.named(k, x)?;
                self.walk(x, depth - 1)
            }),
            _ => Ok(()),
        }
    }

    /// Takes the spec card (OMS-I4) and the item's own text, when the record has one this version knows.
    fn spec(&mut self) -> R<Option<(ade_spec::Spec, String)>> {
        if self.rest.get("spec").is_none_or(|s| s["schema"] != ade_spec::WIRE_SCHEMA) {
            return Ok(None);
        }
        let v = self.rest.remove("spec").unwrap_or_default();
        self.walk(&v, MAX_DEPTH)?;
        ade_spec::from_wire(&v).map(Some).or_else(|_| self.refuse("has a spec card this version cannot read"))
    }

    /// Takes the linked files (OMS-I3). SECURITY: relative, checkable, no private name (CWE-22, CWE-200).
    fn files(&mut self) -> R<Vec<String>> {
        let files = self.list("files", ade::MAX_FILES)?;
        match files.iter().all(|f| ade::file_ok(f)) {
            true => Ok(files),
            false => self.refuse("names a file that is not allowed"),
        }
    }

    /// What is left becomes the record's held fields, checked and bounded (CWE-400).
    fn held(self) -> R<Rec> {
        let size = |r: &Rec| serde_json::to_vec(r).map_or(usize::MAX, |v| v.len());
        let mut foreign = Rec::new();
        for (k, v) in &self.rest {
            self.clean(k, true)?;
            self.named(k, v)?;
            self.walk(v, MAX_DEPTH)?;
            match self.in_format(k, v) {
                Some(ok) if ok || v.is_null() => {}
                Some(_) => return self.refuse("has a value outside the limits of the format"),
                None => drop(foreign.insert(k.clone(), v.clone())),
            }
        }
        if size(&foreign) > MAX_FOREIGN || size(&self.rest) > ade::MAX_HELD_BYTES {
            return self.refuse("is too large");
        }
        Ok(self.rest)
    }
}

/// The outcome of a card that claims finished work; [`read_item`] does not take a file's word for it.
const BUILT: &str = "built";

/// What the person reads about an item before an import: the item's own text, the inside of a spec card, the linked files.
/// `r` is the record of the file, because a card that it calls built is already open again in `i`.
fn whole_text(i: &Item, r: &Rec) -> String {
    let mut out = i.body.clone();
    let mut add = |s: &str| {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(s);
    };
    if let Some(s) = &i.spec {
        if r.get("spec").is_some_and(|v| v["record"]["outcome"] == BUILT) {
            add("The file calls this card built. Nobody checked that here, so it comes to Review as an open card.");
        }
        add(ade_spec::as_text(s).trim_end());
    }
    if !i.files.is_empty() {
        add(&format!("Linked files: {}", i.files.join(", ")));
    }
    out
}

fn exchange(rev: u64, held: Rec, origin: &str) -> Exchange {
    Exchange { rev, changed: 0, origin: origin.into(), held }
}

/// Reads one Develop item. Finished work never arrives as done (FQK-8): it waits for review, and `held` keeps the word so an
/// untouched item goes back as it was. Only a card that was replaced (`superseded`) stays archived: that claims no work.
fn read_item(r: &Rec, origin: &str, now: i64) -> R<Item> {
    let mut r = Reader::new(r, "it")?;
    let kind = r.word("kind", &["goal", "plan", "todo", "roadmap"], "todo")?;
    let state = r.word("state", &["triage", "queued", "now", "blocked", "review", "done", "cancelled"], "queued")?;
    let title = r.text("title", ade::MAX_TITLE, true, true)?;
    let mut body = r.text("detail", ade::MAX_BODY, false, false)?;
    let files = r.files()?;
    let spec = r.spec()?.map(|(mut s, own)| {
        body = own; // The detail was only the card as text.
        if s.outcome == BUILT {
            // SECURITY: a file cannot vouch for finished work. The card is open here until the person archives it, with
            // the evidence that this asks for (NIST SA-11, CWE-345).
            s.outcome.clear();
        }
        s
    });
    let mut checks: Vec<String> = vec![];
    for c in r.list("checkIds", ade::MAX_LINKS)? {
        match c.strip_prefix("ck_").filter(|c| store::id_ok(c)) {
            Some(c) if checks.iter().all(|x| x != c) => checks.push(c.into()),
            Some(_) => {}
            None => return r.refuse("links a check with a wrong id"),
        }
    }
    let (rev, by, at, id) = (r.rev(), r.author(), r.at(now), r.hex());
    let mut held = r.held()?;
    let mut keep = |key: &str, theirs: &str, mine: &'static str| {
        held.insert(key.into(), json!(theirs));
        mine.to_string()
    };
    let kind = if kind == "roadmap" { keep("kind", &kind, "plan") } else { kind };
    let kind = if spec.is_some() { "spec".into() } else { kind };
    let state = match state.as_str() {
        // An archived card is a record of how it ended, not finished work that somebody has to look at.
        _ if spec.as_ref().is_some_and(|s| s.archived()) => "done".into(),
        "now" => "focus".into(),
        "queued" | "review" => state,
        "done" => keep("state", "done", "review"),
        // Triage, blocked and cancelled have no column here; the card shows the held word beside the title.
        other => keep("state", other, "queued"),
    };
    Ok(Item { id, kind, state, title, body, checks, files, spec, by, at, ex: exchange(rev, held, origin) })
}

fn read_check(r: &Rec, origin: &str) -> R<Check> {
    let mut r = Reader::new(r, "ck")?;
    let title = r.text("name", ade::MAX_TITLE, true, true)?;
    let argv = r.list("argv", ade::MAX_ARGV)?;
    let long = argv.iter().any(|a| a.chars().count() > ade::MAX_ARG);
    if long || argv.first().is_none_or(|p| p.trim().is_empty()) {
        return r.refuse("has no usable command");
    }
    argv.iter().try_for_each(|a| r.clean(a, true))?;
    if ade::argv_has_secret(&argv) {
        return r.refuse("looks like it holds a password or key");
    }
    let workdir = r.text("workdir", ade::MAX_WORKDIR, true, false)?;
    if !ade::workdir_ok(&workdir) {
        return r.refuse("names a folder outside the project");
    }
    let (rev, id) = (r.rev(), r.hex());
    let by = if r.rest.get("source").is_some_and(|s| s == "model") { "model" } else { "imported" };
    let empty = String::new;
    Ok(Check {
        id,
        title,
        argv,
        workdir,
        // SECURITY: an imported command is never approved (CWE-345).
        approved: empty(),
        last: empty(),
        last_digest: empty(),
        by: by.into(),
        ex: exchange(rev, r.held()?, origin),
    })
}

fn read_note(r: &Rec, origin: &str, now: i64) -> R<Note> {
    let mut r = Reader::new(r, "nt")?;
    let kind = r.word("kind", &["brainstorm", "research", "credits", "artifact"], "brainstorm")?;
    let title = r.text("title", ade::MAX_TITLE, true, true)?;
    let body = r.text("body", ade::MAX_NOTE_BODY, false, false)?;
    let (rev, by, at, id) = (r.rev(), r.author(), r.at(now), r.hex());
    let mut held = r.held()?;
    if kind != "brainstorm" {
        held.insert("kind".into(), json!(kind));
    }
    Ok(Note { id, title, body, by, at, ex: exchange(rev, held, origin) })
}

/// Empty text, list, object and `null` mean the same as a missing field.
fn blank(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        _ => false,
    }
}

/// The fields in which two records differ, bookkeeping aside.
fn differences(mine: &Rec, theirs: &Rec) -> Vec<Difference> {
    let shown = |v: Option<&Value>| match v {
        Some(Value::String(s)) => s.clone(),
        v if blank(v) => String::new(),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    let keys: BTreeSet<&String> = mine.keys().chain(theirs.keys()).collect();
    keys.into_iter()
        .filter(|k| !BOOKKEEPING.contains(&k.as_str()))
        .filter_map(|k| {
            let (a, b) = (mine.get(k), theirs.get(k));
            let number = || a.and_then(Value::as_f64).is_some_and(|x| b.and_then(Value::as_f64) == Some(x));
            let same = a == b || (blank(a) && blank(b)) || number();
            (!same).then(|| Difference { field: k.clone(), mine: shown(a), theirs: shown(b) })
        })
        .collect()
}

/// What `r` holds beside the fields the board shows, for the preview.
fn held_names(ex: &Exchange) -> Vec<String> {
    ex.held
        .iter()
        .filter(|(k, v)| !BOOKKEEPING.contains(&k.as_str()) && !blank(Some(v)))
        .map(|(k, _)| k.clone())
        .collect()
}

/// The fields a v1 document knows. The rest of a record that exists here stays as it is.
const V1_FIELDS: [&str; 11] =
    ["title", "detail", "body", "name", "argv", "workdir", "state", "kind", "checkIds", "files", "spec"];

/// What to do with a record that exists here.
enum Pick {
    /// Leave ours; the counters are done.
    Leave,
    /// Replace ours; the names of the fields that change.
    Take(Vec<String>),
}

/// The import in progress.
struct Run<'a> {
    choices: &'a Choices,
    report: Report,
    now: i64,
    origin: &'a str,
    /// The words an export of this board masks.
    private: &'a [String],
    v1: bool,
    /// Checks of the file (16 hex) that are not on the board, because they stay deleted here.
    no_check: BTreeSet<String>,
    /// Develop ids of the items on the board or in the file, and of those deleted on either side.
    known: BTreeSet<String>,
    gone: BTreeSet<String>,
}

impl Run<'_> {
    /// Reads a record of the file laid over ours. A field the file does not have says nothing, so ours stays. A field
    /// that is what our own export wrote is no change either: a masked word must not replace the real text here.
    fn merged<T>(&self, mine: &Rec, theirs: &Rec, read: impl Fn(&Rec) -> R<T>) -> R<T> {
        let mut masked = None;
        let mut mask = |k: &str| {
            let m = masked.get_or_insert_with(|| {
                let mut m = mine.clone();
                mask_record(&mut m, Some(self.private), &mut Counts::new());
                m
            });
            m.get(k).cloned()
        };
        let mut lay = |keep_masked: bool| {
            let mut m = mine.clone();
            for (k, v) in theirs.iter().filter(|(k, _)| !self.v1 || V1_FIELDS.contains(&k.as_str())) {
                if mine.get(k) != Some(v) && !(keep_masked && mask(k).as_ref() == Some(v)) {
                    m.insert(k.clone(), v.clone());
                }
            }
            m
        };
        // A text here from before secrets were refused does not pass the reader. Then the masked one counts as
        // different, and the person can take it.
        read(&lay(true)).or_else(|_| read(&lay(false)))
    }

    /// Takes links to deleted records out of an item from the file; any other unknown link refuses the document.
    fn links(&self, b: &Board, i: &mut Item) -> R<()> {
        i.checks.retain(|c| !self.no_check.contains(c));
        ade::drop_links(&mut i.ex.held, |x| self.gone.contains(x));
        if !i.checks.iter().all(|c| b.checks.iter().any(|x| &x.id == c)) {
            return no(&format!("it_{} links a check that is not in the file", i.id));
        }
        let known = |v: &Value| v.as_str().is_some_and(|x| self.known.contains(x));
        let parent = i.ex.held.get("parentId").is_none_or(|v| v.is_null() || known(v));
        let needs = match i.ex.held.get("dependsOn") {
            None | Some(Value::Null) => true,
            Some(Value::Array(a)) => a.iter().all(known),
            Some(_) => false,
        };
        match parent && needs {
            true => Ok(()),
            false => no(&format!("it_{} links an item that is not in the file", i.id)),
        }
    }

    /// Compares a record of the file with ours and settles it by the person's choice.
    /// Security: without a choice the record here stays and the difference is reported (0 silent overwrites, FQK-8).
    fn settle(&mut self, what: &'static str, title: &str, ex: &mut Exchange, mine: &Rec, theirs: &Rec) -> Pick {
        let id = mine.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        let rev = rev_of(theirs).max(ex.rev);
        let fields = differences(mine, theirs);
        if fields.is_empty() {
            self.report.same += 1;
            ex.rev = rev;
            return Pick::Leave;
        }
        if self.choices.theirs.contains(&id) {
            self.report.took_theirs += 1;
            return Pick::Take(fields.into_iter().map(|f| f.field).collect());
        }
        if self.choices.mine.contains(&id) {
            self.report.kept_mine += 1;
            ex.rev = rev;
        } else {
            self.report.conflicts.push(Conflict { id, what, title: title.into(), fields });
        }
        Pick::Leave
    }

    /// Counts a record that [`outdated`] keeps deleted.
    fn stays_deleted(&mut self, b: &Board, kind: &str, id: &str, rev: u64) -> bool {
        let gone = outdated(b, kind, id, rev);
        self.report.stay_deleted += gone as usize;
        gone
    }

    fn check(&mut self, b: &mut Board, r: &Rec) -> R<()> {
        let origin = self.origin;
        let new = read_check(r, origin)?;
        let Some(k) = b.checks.iter().position(|c| c.id == new.id) else {
            if self.stays_deleted(b, "check", &new.id, new.ex.rev) {
                self.no_check.insert(new.id);
                return Ok(());
            }
            b.deleted.retain(|t| (t.kind.as_str(), &t.id) != ("check", &new.id));
            let text = command(&new);
            self.add("check", &new.id, &new.title, text, &new.ex);
            b.checks.push(new);
            return Ok(());
        };
        let mine = check_wire(&b.checks[k]);
        let mut new = self.merged(&mine, r, |r| read_check(r, origin))?;
        let theirs = check_wire(&new);
        let old = &mut b.checks[k];
        let title = old.title.clone();
        let Pick::Take(fields) = self.settle("check", &title, &mut old.ex, &mine, &theirs) else { return Ok(()) };
        new.ex.rev = new.ex.rev.max(old.ex.rev);
        if fields.iter().any(|f| f == "argv" || f == "workdir") {
            // SECURITY: another command needs a new approval, and work it proved needs a new look (CWE-345).
            self.report.approvals_cleared += !(old.approved.is_empty() && old.last.is_empty()) as usize;
            let live = |i: &Item| i.state == "done" && !i.spec.as_ref().is_some_and(|s| s.archived());
            for i in b.items.iter_mut().filter(|i| live(i) && i.checks.contains(&new.id)) {
                i.state = "review".into();
                i.ex.touch(self.now);
                self.report.to_review += 1;
            }
        } else {
            (new.approved, new.last) = (old.approved.clone(), old.last.clone());
            new.last_digest = old.last_digest.clone();
        }
        b.checks[k] = new;
        Ok(())
    }

    fn item(&mut self, b: &mut Board, r: &Rec) -> R<()> {
        let (origin, now) = (self.origin, self.now);
        let mut new = read_item(r, origin, now)?;
        let Some(k) = b.items.iter().position(|i| i.id == new.id) else {
            if self.stays_deleted(b, "item", &new.id, new.ex.rev) {
                return Ok(());
            }
            self.links(b, &mut new)?;
            b.deleted.retain(|t| (t.kind.as_str(), &t.id) != ("item", &new.id));
            self.report.to_review += (new.ex.held.get("state") == Some(&json!("done"))) as usize;
            self.add("item", &new.id, &new.title, whole_text(&new, r), &new.ex);
            b.items.push(new);
            return Ok(());
        };
        if b.items[k].kind == "note" {
            return no(&format!("it_{} is a note on this board", new.id));
        }
        let mine = item_wire(&b.items[k], k);
        new = self.merged(&mine, r, |r| read_item(r, origin, now))?;
        self.links(b, &mut new)?;
        let old = &mut b.items[k];
        if let (Some(mine), Some(theirs)) = (&old.spec, &mut new.spec) {
            // A decision that is on the board already keeps its author; the file cannot say who made it.
            for d in &mut theirs.decisions {
                let known = mine.decisions.iter().find(|m| (m.n, &m.text, m.at) == (d.n, &d.text, d.at));
                d.by = known.map_or(std::mem::take(&mut d.by), |m| m.by.clone());
            }
        }
        let theirs = item_wire(&new, k);
        if old.spec.as_ref().is_some_and(|s| s.archived()) && !differences(&mine, &theirs).is_empty() {
            // SECURITY: an archived card never changes, so there is nothing to pick (NIST AU-10).
            self.report.kept_mine += 1;
            return Ok(());
        }
        let title = old.title.clone();
        let Pick::Take(fields) = self.settle("item", &title, &mut old.ex, &mine, &theirs) else { return Ok(()) };
        // Finished here and unchanged in what was asked for: it stays finished. Otherwise it is looked at again.
        let changed = fields.iter().any(|f| ["title", "detail", "checkIds", "files", "spec"].contains(&f.as_str()));
        if theirs["state"] == "done" && old.state == "done" && !changed {
            new.state = "done".into();
            new.ex.held.remove("state");
        }
        self.report.to_review += (new.state == "review" && (old.state == "done" || theirs["state"] == "done")) as usize;
        new.at = old.at;
        new.ex.rev = new.ex.rev.max(old.ex.rev);
        *old = new;
        Ok(())
    }

    fn note(&mut self, b: &mut Board, r: &Rec) -> R<()> {
        let (origin, now) = (self.origin, self.now);
        let new = read_note(r, origin, now)?;
        // A note can live in the note list or, from before HX-11, among the items.
        let as_item = b.items.iter().position(|i| i.kind == "note" && i.id == new.id);
        let as_note = b.notes.iter().position(|n| n.id == new.id);
        if as_item.is_none() && as_note.is_none() {
            if self.stays_deleted(b, "note", &new.id, new.ex.rev) {
                return Ok(());
            }
            b.deleted.retain(|t| (t.kind.as_str(), &t.id) != ("note", &new.id));
            self.add("note", &new.id, &new.title, new.body.clone(), &new.ex);
            b.notes.push(new);
            return Ok(());
        }
        let (title, body, by, at, ex) = match (as_item, as_note) {
            (Some(k), _) => {
                let i = &mut b.items[k];
                (&mut i.title, &mut i.body, &mut i.by, i.at, &mut i.ex)
            }
            (_, k) => {
                let n = &mut b.notes[k.unwrap_or_default()];
                (&mut n.title, &mut n.body, &mut n.by, n.at, &mut n.ex)
            }
        };
        let mine = note_wire(&new.id, title, body, by, at, ex);
        let new = self.merged(&mine, r, |r| read_note(r, origin, now))?;
        if as_item.is_some() && new.body.chars().count() > ade::MAX_BODY {
            return no(&format!("nt_{} is too long for this board", new.id));
        }
        let theirs = note_wire(&new.id, &new.title, &new.body, &new.by, new.at, &new.ex);
        let shown = title.clone();
        if let Pick::Take(_) = self.settle("note", &shown, ex, &mine, &theirs) {
            let rev = new.ex.rev.max(ex.rev);
            (*title, *body, *by, *ex) = (new.title, new.body, new.by, new.ex);
            ex.rev = rev;
        }
        Ok(())
    }

    /// An incoming deletion: listed for the person, done only when confirmed, and never against a newer edit here.
    fn tombstone(&mut self, b: &mut Board, r: &Rec) -> R<()> {
        let kind = match r.get("kind").and_then(Value::as_str) {
            Some(k @ ("item" | "check" | "note")) => k,
            _ => return no("a deleted record has no known kind"),
        };
        let mut r = Reader::new(r, prefix_of(kind))?;
        let (rev, id) = (r.rev(), r.hex());
        let is_note = kind == "note";
        // The title shown is ours: the person decides about the record that would go, not about the file's words.
        let found: Option<(u64, String, String, Vec<String>)> = match kind {
            "check" => {
                b.checks.iter().find(|c| c.id == id).map(|c| (c.ex.rev, c.title.clone(), command(c), held_names(&c.ex)))
            }
            _ => b
                .items
                .iter()
                .filter(|i| (i.kind == "note") == is_note)
                .map(|i| (&i.id, &i.title, &i.body, &i.ex))
                .chain(b.notes.iter().filter(|_| is_note).map(|n| (&n.id, &n.title, &n.body, &n.ex)))
                .find(|(i, ..)| **i == id)
                .map(|(_, t, body, ex)| (ex.rev, t.clone(), body.clone(), held_names(ex))),
        };
        let Some((mine, title, text, held)) = found else { return Ok(()) };
        if mine > rev {
            self.report.newer_here += 1;
            return Ok(());
        }
        if b.items.iter().any(|i| i.id == id && kind == "item" && i.spec.as_ref().is_some_and(|s| s.archived())) {
            // SECURITY: an archived card is a record; only the person takes it away, on the board itself (NIST AU-10).
            self.report.kept_mine += 1;
            return Ok(());
        }
        if !self.choices.delete.contains(&r.id) {
            let what = ["item", "check", "note"].into_iter().find(|k| *k == kind).unwrap_or("note");
            self.report.deletions.push(Shown { id: r.id, what, title, text, held });
            return Ok(());
        }
        match kind {
            "check" => {
                b.checks.retain(|c| c.id != id);
                b.unlink_check(&id, self.now);
            }
            _ => {
                b.items.retain(|i| i.id != id || (i.kind == "note") != is_note);
                b.notes.retain(|n| n.id != id || !is_note);
                if !is_note {
                    b.unlink_item(&id, self.now);
                }
            }
        }
        b.bury(Tombstone { id, kind: kind.into(), at: self.now, rev });
        self.report.deleted += 1;
        Ok(())
    }

    fn add(&mut self, what: &'static str, id: &str, title: &str, text: String, ex: &Exchange) {
        let id = format!("{}_{id}", prefix_of(what));
        self.report.added.push(Shown { id, what, title: title.into(), text, held: held_names(ex) });
    }
}

/// Whether a record was deleted here and the file only has the copy from before that.
fn outdated(b: &Board, kind: &str, id: &str, rev: u64) -> bool {
    b.deleted.iter().any(|t| t.kind == kind && t.id == id && t.rev >= rev)
}

/// A check's command as one line, for the preview.
fn command(c: &Check) -> String {
    let folder = if c.workdir.is_empty() { String::new() } else { format!("   (in {})", c.workdir) };
    format!("{}{folder}", c.argv.join(" "))
}

/// The records of one list of the document, each an object.
fn records<'a>(doc: &'a Value, key: &str) -> R<Vec<&'a Rec>> {
    match doc.get(key) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) if a.len() <= MAX_RECORDS => {
            let all: Option<Vec<&Rec>> = a.iter().map(Value::as_object).collect();
            all.map_or_else(|| no("a record is not an object"), Ok)
        }
        Some(_) => no("the file holds too many records"),
    }
}

/// A copy of a record of the file in which everything that looks like a secret is masked. Adds the title of a changed
/// record to `masked`.
fn without_secrets(r: &Rec, masked: &mut Vec<String>) -> Rec {
    let mut copy = r.clone();
    let mut counts = Counts::new();
    mask_record(&mut copy, None, &mut counts);
    if counts.is_empty() {
        return r.clone();
    }
    let title = copy.get("title").or(copy.get("name")).and_then(Value::as_str).unwrap_or_default();
    masked.push(title.chars().take(ade::MAX_TITLE).collect());
    copy
}

/// Whether items wait for each other in a circle (`dependsOn`), or lie inside each other (`parentId`). NEXUS refuses a
/// file with one, and no work in a circle could ever start.
///
/// `items` gives the id of each item and the record that holds its links. Links to anything else are left out.
fn goes_round<'a>(items: impl Iterator<Item = (String, &'a Rec)>) -> bool {
    let items: BTreeMap<String, &Rec> = items.collect();
    ["dependsOn", "parentId"].iter().any(|key| {
        let (mut open, mut waiting) = (BTreeMap::new(), BTreeMap::<&str, Vec<&str>>::new());
        for (id, r) in &items {
            let one = r.get(*key).into_iter().filter(|v| v.is_string());
            let links = r.get(*key).and_then(Value::as_array).into_iter().flatten().chain(one);
            let links = links.filter_map(Value::as_str).filter(|x| items.contains_key(*x));
            let n = links.map(|x| waiting.entry(x).or_default().push(id)).count();
            open.insert(id.as_str(), n);
        }
        // Take away what waits for nothing, again and again. What cannot be taken away waits in a circle.
        let mut free: Vec<&str> = open.iter().filter(|(_, n)| **n == 0).map(|(id, _)| *id).collect();
        let mut taken = 0;
        while let Some(x) = free.pop() {
            taken += 1;
            for id in waiting.get(x).into_iter().flatten() {
                if let Some(n) = open.get_mut(id) {
                    *n -= 1;
                    if *n == 0 {
                        free.push(id);
                    }
                }
            }
        }
        taken < items.len()
    })
}

/// Imports a `develop-export/v2` or `/v1` document into the board.
///
/// * `origin` -- what the records are stamped with, from [`origin`].
/// * `choices` -- the person's picks. With none, records that exist here stay as they are and the report lists every
///   difference and deletion, so a call on a copy of the board is the preview.
/// * `private` -- the words [`export_v2`] masks on this computer, so that a masked word counts as unchanged.
///
/// Returns the report, or why nothing was imported; `b` is only changed on success.
///
/// Security: see the module notes. The caller must be acting for the person (an import is never a model's action).
pub fn import(b: &mut Board, doc: &Value, origin: &str, choices: &Choices, private: &[String], now: i64) -> R<Report> {
    let v1 = match doc.get("schema").and_then(Value::as_str) {
        Some(V2) => false,
        Some(V1) => true,
        _ => return no("this is not a NEXUS Develop export this version can read"),
    };
    let (checks, items, notes) = (records(doc, "checks")?, records(doc, "items")?, records(doc, "notes")?);
    let gone = if v1 { vec![] } else { records(doc, "tombstones")? };
    if checks.len() + items.len() + notes.len() + gone.len() > MAX_RECORDS {
        return no("the file holds too many records");
    }
    // One document, one project; every record that names one must name the same.
    let mut project = doc.get("projectId").and_then(Value::as_str).unwrap_or_default();
    let mut ids = BTreeSet::new();
    for r in checks.iter().chain(&items).chain(&notes).chain(&gone) {
        let p = r.get("projectId").and_then(Value::as_str).unwrap_or(project);
        project = if project.is_empty() { p } else { project };
        if p != project {
            return no("the records belong to different NEXUS projects");
        }
    }
    for r in checks.iter().chain(&items).chain(&notes).chain(&gone) {
        if !ids.insert(r.get("id").and_then(Value::as_str).unwrap_or_default()) {
            return no("the file names a record twice");
        }
    }
    if !ade::project_ok(project) {
        return no("the file does not name a NEXUS project");
    }
    // SECURITY: masked here, before a record is read, compared or shown, so a secret of the file reaches neither the
    // board nor the preview nor a message (CWE-312, CWE-532).
    let mut masked = vec![];
    let mut clean =
        |list: Vec<&Rec>| -> Vec<Rec> { list.into_iter().map(|r| without_secrets(r, &mut masked)).collect() };
    let (checks, items, notes) = (clean(checks), clean(items), clean(notes));
    let id = |r: &Rec| r.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
    if goes_round(items.iter().map(|r| (id(r), r))) {
        return no("items of the file wait for each other in a circle");
    }
    let mut s = b.clone();
    if s.develop_project.is_empty() {
        s.develop_project = project.into();
    } else if s.develop_project != project {
        return no("this board is shared with another NEXUS project");
    }

    let report = Report { project: project.into(), masked, ..Report::default() };
    // The items a link may point to, and those whose links go because they were deleted here or there.
    let mut known: BTreeSet<String> =
        s.items.iter().filter(|i| i.kind != "note").map(|i| format!("it_{}", i.id)).collect();
    let mut lost: BTreeSet<String> =
        s.deleted.iter().filter(|t| t.kind == "item").map(|t| format!("it_{}", t.id)).collect();
    lost.extend(gone.iter().map(|r| id(r)));
    for r in &items {
        let id = id(r);
        if !id.strip_prefix("it_").is_some_and(|hex| outdated(&s, "item", hex, rev_of(r))) {
            known.insert(id);
        }
    }
    lost.retain(|i| !known.contains(i));
    let no_check = BTreeSet::new();
    let mut run = Run { choices, report, now, origin, private, v1, no_check, known, gone: lost };
    // Checks first, so that items can link them.
    for r in &checks {
        run.check(&mut s, r)?;
    }
    for r in &items {
        run.item(&mut s, r)?;
    }
    for r in &notes {
        run.note(&mut s, r)?;
    }
    for r in &gone {
        run.tombstone(&mut s, r)?;
    }
    if s.items.len() > ade::MAX_ITEMS || s.checks.len() > ade::MAX_CHECKS || s.notes.len() > ade::MAX_NOTES {
        return no("the board would be too full");
    }
    // One side here and the other side there can make a circle that neither side had.
    if goes_round(s.items.iter().map(|i| (format!("it_{}", i.id), &i.ex.held))) {
        return no("with these choices items would wait for each other in a circle; take the same side for them");
    }
    ade::log(&mut s, ade::Actor::Person, "import", now);
    s.rev += 1;
    ade::validate(&s)?;
    *b = s;
    Ok(run.report)
}

/// The origin stamp of imported records: "imported file (name, 2026-12-26)".
///
/// Security: only plain characters of the name are kept, so a file name cannot carry text into the board (CWE-117).
pub fn origin(name: &str, now: i64) -> String {
    let name: String =
        name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')).take(80).collect();
    format!("imported file ({name}, {})", day(now))
}

/// The UTC day of a Unix time as `YYYY-MM-DD` (the usual proleptic Gregorian day count).
fn day(now: i64) -> String {
    let z = now.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

#[cfg(test)]
#[path = "develop_exchange_tests.rs"]
mod tests;
