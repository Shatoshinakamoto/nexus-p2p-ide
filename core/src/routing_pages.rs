//! routing_pages -- the IDE's Routing pages: edit, check, save and dry-run the Go gateway's routing setup (combos,
//! `combo:auto` picker, decision model, NEXUS inject relay) on the person's own Dev-Orchestrator
//! (roadmap PRC-F-24, ADR-039 phase M9/M10 IDE side; docs/features/ide-routing-pages.md).
//!
//! Purpose: the gateway has had two routing setups since 2026-12-07 (`routing.ollama` 9router-style combos with
//! fallback, tiers and RTK; `routing.nexus` with Nexus fields and the mid-prompt relay), reachable only by editing a
//! JSON file. This module gives the IDE the same file as typed data with the **same validation as the gateway**
//! (so a mistake is shown before the PUT), three starting presets, and parsers for the admin answers: the saved
//! setup with its digest and live budgets, the check answer, and the dry run ("where would this request go and why").
//! The decision stays on the gateway: nothing here routes anything (roadmap I8a).
//!
//! Inputs and trust boundaries:
//!   * the setup the person edits (webview -> Rust): validated here against the gateway's own rules (closed shape,
//!     64 KiB, names and model names allow-listed, loopback-only decision model URL);
//!   * the gateway's answers (network, untrusted): parsed field by field into capped, cleaned records; text from the
//!     gateway (`why`, node names) is cleaned and never interpreted (CWE-117, CWE-79, CWE-400);
//!   * the admin routes need the admin key: the IDE only has it for its own sidecar ([`crate::dev_orch`]), so these
//!     calls go to the loopback sidecar and nowhere else.
//!
//! Security controls: closed shapes with `deny_unknown_fields` (CWE-20); fixed error sentences that never echo setup
//! text (CWE-209); the decision model URL must be a literal loopback address, so prompts never leave the computer
//! (CWE-200, CWE-918); combos can only narrow who serves a request (the gateway enforces; shown in the UI);
//! dry-run prompts are sent only to the loopback gateway and are not stored (CWE-532).
//!
//! Dependencies: serde/serde_json (already in the crate); [`crate::client`] for the admin calls.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const VERSION: u32 = 1;
pub const MAX_BYTES: usize = 64 << 10;
pub const MAX_COMBOS: usize = 32;
pub const MAX_MODELS: usize = 8;
pub const MAX_RULES: usize = 16;
pub const MAX_DESC: usize = 200;
const MAX_REQ_PER_MIN: i64 = 100_000;
const MAX_TOK_PER_HOUR: i64 = 1 << 40;
const RTK_MIN: u32 = 1000;
const RTK_MAX: u32 = 200_000;
const RTK_DEFAULT: u32 = 8000;
const MAX_DECIDERS: usize = 4;
const MAX_TEXT: usize = 160;
pub const TIERS: [&str; 3] = ["own", "slot", "standby"];

/// One combo (an ordered list of models tried in turn).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Combo {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub models: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tiers: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub max_requests_per_minute: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub max_tokens_per_hour: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub rtk: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub rtk_max_tool_chars: u32,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    #[serde(default)]
    pub combos: Vec<Combo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub inject_relay: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_restart: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_tools: Option<bool>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub min_prompt_tokens: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub max_prompt_tokens: i64,
    pub combo: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Picker {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default)]
    pub default: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nexus_combo: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decider {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub timeout_ms: u32,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

/// The whole file (`GATEWAY_ROUTING_SETUP_FILE`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub version: u32,
    #[serde(default)]
    pub picker: Picker,
    #[serde(default)]
    pub ollama: Pool,
    #[serde(default)]
    pub nexus: Pool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decider: Option<Decider>,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup {
            version: VERSION,
            picker: Picker::default(),
            ollama: Pool::default(),
            nexus: Pool::default(),
            decider: None,
        }
    }
}

/// Name rule: `^[a-z0-9][a-z0-9-]{0,31}$`.
fn name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Model name rule: `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`, no `..`.
fn model_ok(m: &str) -> bool {
    let b = m.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._:/-".contains(c))
        && !m.contains("..")
}

/// True for an http(s) URL on a literal loopback host (or `localhost`), no credentials, query, fragment or path.
/// Mirrors the gateway's `loopbackURL` (it resolves no names other than `localhost`).
pub fn loopback_url(raw: &str) -> bool {
    let Some((scheme, rest)) = raw.split_once("://") else { return false };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\', ' ']) {
        return false;
    }
    let (host, port) = if let Some(h) = rest.strip_prefix('[') {
        match h.split_once(']') {
            Some((h, tail)) if tail.is_empty() => (h, None),
            Some((h, tail)) => match tail.strip_prefix(':') {
                Some(p) => (h, Some(p)),
                None => return false,
            },
            None => return false,
        }
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        (h, Some(p))
    } else {
        (rest, None)
    };
    // SECURITY: reject empty, non-digit, zero or out-of-range ports (CWE-20, CWE-918).
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || !matches!(p.parse::<u16>(), Ok(1..=65535)) {
            return false;
        }
    }
    host == "localhost" || host == "::1" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

fn no_ctl(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

impl Setup {
    /// Checks the setup with the gateway's rules and fills its defaults (tiers, RTK limit, picker mode, decider
    /// numbers). Returns a fixed sentence for the first problem; none of them echoes the setup's own text.
    ///
    /// Security: the same allow-lists as `routing_setup.go` `validate`, so the Go gateway never has to refuse what the
    /// IDE accepted (CWE-20), and the decision model stays on loopback (CWE-918).
    pub fn validate(&mut self) -> Result<(), &'static str> {
        if self.version != VERSION {
            return Err("version must be 1");
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (label, p, nexus) in [("ollama", &mut self.ollama, false), ("nexus", &mut self.nexus, true)] {
            if p.combos.len() > MAX_COMBOS {
                return Err("at most 32 combos in a setup");
            }
            for c in p.combos.iter_mut() {
                if !name_ok(&c.name) || c.name == "auto" {
                    return Err("a combo name is 1 to 32 characters of a-z, 0-9 and dashes, and is not auto");
                }
                if !seen.insert(c.name.clone()) {
                    return Err("a combo name is used twice (names are shared by both setups)");
                }
                if c.description.len() > MAX_DESC || !no_ctl(&c.description) {
                    return Err("a description is at most 200 characters on one line");
                }
                if c.models.is_empty() || c.models.len() > MAX_MODELS {
                    return Err("a combo has 1 to 8 models");
                }
                if c.models.iter().any(|m| !model_ok(m) || m.starts_with("combo:")) {
                    return Err("a model name is not valid (combos cannot name combos)");
                }
                let mut t_seen = BTreeSet::new();
                for t in &c.tiers {
                    if !TIERS.contains(&t.as_str()) || !t_seen.insert(t.clone()) {
                        return Err("tiers are own, slot and standby, each at most once");
                    }
                }
                if c.tiers.is_empty() {
                    c.tiers = TIERS.iter().map(|s| s.to_string()).collect();
                }
                if !(0..=MAX_REQ_PER_MIN).contains(&c.max_requests_per_minute) {
                    return Err("max_requests_per_minute is 0 to 100000");
                }
                if !(0..=MAX_TOK_PER_HOUR).contains(&c.max_tokens_per_hour) {
                    return Err("max_tokens_per_hour is out of range");
                }
                if c.rtk_max_tool_chars == 0 {
                    c.rtk_max_tool_chars = RTK_DEFAULT;
                }
                if !(RTK_MIN..=RTK_MAX).contains(&c.rtk_max_tool_chars) {
                    return Err("rtk_max_tool_chars is 1000 to 200000");
                }
            }
            if !nexus && (!p.pass_fields.is_empty() || p.inject_relay || p.allow_restart) {
                return Err("pass_fields, inject_relay and allow_restart belong to the nexus setup only");
            }
            let _ = label;
            let mut f_seen = BTreeSet::new();
            for f in &p.pass_fields {
                if f != "nexus_inject" || !f_seen.insert(f.clone()) {
                    return Err("pass_fields may only list nexus_inject, once");
                }
            }
        }
        if self.nexus.inject_relay && !self.nexus.pass_fields.iter().any(|f| f == "nexus_inject") {
            return Err("inject_relay needs nexus_inject in pass_fields");
        }
        let pool_of = |s: &Setup, name: &str| -> Option<&'static str> {
            if s.ollama.combos.iter().any(|c| c.name == name) {
                Some("ollama")
            } else if s.nexus.combos.iter().any(|c| c.name == name) {
                Some("nexus")
            } else {
                None
            }
        };
        let total = self.ollama.combos.len() + self.nexus.combos.len();
        match self.picker.mode.as_str() {
            "" => self.picker.mode = "rules".into(),
            "rules" | "nexus-first" | "decision" => {}
            _ => return Err("picker mode must be rules, nexus-first or decision"),
        }
        if total > 0 {
            if pool_of(self, &self.picker.default).is_none() {
                return Err("the picker's default must name a combo of either setup");
            }
        } else if !self.picker.default.is_empty() {
            return Err("the picker's default names a combo but no combos exist");
        }
        if self.picker.mode == "nexus-first" {
            if pool_of(self, &self.picker.nexus_combo) != Some("nexus") {
                return Err("nexus-first needs nexus_combo to name a combo of the nexus setup");
            }
        } else if !self.picker.nexus_combo.is_empty() {
            return Err("nexus_combo is only used with mode nexus-first");
        }
        if self.picker.rules.len() > MAX_RULES {
            return Err("at most 16 picker rules");
        }
        for r in &self.picker.rules {
            if pool_of(self, &r.combo).is_none() {
                return Err("a picker rule names no combo");
            }
            if r.min_prompt_tokens < 0
                || r.max_prompt_tokens < 0
                || (r.max_prompt_tokens > 0 && r.max_prompt_tokens < r.min_prompt_tokens)
            {
                return Err("a picker rule has a bad token range");
            }
        }
        if self.picker.mode == "decision" && self.decider.is_none() {
            return Err("mode decision needs a decider block");
        }
        if let Some(d) = &mut self.decider {
            if d.url.is_empty() {
                d.url = "http://127.0.0.1:11434".into();
            }
            if !loopback_url(&d.url) {
                // SECURITY: the decision model's prompts never leave this computer (CWE-200, CWE-918).
                return Err(
                    "the decider url must be http(s) on a loopback address (127.0.0.1, ::1 or localhost), no path",
                );
            }
            if d.models.is_empty() || d.models.len() > MAX_DECIDERS || d.models.iter().any(|m| !model_ok(m)) {
                return Err("the decider has 1 to 4 valid model names");
            }
            if d.confidence == 0.0 {
                d.confidence = 0.9;
            }
            if !(0.5..=1.0).contains(&d.confidence) {
                return Err("decider confidence is 0.5 to 1");
            }
            if d.timeout_ms == 0 {
                d.timeout_ms = 3000;
            }
            if !(100..=30_000).contains(&d.timeout_ms) {
                return Err("decider timeout_ms is 100 to 30000");
            }
        }
        // Size check on the way out, as the gateway does on the way in.
        match serde_json::to_vec(&*self) {
            Ok(b) if b.len() <= MAX_BYTES => Ok(()),
            _ => Err("the setup is larger than 64 KiB"),
        }
    }

    /// Parses and validates a setup document (closed shape, at most 64 KiB).
    pub fn parse(bytes: &[u8]) -> Result<Setup, &'static str> {
        if bytes.len() > MAX_BYTES {
            return Err("the setup is larger than 64 KiB");
        }
        let mut s: Setup =
            serde_json::from_slice(bytes).map_err(|_| "the setup is not valid JSON of the routing setup shape")?;
        s.validate()?;
        Ok(s)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Presets (starting points; the person edits them)
// ---------------------------------------------------------------------------------------------------------------

fn combo(name: &str, desc: &str, models: &[&str], tiers: &[&str]) -> Combo {
    Combo {
        name: name.into(),
        description: desc.into(),
        models: models.iter().map(|s| s.to_string()).collect(),
        tiers: tiers.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

/// Preset names for the "start from" menu.
pub const PRESETS: [&str; 3] = ["ollama-fallback", "nexus-first", "smart-decision"];

/// A ready, valid setup. Model names are examples the person replaces with models their nodes serve.
pub fn preset(name: &str) -> Option<Setup> {
    let mut s = Setup::default();
    match name {
        "ollama-fallback" => {
            let mut c = combo(
                "coding",
                "Code help: a big model first, a small one when it is busy",
                &["qwen2.5-coder:32b", "qwen2.5-coder:7b"],
                &["own", "slot"],
            );
            c.rtk = true;
            s.ollama.combos.push(c);
            s.ollama.combos.push(combo("quick", "Short answers from a small model", &["llama3.2:3b"], &[]));
            s.picker = Picker {
                mode: "rules".into(),
                default: "quick".into(),
                nexus_combo: String::new(),
                rules: vec![Rule { has_tools: Some(true), combo: "coding".into(), ..Default::default() }],
            };
        }
        "nexus-first" => {
            s.ollama.combos.push(combo("fallback", "Ollama when no NEXUS lane is free", &["llama3.2:3b"], &[]));
            s.nexus.combos.push(combo("nexus-main", "NEXUS lanes of your own nodes first", &["nexus-chat"], &["own"]));
            s.nexus.pass_fields = vec!["nexus_inject".into()];
            s.nexus.inject_relay = true;
            s.picker = Picker {
                mode: "nexus-first".into(),
                default: "fallback".into(),
                nexus_combo: "nexus-main".into(),
                rules: vec![],
            };
        }
        "smart-decision" => {
            s.ollama.combos.push(combo("coding", "Code help", &["qwen2.5-coder:7b"], &[]));
            s.ollama.combos.push(combo("general", "Everything else", &["llama3.2:3b"], &[]));
            s.picker = Picker {
                mode: "decision".into(),
                default: "general".into(),
                nexus_combo: String::new(),
                rules: vec![],
            };
            s.decider = Some(Decider { models: vec!["pjev-2b".into()], ..Default::default() });
        }
        _ => return None,
    }
    s.validate().ok()?;
    Some(s)
}

// ---------------------------------------------------------------------------------------------------------------
// Admin answers
// ---------------------------------------------------------------------------------------------------------------

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect()
}

/// A combo's live budget use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BudgetRow {
    pub combo: String,
    pub requests_last_minute: i64,
    pub tokens_this_hour: i64,
}

/// `GET /v1/admin/routing/setup`: the saved setup, its digest, live budgets and decision-model status.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SavedSetup {
    pub setup: Setup,
    pub sha256: String,
    pub budgets: Vec<BudgetRow>,
    /// The decision model: installed names and which is active (None when no decider is configured).
    pub decider_active: Option<String>,
    pub decider_reachable: Option<bool>,
}

pub fn parse_saved(v: &Value) -> Option<SavedSetup> {
    let mut setup: Setup = serde_json::from_value(v.get("setup")?.clone()).ok()?;
    // The gateway validated it; a failure here means an answer from a different version: show nothing rather than guess.
    setup.validate().ok()?;
    let sha256: String = text(v.get("sha256")).chars().filter(char::is_ascii_hexdigit).take(64).collect();
    let budgets = v
        .get("budgets")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_COMBOS * 2)
                .map(|b| BudgetRow {
                    combo: text(b.get("combo")),
                    requests_last_minute: b
                        .get("requests_last_minute")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .clamp(0, 1 << 40),
                    tokens_this_hour: b.get("tokens_this_hour").and_then(Value::as_i64).unwrap_or(0).clamp(0, 1 << 50),
                })
                .collect()
        })
        .unwrap_or_default();
    let d = v.get("decider_status");
    Some(SavedSetup {
        setup,
        sha256,
        budgets,
        decider_active: d
            .and_then(|d| d.get("active"))
            .and_then(Value::as_str)
            .map(|s| s.chars().filter(|c| !c.is_control()).take(128).collect()),
        decider_reachable: d.and_then(|d| d.get("reachable")).and_then(Value::as_bool),
    })
}

/// `POST /v1/admin/routing/setup/check` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckAnswer {
    pub valid: bool,
    pub problem: String,
}

pub fn parse_check(v: &Value) -> CheckAnswer {
    CheckAnswer { valid: v.get("valid").and_then(Value::as_bool).unwrap_or(false), problem: text(v.get("problem")) }
}

/// One model row of a dry run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DryModel {
    pub model: String,
    pub planned: i64,
    pub eligible: i64,
    /// First eligible node (its own name, labelled claimed), tier and engine pool.
    pub first_node: String,
    pub first_tier: String,
    pub first_engine_pool: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DryCombo {
    pub combo: String,
    pub pool: String,
    pub tiers: Vec<String>,
    pub rtk_saved_chars: i64,
    pub budget_ok: bool,
    pub models: Vec<DryModel>,
}

/// `POST /v1/admin/routing/dry-run` answer: where the request would go, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DryRun {
    pub chain: Vec<DryCombo>,
    pub why: Vec<String>,
    pub trust: String,
}

pub fn parse_dry_run(v: &Value) -> DryRun {
    let chain = v
        .get("chain")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_COMBOS)
                .map(|c| DryCombo {
                    combo: text(c.get("combo")),
                    pool: text(c.get("pool")),
                    tiers: c
                        .get("tiers")
                        .and_then(Value::as_array)
                        .map(|t| {
                            t.iter().filter_map(Value::as_str).filter(|t| TIERS.contains(t)).map(String::from).collect()
                        })
                        .unwrap_or_default(),
                    rtk_saved_chars: c.get("rtk_saved_chars").and_then(Value::as_i64).unwrap_or(0).clamp(0, 1 << 40),
                    budget_ok: c.get("budget_ok").and_then(Value::as_bool).unwrap_or(false),
                    models: c
                        .get("models")
                        .and_then(Value::as_array)
                        .map(|m| {
                            m.iter()
                                .take(MAX_MODELS)
                                .map(|m| DryModel {
                                    model: text(m.get("model")),
                                    planned: m.get("planned").and_then(Value::as_i64).unwrap_or(0).clamp(0, 1 << 20),
                                    eligible: m.get("eligible").and_then(Value::as_i64).unwrap_or(0).clamp(0, 1 << 20),
                                    first_node: text(m.get("first").and_then(|f| f.get("node"))),
                                    first_tier: text(m.get("first").and_then(|f| f.get("tier"))),
                                    first_engine_pool: text(m.get("first").and_then(|f| f.get("engine_pool"))),
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    let why = v
        .get("why")
        .and_then(Value::as_array)
        .map(|w| w.iter().take(8).map(|x| text(Some(x))).collect())
        .unwrap_or_default();
    DryRun { chain, why, trust: text(v.get("trust")) }
}

/// Body of a dry run. `model` is `combo:auto` or `combo:<name>`; `trust` is `private`, `trusted` or `public`.
/// The prompt is sent only to the loopback sidecar and not kept.
pub fn dry_run_body(model: &str, prompt: &str, has_tools: bool, trust: &str) -> Result<Value, &'static str> {
    let ok_model = model == "combo:auto" || model.strip_prefix("combo:").is_some_and(name_ok);
    if !ok_model {
        return Err("the model is combo:auto or combo:<name>");
    }
    if prompt.is_empty() || prompt.len() > 8192 || prompt.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err("the test prompt is 1 to 8192 characters");
    }
    if !["private", "trusted", "public"].contains(&trust) {
        return Err("trust is private, trusted or public");
    }
    let mut b = json!({"model": model, "messages": [{"role": "user", "content": prompt}], "trust": trust});
    if has_tools {
        b["tools"] = json!([{"type": "function", "function": {"name": "noop", "description": "dry-run placeholder", "parameters": {"type": "object", "properties": {}}}}]);
    }
    Ok(b)
}

// ---------------------------------------------------------------------------------------------------------------
// Calls (admin key on the loopback sidecar)
// ---------------------------------------------------------------------------------------------------------------

use crate::client::{Client, NetError};

const SETUP: &str = "/v1/admin/routing/setup";

/// SECURITY: admin keys and dry-run prompts may go only to the loopback sidecar (CWE-200, CWE-522, CWE-918).
pub(crate) fn require_loopback(c: &Client) -> Result<(), NetError> {
    if !loopback_url(&c.base) {
        return Err(NetError::BadRequest("admin calls may go only to the loopback sidecar"));
    }
    Ok(())
}

pub fn read_saved(c: &Client) -> Result<Option<SavedSetup>, NetError> {
    require_loopback(c)?;
    Ok(parse_saved(&c.api("GET", SETUP, None)?))
}

/// Asks the gateway to check a setup without saving (the IDE has validated it first).
pub fn check_remote(c: &Client, s: &Setup) -> Result<CheckAnswer, NetError> {
    require_loopback(c)?;
    let body = serde_json::to_value(s).map_err(|_| NetError::BadAnswer)?;
    Ok(parse_check(&c.api("POST", &format!("{SETUP}/check"), Some(&body))?))
}

/// Saves a setup (validated here first). The gateway writes it atomically and swaps it in.
pub fn save_remote(c: &Client, s: &mut Setup) -> Result<(), NetError> {
    require_loopback(c)?;
    s.validate().map_err(NetError::BadRequest)?;
    let body = serde_json::to_value(&*s).map_err(|_| NetError::BadAnswer)?;
    c.api("PUT", SETUP, Some(&body)).map(|_| ())
}

pub fn dry_run(c: &Client, model: &str, prompt: &str, has_tools: bool, trust: &str) -> Result<DryRun, NetError> {
    require_loopback(c)?;
    let body = dry_run_body(model, prompt, has_tools, trust).map_err(NetError::BadRequest)?;
    Ok(parse_dry_run(&c.api("POST", "/v1/admin/routing/dry-run", Some(&body))?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid_and_round_trip() {
        for n in PRESETS {
            let s = preset(n).unwrap_or_else(|| panic!("{n}"));
            let bytes = serde_json::to_vec(&s).unwrap();
            let back = Setup::parse(&bytes).unwrap();
            assert_eq!(back, s, "{n}");
        }
        assert!(preset("nope").is_none());
        let s = preset("ollama-fallback").unwrap();
        assert_eq!(s.ollama.combos[1].tiers, vec!["own", "slot", "standby"], "empty tiers get the default order");
        assert_eq!(s.ollama.combos[0].rtk_max_tool_chars, 8000);
    }

    fn base() -> Setup {
        preset("ollama-fallback").unwrap()
    }

    #[test]
    fn validation_matches_the_gateway_rules() {
        type SetupCase = (&'static str, Box<dyn Fn(&mut Setup)>);
        let cases: Vec<SetupCase> = vec![
            ("version", Box::new(|s| s.version = 2)),
            ("auto name", Box::new(|s| s.ollama.combos[0].name = "auto".into())),
            ("upper name", Box::new(|s| s.ollama.combos[0].name = "Coding".into())),
            ("dup name", Box::new(|s| s.nexus.combos.push(combo("quick", "", &["x"], &[])))),
            ("combo as model", Box::new(|s| s.ollama.combos[0].models[0] = "combo:quick".into())),
            ("dotdot model", Box::new(|s| s.ollama.combos[0].models[0] = "a..b".into())),
            ("space model", Box::new(|s| s.ollama.combos[0].models[0] = "a b".into())),
            ("no models", Box::new(|s| s.ollama.combos[0].models.clear())),
            ("9 models", Box::new(|s| s.ollama.combos[0].models = (0..9).map(|i| format!("m{i}")).collect())),
            ("bad tier", Box::new(|s| s.ollama.combos[0].tiers = vec!["vip".into()])),
            ("dup tier", Box::new(|s| s.ollama.combos[0].tiers = vec!["own".into(), "own".into()])),
            ("ctl desc", Box::new(|s| s.ollama.combos[0].description = "a\nb".into())),
            ("rpm", Box::new(|s| s.ollama.combos[0].max_requests_per_minute = 100_001)),
            ("neg tokens", Box::new(|s| s.ollama.combos[0].max_tokens_per_hour = -1)),
            ("rtk low", Box::new(|s| s.ollama.combos[0].rtk_max_tool_chars = 10)),
            ("nexus-only on ollama", Box::new(|s| s.ollama.inject_relay = true)),
            ("bad pass field", Box::new(|s| s.nexus.pass_fields = vec!["steal".into()])),
            ("relay w/o field", Box::new(|s| s.nexus.inject_relay = true)),
            ("bad mode", Box::new(|s| s.picker.mode = "random".into())),
            ("unknown default", Box::new(|s| s.picker.default = "ghost".into())),
            ("nexus_combo w/o mode", Box::new(|s| s.picker.nexus_combo = "coding".into())),
            ("rule combo", Box::new(|s| s.picker.rules[0].combo = "ghost".into())),
            (
                "rule range",
                Box::new(|s| {
                    s.picker.rules[0].min_prompt_tokens = 10;
                    s.picker.rules[0].max_prompt_tokens = 5;
                }),
            ),
            ("decision w/o decider", Box::new(|s| s.picker.mode = "decision".into())),
            (
                "remote decider",
                Box::new(|s| {
                    s.decider = Some(Decider {
                        url: "http://evil.example".into(),
                        models: vec!["m".into()],
                        ..Default::default()
                    })
                }),
            ),
            (
                "too many combos",
                Box::new(|s| {
                    for i in 0..40 {
                        s.ollama.combos.push(combo(&format!("c{i}"), "", &["m"], &[]));
                    }
                }),
            ),
            ("leading dash name", Box::new(|s| s.ollama.combos[0].name = "-coding".into())),
            ("long combo name", Box::new(|s| s.ollama.combos[0].name = "a".repeat(33))),
            ("long model name", Box::new(|s| s.ollama.combos[0].models[0] = "m".repeat(129))),
            ("rtk high", Box::new(|s| s.ollama.combos[0].rtk_max_tool_chars = 200_001)),
            ("dup pass field", Box::new(|s| s.nexus.pass_fields = vec!["nexus_inject".into(), "nexus_inject".into()])),
            (
                "default with no combos",
                Box::new(|s| {
                    s.ollama.combos.clear();
                    s.nexus.combos.clear();
                    s.picker.rules.clear();
                    s.picker.default = "quick".into();
                }),
            ),
            (
                "too many rules",
                Box::new(|s| {
                    s.picker.rules = (0..17).map(|_| Rule { combo: "quick".into(), ..Default::default() }).collect();
                }),
            ),
            (
                "nan confidence",
                Box::new(|s| {
                    s.decider = Some(Decider { models: vec!["m".into()], confidence: f64::NAN, ..Default::default() });
                }),
            ),
            (
                "low timeout",
                Box::new(|s| {
                    s.decider = Some(Decider { models: vec!["m".into()], timeout_ms: 99, ..Default::default() });
                }),
            ),
            (
                "high timeout",
                Box::new(|s| {
                    s.decider = Some(Decider { models: vec!["m".into()], timeout_ms: 30_001, ..Default::default() });
                }),
            ),
            (
                "empty decider models",
                Box::new(|s| {
                    s.decider = Some(Decider { models: vec![], ..Default::default() });
                }),
            ),
            (
                "too many decider models",
                Box::new(|s| {
                    s.decider =
                        Some(Decider { models: (0..5).map(|i| format!("d{i}")).collect(), ..Default::default() });
                }),
            ),
        ];
        for (name, f) in cases {
            let mut s = base();
            f(&mut s);
            assert!(s.validate().is_err(), "{name} must be refused");
        }
    }

    #[test]
    fn decider_url_is_loopback_only() {
        for ok in [
            "http://127.0.0.1:11434",
            "http://localhost",
            "https://127.0.0.2:5/",
            "http://[::1]:11434",
            "http://127.1.2.3",
        ] {
            assert!(loopback_url(ok), "{ok}");
        }
        for bad in [
            "http://evil.example",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.1@evil.example",
            "http://user@127.0.0.1",
            "http://127.0.0.1/path",
            "http://127.0.0.1?x=1",
            "ftp://127.0.0.1",
            "http://10.0.0.1",
            "http://0.0.0.0",
            "127.0.0.1",
            "http://[::1",
            "http://localhost.evil.example",
            "http://127.0.0.1:80 ",
            "http://127.0.0.1:",
            "http://[::1]:",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:+80",
            "http://127.0.0.1:abc",
            "HTTP://127.0.0.1:11434",
            "http://0x7f000001",
            "http://[::ffff:127.0.0.1]:11434",
            "http://127.0.0.1\r\nHost: evil",
        ] {
            assert!(!loopback_url(bad), "{bad}");
        }
        let mut s = preset("smart-decision").unwrap();
        let d = s.decider.as_ref().unwrap();
        assert_eq!((d.url.as_str(), d.confidence, d.timeout_ms), ("http://127.0.0.1:11434", 0.9, 3000));
        s.decider.as_mut().unwrap().confidence = 0.2;
        assert!(s.validate().is_err());
    }

    #[test]
    fn parse_is_closed_and_size_capped() {
        assert!(Setup::parse(br#"{"version":1,"surprise":true}"#).is_err());
        assert!(Setup::parse(br#"{"version":1,"ollama":{"combos":[],"extra":1}}"#).is_err());
        assert!(Setup::parse(b"not json").is_err());
        assert!(Setup::parse(br#"{"version":1}"#).is_ok(), "the empty setup is valid");
        assert!(Setup::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
        // The error sentences never echo setup text.
        let e =
            Setup::parse(br#"{"version":1,"ollama":{"combos":[{"name":"SECRET-NAME","models":["m"]}]}}"#).unwrap_err();
        assert!(!e.contains("SECRET"));
    }

    #[test]
    fn admin_answers_are_read_defensively() {
        let saved = json!({
            "setup": serde_json::to_value(base()).unwrap(),
            "sha256": "ab12zz\nQ",
            "budgets": [{"combo": "coding\u{7}", "requests_last_minute": 3, "tokens_this_hour": -5}],
            "decider_status": {"active": "pjev-2b\u{1b}", "reachable": true}
        });
        let s = parse_saved(&saved).unwrap();
        assert_eq!(s.sha256, "ab12");
        assert_eq!(s.budgets[0].combo, "coding");
        assert_eq!(s.budgets[0].tokens_this_hour, 0);
        assert_eq!(s.decider_active.as_deref(), Some("pjev-2b"));
        assert!(parse_saved(&json!({"setup": {"version": 1, "evil": 1}})).is_none());
        assert!(parse_saved(&json!(null)).is_none());

        let c = parse_check(&json!({"valid": false, "problem": "version must be 1\r\nX-Evil: 1"}));
        assert!(!c.valid && !c.problem.contains('\n'));
        assert!(!parse_check(&json!({})).valid, "no answer = not valid");

        let d = parse_dry_run(&json!({
            "chain": [{"combo": "coding", "pool": "ollama", "tiers": ["own", "vip"], "rtk_saved_chars": 12, "budget_ok": true,
                "models": [{"model": "qwen", "planned": 2, "eligible": 1, "first": {"node": "n\u{0}1", "tier": "own", "engine_pool": "small_ollama"}},
                           {"model": "llama", "planned": 0, "eligible": 0}]}],
            "why": ["coding: rule 1", "x\ny"], "trust": "public"
        }));
        assert_eq!(d.chain[0].tiers, vec!["own"]);
        assert_eq!(d.chain[0].models[0].first_node, "n1");
        assert_eq!(d.chain[0].models[1].first_node, "");
        assert_eq!(d.why, vec!["coding: rule 1", "xy"]);
        assert!(parse_dry_run(&json!([1, 2])).chain.is_empty());
        let huge = json!({"chain": (0..500).map(|_| json!({"combo": "c"})).collect::<Vec<_>>()});
        assert_eq!(parse_dry_run(&huge).chain.len(), MAX_COMBOS);
        let clamped = parse_dry_run(&json!({
            "chain": [{
                "combo": "c",
                "rtk_saved_chars": -5,
                "models": (0..12).map(|i| json!({
                    "model": format!("m{i}"),
                    "planned": -2,
                    "eligible": 99_999_999,
                    "first": {"node": "n", "tier": "own\u{1b}", "engine_pool": "small\n_ollama"}
                })).collect::<Vec<_>>()
            }],
            "why": (0..12).map(|i| format!("w{i}")).collect::<Vec<_>>(),
        }));
        assert!(!clamped.chain[0].budget_ok, "omitted budget_ok defaults to false");
        assert_eq!(clamped.chain[0].rtk_saved_chars, 0);
        assert_eq!(clamped.chain[0].models.len(), MAX_MODELS);
        assert_eq!(clamped.chain[0].models[0].planned, 0);
        assert_eq!(clamped.chain[0].models[0].eligible, 1 << 20);
        assert_eq!(clamped.chain[0].models[0].first_tier, "own");
        assert_eq!(clamped.chain[0].models[0].first_engine_pool, "small_ollama");
        assert_eq!(clamped.why.len(), 8);
    }

    #[test]
    fn dry_run_body_is_checked() {
        let b = dry_run_body("combo:auto", "write a test", true, "public").unwrap();
        assert_eq!(b["trust"], "public");
        assert!(b["tools"].is_array());
        assert!(dry_run_body("combo:auto", "hi", false, "private").unwrap().get("tools").is_none());
        assert!(dry_run_body("combo:coding", "line1\n\tline2", false, "trusted").is_ok());
        assert!(dry_run_body("combo:auto", &"x".repeat(8192), false, "private").is_ok());
        assert!(dry_run_body("gpt-4", "hi", false, "public").is_err());
        assert!(dry_run_body("combo:Bad Name", "hi", false, "public").is_err());
        assert!(dry_run_body("combo:auto", "", false, "public").is_err());
        assert!(dry_run_body("combo:auto", "a\u{0}b", false, "public").is_err());
        assert!(dry_run_body("combo:auto", "hi", false, "admin").is_err());
        assert!(dry_run_body("combo:auto", &"x".repeat(8193), false, "public").is_err());
    }
}
