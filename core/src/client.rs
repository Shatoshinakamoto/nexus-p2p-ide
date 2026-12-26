//! client -- the IDE's HTTPS client for one gateway: model list and streamed chat (phase I2).
//!
//! Purpose: the chat panel sends a conversation to the active gateway's OpenAI-style API and shows the answer as it
//! streams in. The webview never talks to a gateway itself; it calls Tauri commands, and this module makes the
//! requests from Rust with the key from the OS keychain.
//!
//! | Call | Request |
//! |---|---|
//! | [`Client::models`] | `GET /v1/models` -> `{data: [{id}]}` |
//! | [`Client::chat_stream`] | `POST /v1/chat/completions` with `stream: true` -> server-sent events of `chat.completion.chunk` |
//! | [`Client::knows_min_score`] | the same route with a minimum score that must be refused (NBS-51) |
//!
//! Inputs and trust boundaries: the conversation and model name come from the webview (untrusted, checked here);
//! every gateway answer is untrusted: parsed into fixed shapes with size caps and handed to the webview as plain
//! text, which renders it as text, never HTML (CWE-79). Answers are never run or treated as instructions.
//!
//! Security controls:
//!   * TLS on for every non-loopback gateway (rustls, `https_only`); a pinned CA, when saved, is the only trust root
//!     for that gateway, otherwise the Mozilla roots in webpki-roots (CWE-295, NIST SC-8, SC-13).
//!   * No redirects, so a gateway cannot bounce the key to another host (CWE-601, CWE-522); no proxy from the
//!     environment, so the key only goes to the gateway's own address.
//!   * The key is sent only as `Authorization: Bearer`, never logged, never in error text (CWE-532).
//!   * Caps: request 2 MiB, 200 messages, answer stream 8 MiB, one event line 1 MiB, model list 1 MiB / 1000 ids,
//!     10 s connect, 15 s for the model list, 10 min for a chat turn; the person can stop a turn (CWE-400, CWE-770).
//!   * Errors are fixed messages by kind with the HTTP status at most (CWE-209).
//!
//! Dependencies: ureq 3 (rustls + ring, same as the P2P-AI desktop app), serde_json.

use crate::discovery::PublicOnly;
use crate::gateways::{Gateway, Kind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Largest request body sent.
pub const MAX_REQUEST_BYTES: usize = 2 << 20;
/// Most messages in one request.
pub const MAX_MESSAGES: usize = 200;
/// Largest single message.
pub const MAX_MESSAGE_BYTES: usize = 256 << 10;
/// Largest streamed answer read.
pub const MAX_STREAM_BYTES: u64 = 8 << 20;
/// Longest single event line.
const MAX_LINE_BYTES: usize = 1 << 20;
/// Largest model list read, and most ids kept.
const MAX_MODELS_BYTES: u64 = 1 << 20;
const MAX_MODELS: usize = 1000;

/// Fixed error kinds. `message()` never holds a URL, key or answer text (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    NoKey,
    BadRequest(&'static str),
    Connect,
    Tls,
    Timeout,
    Auth,
    RateLimited,
    NotOffered,
    Status(u16),
    Upstream,
    BadAnswer,
    TooLarge,
    Stopped,
    /// A known gateway refusal (phase I4), with a fixed message chosen from the gateway's error code.
    Gateway(&'static str),
}

impl NetError {
    pub fn message(&self) -> String {
        match self {
            NetError::NoKey => "this gateway has no key yet; add one in the Gateways view".into(),
            NetError::BadRequest(m) => (*m).into(),
            NetError::Connect => "could not reach the gateway".into(),
            NetError::Tls => "the gateway's certificate is not trusted (check its CA file)".into(),
            NetError::Timeout => "the gateway took too long to answer".into(),
            NetError::Auth => "the gateway refused the key".into(),
            NetError::RateLimited => "the gateway is limiting requests; try again shortly".into(),
            NetError::NotOffered => "this gateway does not offer that".into(),
            NetError::Status(s) => format!("the gateway answered with an error (HTTP {s})"),
            NetError::Upstream => "the gateway reported an error while answering".into(),
            NetError::BadAnswer => "the gateway's answer could not be read".into(),
            NetError::TooLarge => "the gateway's answer was too large".into(),
            NetError::Stopped => "stopped".into(),
            NetError::Gateway(m) => (*m).into(),
        }
    }
}

/// One chat message. Roles are an allow-list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Msg {
    pub role: String,
    pub content: String,
}

/// Checks a model id: 1-200 visible characters (gateways use names like `llama3.1:8b`).
pub fn check_model(m: &str) -> Result<(), NetError> {
    if m.is_empty() || m.len() > 200 || !m.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(NetError::BadRequest("pick a model from the list"));
    }
    Ok(())
}

/// Checks a conversation before it is sent (CWE-20, CWE-400).
pub fn check_messages(msgs: &[Msg]) -> Result<(), NetError> {
    if msgs.is_empty() || msgs.len() > MAX_MESSAGES {
        return Err(NetError::BadRequest("a chat can hold 1 to 200 messages; start a new chat"));
    }
    let mut total = 0;
    for m in msgs {
        if !matches!(m.role.as_str(), "system" | "user" | "assistant") {
            return Err(NetError::BadRequest("a message has an unknown role"));
        }
        if m.content.len() > MAX_MESSAGE_BYTES {
            return Err(NetError::BadRequest("a message is larger than 256 KiB"));
        }
        total += m.content.len();
    }
    if total > MAX_REQUEST_BYTES - 4096 {
        return Err(NetError::BadRequest("the chat is larger than 2 MiB; start a new chat"));
    }
    Ok(())
}

/// How a streamed turn ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamEnd {
    /// `stop`, `length`, ... as the gateway said, or `null`.
    pub finish_reason: Option<String>,
    /// Bytes of answer text received.
    pub chars: usize,
    /// The model licence the gateway reported for this answer (I8b), when it sent a valid one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licence: Option<crate::licence::Receipt>,
    /// HX-12 / I8a: the engine kind that served this answer, as the gateway reported it in the last chunk
    /// (P2P-AI 8e9c2a05 `served_model_engine`): one of [`SERVED_ENGINES`], never a node name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub served_engine: Option<String>,
}

/// The engine kinds the IDE accepts in `served_model_engine` (anything else is dropped; CWE-20).
pub const SERVED_ENGINES: [&str; 3] = ["ollama", "nexus-proxy", "nexus-native"];

/// Reads `served_model_engine` from one SSE `data:` line, if it holds an allow-listed engine kind.
pub fn served_engine_of(line: &str) -> Option<String> {
    let data = line.trim_end_matches(['\r', '\n']).strip_prefix("data:")?.trim_start();
    let v: Value = serde_json::from_str(data).ok()?;
    let e = v.get("served_model_engine")?.as_str()?;
    SERVED_ENGINES.contains(&e).then(|| e.to_string())
}

/// One streamed piece of a tool call. OpenAI streams a call as several pieces with the same `index`: the first
/// carries `id` and `name`, later ones add to `arguments`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPiece {
    pub index: usize,
    pub id: String,
    pub name: String,
    pub args: String,
}

/// A complete tool call the model asked for. Untrusted: the agent checks the name and arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// The arguments as the JSON text the model wrote.
    pub arguments: String,
}

/// Most tool calls accepted in one answer, and the largest arguments text of one call (CWE-400).
pub const MAX_TOOL_CALLS: usize = 8;
pub const MAX_TOOL_ARGS_BYTES: usize = 1 << 20;

/// One parsed server-sent event line.
#[derive(Debug, PartialEq, Eq)]
pub enum SseItem {
    /// Answer text to append.
    Delta(String),
    /// The model's finish reason.
    Finish(String),
    /// Pieces of tool calls (phase I3): `delta.tool_calls[]` as `(index, id, name, arguments fragment)`.
    Tools(Vec<ToolPiece>),
    /// `data: [DONE]`.
    Done,
    /// The gateway sent an error object.
    Error,
    /// Comments, keep-alives, role-only deltas, usage chunks.
    Skip,
}

/// Parses one SSE line from `/v1/chat/completions`. Pure, so it is tested without a network.
/// SECURITY: unknown shapes are skipped or refused, never executed; text stays text (CWE-20).
pub fn parse_sse_line(line: &str) -> Result<SseItem, NetError> {
    let line = line.trim_end_matches(['\r', '\n']);
    let Some(data) = line.strip_prefix("data:") else {
        return Ok(SseItem::Skip); // blank lines, `: keep-alive`, `event:` lines
    };
    let data = data.trim_start();
    if data == "[DONE]" {
        return Ok(SseItem::Done);
    }
    let v: Value = serde_json::from_str(data).map_err(|_| NetError::BadAnswer)?;
    if v.get("error").is_some() {
        return Ok(SseItem::Error);
    }
    let Some(choice) = v.get("choices").and_then(|c| c.get(0)) else {
        return Ok(SseItem::Skip);
    };
    if let Some(tc) = choice.get("delta").and_then(|d| d.get("tool_calls")).and_then(Value::as_array) {
        if !tc.is_empty() {
            let mut pieces = Vec::new();
            for (pos, c) in tc.iter().enumerate() {
                let index = c.get("index").and_then(Value::as_u64).map(|i| i as usize).unwrap_or(pos);
                let f = c.get("function");
                let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").to_string();
                // Ollama sends arguments as an object; OpenAI as a JSON string. Both end up as JSON text.
                let args = match f.and_then(|f| f.get("arguments")) {
                    Some(Value::String(a)) => a.clone(),
                    Some(v @ Value::Object(_)) => v.to_string(),
                    _ => String::new(),
                };
                pieces.push(ToolPiece {
                    index,
                    id: text(c.get("id")),
                    name: text(f.and_then(|f| f.get("name"))),
                    args,
                });
            }
            return Ok(SseItem::Tools(pieces));
        }
    }
    if let Some(t) = choice.get("delta").and_then(|d| d.get("content")).and_then(Value::as_str) {
        if !t.is_empty() {
            return Ok(SseItem::Delta(t.to_string()));
        }
    }
    if let Some(f) = choice.get("finish_reason").and_then(Value::as_str) {
        return Ok(SseItem::Finish(f.chars().take(32).collect()));
    }
    Ok(SseItem::Skip)
}

/// A client bound to one gateway and its key.
pub struct Client {
    pub(crate) base: String,
    /// What kind of gateway this is (NBS-51: it says where the models run).
    kind: Kind,
    key: Option<String>,
    pub(crate) short: ureq::Agent,
    pub(crate) long: ureq::Agent,
    /// Optional engine policy / route headers for chat calls (I8a, routing.rs). Default: none sent.
    routing: crate::routing::RoutePrefs,
    /// Optional validated canonical SPDX project licence id for `X-P2P-Project-License` (ADR-056 P3). Default: none.
    project_license: Option<String>,
    /// A minimum benchmark score the gateway must check for each chat call (NBS-51, bench_scores.rs). Default: none.
    min_score: Option<Value>,
    /// Set when the person presses Stop ([`Client::with_stop`]).
    stop: Option<Arc<AtomicBool>>,
}

/// How often a waiting chat turn looks whether the person pressed Stop.
const STOP_CHECK: Duration = Duration::from_millis(100);

impl std::fmt::Debug for Client {
    // SECURITY: never print the key (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").field("base", &self.base).finish_non_exhaustive()
    }
}

impl Client {
    /// Builds a client. `key` comes from the keychain, except local NEXUS Engine instances run keyless on 127.0.0.1.
    pub fn new(gw: &Gateway, key: Option<String>) -> Result<Client, NetError> {
        let key = match key {
            Some(k) => Some(k),
            None if gw.kind == crate::gateways::Kind::Nexus && crate::nexus::is_engine_url(&gw.url) => None,
            // A development gateway on this computer may run without keys; nothing is sent in place of one (NIST SC-7).
            None if gw.dev() => None,
            None => return Err(NetError::NoKey),
        };
        if gw.kind == crate::gateways::Kind::Nexus && !crate::nexus::is_engine_url(&gw.url) {
            return Err(NetError::BadRequest("NEXUS Engine may run only on 127.0.0.1"));
        }
        let roots = match &gw.ca_pem {
            Some(pem) => {
                let certs = ureq::tls::parse_pem(pem.as_bytes())
                    .filter_map(|i| match i {
                        Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.to_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if certs.is_empty() {
                    return Err(NetError::Tls);
                }
                // SECURITY: the pinned CA is the only root for this gateway (CWE-295).
                ureq::tls::RootCerts::Specific(Arc::new(certs))
            }
            None => ureq::tls::RootCerts::WebPki,
        };
        let tls = ureq::tls::TlsConfig::builder().root_certs(roots).build();
        let make = |total: Duration| -> ureq::Agent {
            let config = ureq::Agent::config_builder()
                .tls_config(tls.clone())
                // SECURITY: no proxy from the environment and no redirects, so the key reaches only this host.
                .proxy(None)
                .max_redirects(0)
                // SECURITY: https only, except loopback plain http the URL check allowed: a dev gateway, or TandemForge
                // on this computer (phase I7); check_url refuses http to any other host (NIST SC-8).
                .https_only(!gw.url.starts_with("http://"))
                .http_status_as_error(false)
                .timeout_connect(Some(Duration::from_secs(10)))
                .timeout_global(Some(total))
                .user_agent("p2p-ai-ide/0.1")
                .build();
            if gw.kind == Kind::Public {
                // SECURITY: a gateway from the public list may only be reached at a public address, even if its
                // name later resolves elsewhere (DNS rebinding, CWE-918); the key never goes to a private host.
                ureq::Agent::with_parts(config, ureq::unversioned::transport::DefaultConnector::default(), PublicOnly)
            } else {
                config.into()
            }
        };
        Ok(Client {
            base: gw.url.clone(),
            kind: gw.kind,
            key,
            short: make(Duration::from_secs(15)),
            long: make(Duration::from_secs(600)),
            routing: crate::routing::RoutePrefs::default(),
            project_license: None,
            min_score: None,
            stop: None,
        })
    }

    /// Adds the person's optional routing choice for this gateway (roadmap I8a). Only values that pass
    /// [`crate::routing::headers`] are ever sent.
    pub fn with_routing(mut self, prefs: crate::routing::RoutePrefs) -> Client {
        self.routing = prefs;
        self
    }

    /// ADR-056 P3: opt-in canonical SPDX id sent via `X-P2P-Project-License` (only the SPDX id leaves the client).
    /// Non-canonical or invalid strings are dropped fail-closed.
    pub fn with_project_license(mut self, spdx: Option<&str>) -> Client {
        self.project_license = crate::licence::check_project_license(spdx).ok().flatten();
        self
    }

    /// NBS-51: every chat and agent call of this client asks the gateway for this `requirements.min_score`. Use it only
    /// after [`Client::knows_min_score`] said yes: a server that doesn't know the field would ignore it (CWE-636).
    pub fn with_min_score(mut self, min_score: Option<Value>) -> Client {
        self.min_score = min_score;
        self
    }

    /// NBS-51: who can check a benchmark minimum for `model` on this client's gateway. Kind and address are the ones
    /// this client sends to, so switching gateways in the meantime can't mix two of them up (CWE-367).
    pub fn place(&self, model: &str) -> Result<crate::bench_scores::Place, NetError> {
        crate::bench_scores::place_for(self.kind, &self.base, || self.knows_min_score(model))
    }

    /// A chat request body as text, with the minimum score when one is asked for.
    fn chat_body(&self, mut body: Value) -> String {
        if let Some(v) = &self.min_score {
            body["requirements"] = json!({ "min_score": v });
        }
        body.to_string()
    }

    /// NBS-51: whether this gateway understands `requirements.min_score`, asked with a request it must refuse: the
    /// benchmark has no name. A P2P-AI gateway with the feature answers HTTP 400 with one fixed sentence before any
    /// model work. A server that ignores the field answers normally (one word), and that means no.
    ///
    /// Security: a positive check (CWE-636): anything but that exact sentence is "no" or an error. The request holds a
    /// single dot, nothing of the conversation (CWE-200). Whether the feature is switched on is answered by the real
    /// request, which such a gateway refuses when it is off.
    pub fn knows_min_score(&self, model: &str) -> Result<bool, NetError> {
        check_model(model)?;
        let body = json!({
            "model": model, "messages": [{"role": "user", "content": "."}], "stream": false, "max_tokens": 1,
            "requirements": {"min_score": {"benchmark": "", "min": 0}},
        });
        let resp = self
            .authorize(self.short.post(format!("{}/v1/chat/completions", self.base)))
            .header("Content-Type", "application/json")
            .send(body.to_string().as_bytes())
            .map_err(map_ureq)?;
        let status = resp.status().as_u16();
        if status != 400 {
            return check_status(status).map(|_| false);
        }
        let mut body = Vec::new();
        let _ = resp.into_body().into_reader().take(crate::routing::MAX_REFUSAL_BYTES).read_to_end(&mut body);
        Ok(crate::bench_scores::is_min_score_answer(&body))
    }

    /// Adds the routing headers to a chat request. SECURITY: values are re-checked against the gateway's allow-list
    /// and can hold no CR/LF (CWE-113).
    fn route<B>(&self, mut req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        for (name, value) in crate::routing::headers(&self.routing) {
            req = req.header(name, value);
        }
        for (name, value) in crate::licence::project_license_headers(self.project_license.as_deref()) {
            req = req.header(name, value);
        }
        req
    }

    pub(crate) fn authorize<B>(&self, req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        match &self.key {
            Some(k) => req.header("Authorization", format!("Bearer {k}")),
            None => req,
        }
    }

    /// Lists the gateway's model ids and the round-trip time in milliseconds.
    pub fn models(&self) -> Result<(Vec<String>, u64), NetError> {
        let t0 = Instant::now();
        let resp = self
            .authorize(self.short.get(format!("{}/v1/models", self.base)))
            .header("Accept", "application/json")
            .call()
            .map_err(map_ureq)?;
        let ms = t0.elapsed().as_millis() as u64;
        check_status(resp.status().as_u16())?;
        let mut body = Vec::new();
        resp.into_body()
            .into_reader()
            .take(MAX_MODELS_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|_| NetError::BadAnswer)?;
        if body.len() as u64 > MAX_MODELS_BYTES {
            return Err(NetError::TooLarge);
        }
        Ok((parse_models(&body)?, ms))
    }

    /// HX-13: NEXUS Runtime fit prediction for `model` at `ctx` (`GET /v1/nexus/fit`), only for a local NEXUS
    /// Engine gateway. None when the gateway is not NEXUS, the route is off (404) or the answer is not understood.
    ///
    /// Security: loopback NEXUS URLs only (no request elsewhere, CWE-918); model name checked and percent-encoded
    /// (CWE-74); answer capped at 64 KiB and allow-listed (`context::parse_fit`); display only.
    pub fn nexus_fit(&self, model: &str, ctx: Option<u64>) -> Result<Option<crate::context::Fit>, NetError> {
        if !crate::nexus::is_engine_url(&self.base) {
            return Ok(None);
        }
        check_model(model)?;
        let enc: String = model
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        let mut url = format!("{}/v1/nexus/fit?model={enc}", self.base);
        if let Some(c) = ctx.filter(|c| (1..=crate::context::MAX_FIT_CTX).contains(c)) {
            url.push_str(&format!("&ctx={c}"));
        }
        let resp = self.short.get(url).header("Accept", "application/json").call().map_err(map_ureq)?;
        if !(200..300).contains(&resp.status().as_u16()) {
            return Ok(None);
        }
        let mut buf = Vec::new();
        resp.into_body().into_reader().take(64 * 1024 + 1).read_to_end(&mut buf).map_err(|_| NetError::BadAnswer)?;
        if buf.len() > 64 * 1024 {
            return Ok(None);
        }
        Ok(serde_json::from_slice::<serde_json::Value>(&buf).ok().as_ref().and_then(crate::context::parse_fit))
    }

    /// HX-16: stores an encrypted settings envelope on this gateway's settings-share relay (P2P-AI
    /// `PUT /v1/settings-shares/{id}`). Only the lookup id, ciphertext and the revoke token's hash are sent.
    ///
    /// Security: id and hash must be 32/64 lower-case hex (CWE-20, CWE-113); 404 means the relay is off there.
    pub fn share_put(
        &self,
        id: &str,
        envelope: &[u8],
        expires: i64,
        max_uses: u32,
        revoke_hash: &str,
    ) -> Result<(), NetError> {
        let hex_ok =
            |s: &str, n: usize| s.len() == n && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        if !crate::settings_share::is_lookup_id(id)
            || !hex_ok(revoke_hash, 64)
            || envelope.len() > crate::settings_share::MAX_ENVELOPE
        {
            return Err(NetError::BadRequest("bad share"));
        }
        let resp = self
            .authorize(self.short.put(format!("{}/v1/settings-shares/{id}", self.base)))
            .header("Content-Type", "application/octet-stream")
            .header("X-Share-Expires", expires.to_string())
            .header("X-Share-Max-Uses", max_uses.to_string())
            .header("X-Share-Revoke-Hash", revoke_hash)
            .send(envelope)
            .map_err(map_ureq)?;
        match resp.status().as_u16() {
            201 | 200 => Ok(()),
            404 => Err(NetError::Gateway("this gateway does not keep settings shares (its owner has them off)")),
            409 => Err(NetError::Gateway("that share code is taken; try again")),
            413 => Err(NetError::TooLarge),
            507 => Err(NetError::Gateway("the gateway's share store is full; try later")),
            s => check_status(s),
        }
    }

    /// HX-16: fetches an envelope (counts one use on the relay). None = unknown, expired or used up.
    ///
    /// Security: answer capped at [`crate::settings_share::MAX_ENVELOPE`]; still untrusted until it opens.
    pub fn share_get(&self, id: &str) -> Result<Option<Vec<u8>>, NetError> {
        if !crate::settings_share::is_lookup_id(id) {
            return Err(NetError::BadRequest("bad share"));
        }
        let resp = self
            .authorize(self.short.get(format!("{}/v1/settings-shares/{id}", self.base)))
            .call()
            .map_err(map_ureq)?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        check_status(status)?;
        let mut buf = Vec::new();
        resp.into_body()
            .into_reader()
            .take(crate::settings_share::MAX_ENVELOPE as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| NetError::BadAnswer)?;
        if buf.len() > crate::settings_share::MAX_ENVELOPE {
            return Err(NetError::TooLarge);
        }
        Ok(Some(buf))
    }

    /// HX-16: removes a share early with its revoke token. Ok(false) = already gone.
    pub fn share_delete(&self, id: &str, token: &str) -> Result<bool, NetError> {
        if !crate::settings_share::is_lookup_id(id) || !crate::settings_share::is_revoke_token(token) {
            return Err(NetError::BadRequest("bad share"));
        }
        let resp = self
            .authorize(self.short.delete(format!("{}/v1/settings-shares/{id}", self.base)))
            .header("X-Share-Revoke-Token", token)
            .call()
            .map_err(map_ureq)?;
        match resp.status().as_u16() {
            204 | 200 => Ok(true),
            404 => Ok(false),
            403 => Err(NetError::Gateway("that revoke token does not match this share")),
            s => check_status(s).map(|_| false),
        }
    }

    /// HX-13: the model's context window from the gateway's Ollama-style `POST /api/show`, or None when the gateway
    /// does not offer it (404 and other non-2xx answers are "unknown", not errors).
    ///
    /// Security: same key and TLS rules as every call; the body is capped at [`crate::context::MAX_SHOW_BYTES`]
    /// and parsed by an allow-list ([`crate::context::parse_show`]); the value is informational only.
    pub fn context_window(&self, model: &str) -> Result<Option<u64>, NetError> {
        check_model(model)?;
        let body = serde_json::json!({ "model": model }).to_string();
        let resp = self
            .authorize(self.short.post(format!("{}/api/show", self.base)))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .send(body.as_bytes())
            .map_err(map_ureq)?;
        let status = resp.status().as_u16();
        if status == 401 || status == 403 {
            return Err(check_status(status).err().unwrap_or(NetError::BadAnswer));
        }
        if !(200..300).contains(&status) {
            return Ok(None);
        }
        let mut buf = Vec::new();
        resp.into_body()
            .into_reader()
            .take(crate::context::MAX_SHOW_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|_| NetError::BadAnswer)?;
        Ok(crate::context::parse_show(&buf))
    }

    /// Sends a conversation and calls `on_delta` with each piece of answer text as it arrives. `on_delta` returns
    /// `false` to stop (the person pressed Stop); the turn then ends with [`NetError::Stopped`].
    pub fn chat_stream(
        &self,
        model: &str,
        messages: &[Msg],
        on_delta: &mut dyn FnMut(&str) -> bool,
    ) -> Result<StreamEnd, NetError> {
        check_model(model)?;
        check_messages(messages)?;
        let body = self.chat_body(json!({"model": model, "messages": messages, "stream": true}));
        if body.len() > MAX_REQUEST_BYTES {
            return Err(NetError::BadRequest("the chat is larger than 2 MiB; start a new chat"));
        }
        self.stream(body, on_delta).map(|(end, _)| end)
    }
}

impl Client {
    /// One step of an agent turn (phase I3): sends `messages` (already checked by the agent) with the tool
    /// definitions, streams answer text to `on_delta`, and returns the text end and any tool calls.
    ///
    /// Security: same transport controls as [`Client::chat_stream`]; the body is capped at 2 MiB; tool calls are
    /// returned as untrusted text for the agent to check.
    pub fn agent_step(
        &self,
        model: &str,
        messages: &[Value],
        tools: &Value,
        on_delta: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(StreamEnd, Vec<ToolCall>), NetError> {
        check_model(model)?;
        let body = self.chat_body(json!({"model": model, "messages": messages, "tools": tools, "stream": true}));
        if body.len() > MAX_REQUEST_BYTES {
            return Err(NetError::BadRequest("the chat and the files read are larger than 2 MiB; start a new chat"));
        }
        self.stream(body, on_delta)
    }

    /// Sends a chat body and reads the streamed answer. With [`Client::with_stop`], the network is read on its own
    /// thread, so Stop ends the turn at once, also while the gateway is silent.
    ///
    /// A stopped request is given up: its thread closes the connection at the next piece of the answer, or at the time
    /// limit of a chat turn. Nothing that still arrives is used (CWE-400).
    fn stream(
        &self,
        body: String,
        on_delta: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(StreamEnd, Vec<ToolCall>), NetError> {
        let req = self
            .route(self.authorize(self.long.post(format!("{}/v1/chat/completions", self.base))))
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream");
        let open = move || {
            let resp = check_chat_status(req.send(body.as_bytes()).map_err(map_ureq)?)?;
            let receipt = crate::licence::receipt_from(resp.headers());
            Ok((receipt, resp.into_body().into_reader().take(MAX_STREAM_BYTES)))
        };
        let Some(stop) = &self.stop else {
            let (licence, reader) = open()?;
            return read_stream_calls(BufReader::new(reader), on_delta)
                .map(|(end, c)| (StreamEnd { licence, ..end }, c));
        };
        // SECURITY: at most 8 pieces of 8 KiB wait here, however fast the gateway sends (CWE-770).
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        std::thread::spawn(move || {
            let mut reader = match open() {
                Ok((licence, r)) => {
                    if tx.send(Ok(Piece::Open(licence))).is_err() {
                        return;
                    }
                    r
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                    return;
                }
            };
            let mut buf = vec![0u8; 8192];
            loop {
                let piece = match reader.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => Ok(Piece::Data(buf[..n].to_vec())),
                    Err(e) => Err(map_io(e)),
                };
                let last = piece.is_err();
                if tx.send(piece).is_err() || last {
                    return;
                }
            }
        });
        let mut pieces = Pieces { rx, stop, licence: None, buf: vec![], pos: 0, error: None };
        let r = read_stream_calls(&mut pieces, on_delta);
        match (pieces.error, r) {
            (Some(e), _) => Err(e),
            (None, r) => r.map(|(end, c)| (StreamEnd { licence: pieces.licence, ..end }, c)),
        }
    }

    /// Lets `stop` end a chat turn at once (the person pressed Stop).
    pub fn with_stop(mut self, stop: Arc<AtomicBool>) -> Client {
        self.stop = Some(stop);
        self
    }
}

/// What the network thread of [`Client::stream`] hands over.
enum Piece {
    /// The answer has started; the licence its headers name.
    Open(Option<crate::licence::Receipt>),
    Data(Vec<u8>),
}

/// The pieces as one byte stream that also ends when the person presses Stop.
struct Pieces<'a> {
    rx: std::sync::mpsc::Receiver<Result<Piece, NetError>>,
    stop: &'a AtomicBool,
    licence: Option<crate::licence::Receipt>,
    buf: Vec<u8>,
    pos: usize,
    /// Why the stream ended early; [`std::io::Error`] cannot carry it.
    error: Option<NetError>,
}

impl BufRead for Pieces<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        use std::sync::mpsc::RecvTimeoutError;
        while self.pos == self.buf.len() {
            if self.stop.load(Ordering::SeqCst) {
                self.error = Some(NetError::Stopped);
            }
            if self.error.is_some() {
                return Err(std::io::ErrorKind::Other.into());
            }
            match self.rx.recv_timeout(STOP_CHECK) {
                Ok(Ok(Piece::Open(l))) => self.licence = l,
                Ok(Ok(Piece::Data(d))) => (self.buf, self.pos) = (d, 0),
                Ok(Err(e)) => self.error = Some(e),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(&[]),
            }
        }
        Ok(&self.buf[self.pos..])
    }
    fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());
    }
}

impl Read for Pieces<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.fill_buf()?.read(out)?;
        self.consume(n);
        Ok(n)
    }
}

/// Reads an SSE body line by line. Split out so tests can feed it bytes.
pub fn read_stream(r: impl BufRead, on_delta: &mut dyn FnMut(&str) -> bool) -> Result<StreamEnd, NetError> {
    read_stream_calls(r, on_delta).map(|(end, _)| end)
}

/// Adds tool-call pieces to the calls collected so far (by index), with caps.
fn add_pieces(calls: &mut Vec<ToolCall>, pieces: Vec<ToolPiece>) -> Result<(), NetError> {
    for p in pieces {
        if p.index >= MAX_TOOL_CALLS {
            return Err(NetError::TooLarge);
        }
        while calls.len() <= p.index {
            calls.push(ToolCall { id: String::new(), name: String::new(), arguments: String::new() });
        }
        let c = &mut calls[p.index];
        if c.id.is_empty() && !p.id.is_empty() {
            c.id = p.id.chars().take(64).collect();
        }
        if c.name.is_empty() && !p.name.is_empty() {
            c.name = p.name.chars().take(64).collect();
        }
        c.arguments.push_str(&p.args);
        // SECURITY: arguments are capped while they stream in (CWE-400).
        if c.arguments.len() > MAX_TOOL_ARGS_BYTES {
            return Err(NetError::TooLarge);
        }
    }
    Ok(())
}

/// Like [`read_stream`], and also returns the tool calls the model asked for (phase I3).
pub fn read_stream_calls(
    mut r: impl BufRead,
    on_delta: &mut dyn FnMut(&str) -> bool,
) -> Result<(StreamEnd, Vec<ToolCall>), NetError> {
    let mut calls: Vec<ToolCall> = Vec::new();
    let mut end = StreamEnd { finish_reason: None, chars: 0, licence: None, served_engine: None };
    let mut total: u64 = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        // SECURITY: one line is bounded too, so a stream without newlines cannot fill memory (CWE-400).
        let n = (&mut r).take(MAX_LINE_BYTES as u64 + 1).read_until(b'\n', &mut line).map_err(map_io)?;
        if n == 0 {
            // The stream ended. An answer without [DONE] is still kept, as some gateways close early.
            if total >= MAX_STREAM_BYTES {
                return Err(NetError::TooLarge);
            }
            return Ok((end, calls));
        }
        total += n as u64;
        if line.len() > MAX_LINE_BYTES {
            return Err(NetError::TooLarge);
        }
        let text = std::str::from_utf8(&line).map_err(|_| NetError::BadAnswer)?;
        match parse_sse_line(text)? {
            SseItem::Delta(t) => {
                end.chars += t.len();
                if !on_delta(&t) {
                    return Err(NetError::Stopped);
                }
            }
            SseItem::Finish(f) => {
                end.finish_reason = Some(f);
                // HX-12: the gateway puts the served engine on this last chunk (the one with finish_reason).
                end.served_engine = served_engine_of(text).or(end.served_engine.take());
            }
            SseItem::Tools(p) => add_pieces(&mut calls, p)?,
            SseItem::Done => return Ok((end, calls)),
            SseItem::Error => return Err(NetError::Upstream),
            SseItem::Skip => {}
        }
    }
}

/// Parses `{data: [{id}]}` into sorted, unique, checked ids.
pub fn parse_models(body: &[u8]) -> Result<Vec<String>, NetError> {
    let v: Value = serde_json::from_slice(body).map_err(|_| NetError::BadAnswer)?;
    let data = v.get("data").and_then(Value::as_array).ok_or(NetError::BadAnswer)?;
    let mut ids: Vec<String> = data
        .iter()
        .filter_map(|m| m.get("id").and_then(Value::as_str))
        .filter(|id| check_model(id).is_ok())
        .map(str::to_string)
        .take(MAX_MODELS)
        .collect();
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// Like [`check_status`] for chat answers, but a 400 that is one of the gateway's routing refusals becomes a fixed
/// [`NetError::Gateway`] message (I8a). SECURITY: the body is capped and only matched against a fixed table; its
/// text is never shown (CWE-209, CWE-400).
fn check_chat_status(resp: ureq::http::Response<ureq::Body>) -> Result<ureq::http::Response<ureq::Body>, NetError> {
    let status = resp.status().as_u16();
    if status == 400 {
        let mut body = Vec::new();
        let _ = resp.into_body().into_reader().take(crate::routing::MAX_REFUSAL_BYTES).read_to_end(&mut body);
        // NBS-51: a minimum score the gateway can't or won't check is said in plain words (fixed text, CWE-209).
        let known = crate::routing::refusal(&body).or_else(|| crate::bench_scores::refusal(&body));
        return Err(known.map(NetError::Gateway).unwrap_or(NetError::Status(400)));
    }
    if status == 403 || status == 503 {
        // I8b: a licence refusal becomes a fixed, actionable message; anything else keeps the old meaning.
        let mut body = Vec::new();
        let _ = resp.into_body().into_reader().take(crate::routing::MAX_REFUSAL_BYTES).read_to_end(&mut body);
        if let Some(m) = crate::licence::refusal(status, &body).or_else(|| crate::bench_scores::refusal(&body)) {
            return Err(NetError::Gateway(m));
        }
        return Err(check_status(status).err().unwrap_or(NetError::Status(status)));
    }
    check_status(status)?;
    Ok(resp)
}

pub(crate) fn check_status(s: u16) -> Result<(), NetError> {
    match s {
        200..=299 => Ok(()),
        401 | 403 => Err(NetError::Auth),
        404 => Err(NetError::NotOffered),
        429 => Err(NetError::RateLimited),
        _ => Err(NetError::Status(s)),
    }
}

pub(crate) fn map_io(e: std::io::Error) -> NetError {
    if e.kind() == std::io::ErrorKind::TimedOut {
        NetError::Timeout
    } else {
        NetError::Connect
    }
}

pub(crate) fn map_ureq(e: ureq::Error) -> NetError {
    match e {
        ureq::Error::Timeout(_) => NetError::Timeout,
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => NetError::Tls,
        ureq::Error::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut => NetError::Timeout,
        ureq::Error::Io(ref io) if io.kind() == std::io::ErrorKind::InvalidData => NetError::Tls,
        _ => NetError::Connect,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateways::Kind;
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    fn msgs() -> Vec<Msg> {
        vec![Msg { role: "user".into(), content: "hi".into() }]
    }

    #[test]
    fn sse_lines_parse_to_fixed_items() {
        let d = r#"data: {"choices":[{"index":0,"delta":{"content":"Hel"},"finish_reason":null}]}"#;
        assert_eq!(parse_sse_line(d).unwrap(), SseItem::Delta("Hel".into()));
        let f = r#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#;
        assert_eq!(parse_sse_line(f).unwrap(), SseItem::Finish("stop".into()));
        assert_eq!(parse_sse_line("data: [DONE]\n").unwrap(), SseItem::Done);
        assert_eq!(parse_sse_line(": keep-alive").unwrap(), SseItem::Skip);
        assert_eq!(parse_sse_line("").unwrap(), SseItem::Skip);
        assert_eq!(parse_sse_line(r#"data: {"choices":[]}"#).unwrap(), SseItem::Skip);
        assert_eq!(parse_sse_line(r#"data: {"error":{"message":"x"}}"#).unwrap(), SseItem::Error);
        assert_eq!(parse_sse_line("data: {not json"), Err(NetError::BadAnswer));
    }

    #[test]
    fn streamed_tool_calls_are_assembled_by_index() {
        let body = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"pa\"}}]}}]}\n\n\
                    data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"th\\\":\\\"a.py\\\"}\"}}]}}]}\n\n\
                    data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"c2\",\"function\":{\"name\":\"search\",\"arguments\":{\"query\":\"x\"}}}]}}]}\n\n\
                    data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n";
        let (end, calls) = read_stream_calls(body.as_bytes(), &mut |_| true).unwrap();
        assert_eq!(end.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(calls.len(), 2);
        assert_eq!(
            (calls[0].id.as_str(), calls[0].name.as_str(), calls[0].arguments.as_str()),
            ("call_1", "read_file", r#"{"path":"a.py"}"#)
        );
        assert_eq!((calls[1].name.as_str(), calls[1].arguments.as_str()), ("search", r#"{"query":"x"}"#));
        // An index past the cap is refused.
        let many =
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":9,\"function\":{\"name\":\"x\"}}]}}]}\n\n";
        assert_eq!(read_stream_calls(many.as_bytes(), &mut |_| true).err(), Some(NetError::TooLarge));
    }

    #[test]
    fn stream_reader_collects_stops_and_caps() {
        let body = "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n\
                    data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n\
                    data: {\"choices\":[{\"delta\":{\"content\":\" <b>world</b>\"}}]}\n\n\
                    data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n\
                    data: [DONE]\n\n";
        let mut got = String::new();
        let end = read_stream(body.as_bytes(), &mut |t| {
            got.push_str(t);
            true
        })
        .unwrap();
        // The answer is kept as text exactly as sent; the webview shows it as text, never HTML.
        assert_eq!(got, "Hello <b>world</b>");
        assert_eq!(end.finish_reason.as_deref(), Some("stop"));
        assert_eq!(read_stream(body.as_bytes(), &mut |_| false), Err(NetError::Stopped));
        let long = format!("data: {}\n", "x".repeat(MAX_LINE_BYTES + 10));
        assert_eq!(read_stream(long.as_bytes(), &mut |_| true), Err(NetError::TooLarge));
    }

    #[test]
    fn requests_are_checked_before_sending() {
        assert!(check_messages(&msgs()).is_ok());
        assert!(check_messages(&[]).is_err());
        assert!(check_messages(&[Msg { role: "tool".into(), content: "x".into() }]).is_err());
        assert!(check_messages(&[Msg { role: "user".into(), content: "x".repeat(MAX_MESSAGE_BYTES + 1) }]).is_err());
        assert!(check_model("llama3.1:8b").is_ok());
        assert!(check_model("").is_err() && check_model("a b").is_err());
    }

    #[test]
    fn model_lists_are_cleaned() {
        let b = br#"{"object":"list","data":[{"id":"b"},{"id":"a"},{"id":"a"},{"id":"bad id"},{"x":1}]}"#;
        assert_eq!(parse_models(b).unwrap(), vec!["a".to_string(), "b".to_string()]);
        assert_eq!(parse_models(b"[]"), Err(NetError::BadAnswer));
    }

    /// A one-request fake gateway on 127.0.0.1 (plain http, the dev case). Returns the base URL and a handle that
    /// yields the raw request it received.
    fn fake(status: &'static str, body: String) -> (String, thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            // Read headers, then the body by Content-Length.
            loop {
                let n = s.read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req).to_string();
                if let Some(i) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_string())
                        })
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if req.len() >= i + 4 + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
            String::from_utf8_lossy(&req).to_string()
        });
        (url, h)
    }

    #[test]
    fn served_engine_comes_from_the_last_chunk_hx12() {
        // P2P-AI 8e9c2a05: the chunk with finish_reason carries served_model_engine (engine kind only).
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n\
                    data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"served_model_engine\":\"nexus-proxy\"}\n\n\
                    data: [DONE]\n\n";
        let end = read_stream(body.as_bytes(), &mut |_| true).unwrap();
        assert_eq!(end.served_engine.as_deref(), Some("nexus-proxy"));
        // A node name or any other value is dropped; an older gateway sends nothing.
        for bad in ["node-7.example", "<b>x</b>", ""] {
            let body = format!("data: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"served_model_engine\":\"{bad}\"}}\n\ndata: [DONE]\n\n");
            assert_eq!(read_stream(body.as_bytes(), &mut |_| true).unwrap().served_engine, None);
        }
        let old = "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        assert_eq!(read_stream(old.as_bytes(), &mut |_| true).unwrap().served_engine, None);
        assert_eq!(
            serde_json::to_value(read_stream(old.as_bytes(), &mut |_| true).unwrap()).unwrap().get("served_engine"),
            None
        );
    }

    #[test]
    fn licence_refusals_and_receipts_i8b() {
        // A 503 licence refusal becomes the fixed, actionable sentence; the body's text is never shown.
        let (url, h) = fake(
            "503 Service Unavailable",
            r#"{"error":{"message":"<b>node-7</b>","code":"licence_unknown"}}"#.to_string(),
        );
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        let err = c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap_err();
        h.join().unwrap();
        assert!(matches!(err, NetError::Gateway(m) if m.contains("unknown licence")));
        // A 403 licence_conflict is a licence message, a plain 403 stays a key problem.
        let (url, h) = fake("403 Forbidden", r#"{"error":{"code":"licence_conflict"}}"#.to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert!(matches!(c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap_err(), NetError::Gateway(_)));
        h.join().unwrap();
        let (url, h) = fake("403 Forbidden", r#"{"error":{"code":"forbidden"}}"#.to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap_err(), NetError::Auth);
        h.join().unwrap();
        // A served answer carries the receipt.
        let body =
            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                .to_string();
        let (url, h) =
            fake("200 OK\r\nX-P2P-Model-License: Apache-2.0\r\nX-P2P-License-Obligations: attribution,notice", body);
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        let end = c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap();
        h.join().unwrap();
        let r = end.licence.unwrap();
        assert_eq!(r.spdx, "Apache-2.0");
        assert_eq!(r.obligations, vec!["attribution", "notice"]);
    }

    #[test]
    fn context_window_reads_api_show_hx13() {
        let (url, h) =
            fake("200 OK", r#"{"model_info":{"llama.context_length":131072},"parameters":"num_ctx 4096"}"#.to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.context_window("tiny").unwrap(), Some(4096));
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /api/show") && req.contains(r#"{"model":"tiny"}"#), "{req}");
        // A gateway without /api/show is "unknown", not an error; a bad key stays a key problem.
        let (url, h) = fake("404 Not Found", "{}".to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.context_window("tiny").unwrap(), None);
        h.join().unwrap();
        let (url, h) = fake("401 Unauthorized", "{}".to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.context_window("tiny").unwrap_err(), NetError::Auth);
        h.join().unwrap();
        assert!(c.context_window("bad model\n").is_err());
    }

    #[test]
    fn nexus_fit_only_for_local_nexus_hx13() {
        // gw() URLs are loopback http, so the fake is asked; check encoding and parsing.
        let body = r#"{"model":"a","basis":"file-size","fit":{"verdict":"fits","ram_needed_bytes":1,"ram_available_bytes":9,"ctx":4096}}"#;
        let (url, h) = fake("200 OK", body.to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        let f = c.nexus_fit("qwen2.5:0.5b/q4", Some(4096)).unwrap().unwrap();
        let req = h.join().unwrap();
        assert!(req.starts_with("GET /v1/nexus/fit?model=qwen2.5%3A0.5b%2Fq4&ctx=4096 "), "{req}");
        assert_eq!(f.verdict, "fits");
        // A gateway that is not a loopback NEXUS URL is never asked.
        let mut remote = gw(&url);
        remote.url = "https://gw.example.org".into();
        let c = Client::new(&remote, Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.nexus_fit("qwen", None).unwrap(), None);
    }

    /// Real NEXUS Runtime (nexus-engine cfc4d35e+): `P2PIDE_REAL_FIT_URL=http://127.0.0.1:<port>` and
    /// `P2PIDE_REAL_FIT_MODEL=<name from /v1/models>`, runtime started with `NEXUS_FIT_ROUTE=1`. Skipped otherwise.
    #[test]
    fn real_nexus_fit_hx13() {
        let (Ok(url), Ok(model)) = (std::env::var("P2PIDE_REAL_FIT_URL"), std::env::var("P2PIDE_REAL_FIT_MODEL"))
        else {
            return;
        };
        let mut g = gw(&url);
        g.kind = crate::gateways::Kind::Nexus;
        let c = Client::new(&g, None).unwrap();
        let f = c.nexus_fit(&model, Some(4096)).unwrap().expect("fit answer");
        assert!(
            matches!(f.verdict.as_str(), "fits" | "tight" | "wont-fit") && f.ctx == 4096 && f.ram_available_bytes > 0
        );
        println!(
            "PASS real runtime fit: {} needs {} of {} bytes, basis {}",
            f.verdict, f.ram_needed_bytes, f.ram_available_bytes, f.basis
        );
        assert_eq!(c.nexus_fit("not-a-listed-model", None).unwrap(), None);
        println!("PASS unlisted model -> no fit shown (404)");
    }

    #[test]
    fn settings_share_relay_calls_hx16() {
        let code = crate::settings_share::ShareCode::random().unwrap();
        let id = code.lookup_id();
        let (_tok, hash) = crate::settings_share::revoke_token().unwrap();
        let (url, h) = fake("201 Created", String::new());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        c.share_put(&id, b"NXE-test", 1_900_000_000, 1, &hash).unwrap();
        let req = h.join().unwrap();
        assert!(req.starts_with(&format!("PUT /v1/settings-shares/{id}")), "{req}");
        assert!(req.to_ascii_lowercase().contains(&format!("x-share-revoke-hash: {hash}")) && req.contains("NXE-test"));
        let (url, h) = fake("404 Not Found", String::new());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert!(matches!(c.share_put(&id, b"NXE", 1, 1, &hash), Err(NetError::Gateway(m)) if m.contains("off")));
        h.join().unwrap();
        let (url, h) = fake("404 Not Found", String::new());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.share_get(&id).unwrap(), None);
        h.join().unwrap();
        // Bad ids never reach the network.
        assert!(
            c.share_get("../x").is_err()
                && c.share_put("ABC", b"", 0, 0, &hash).is_err()
                && c.share_delete(&id, "zz").is_err()
        );
    }

    /// Real P2P-AI gateway relay (HX-16): run with `P2PIDE_REAL_RELAY=http://127.0.0.1:<port>` against a gateway
    /// started with `GATEWAY_SETTINGS_SHARES=open` (see docs/features/settings-export.md). Skipped otherwise.
    #[test]
    fn real_relay_round_trip_hx16() {
        let Ok(url) = std::env::var("P2PIDE_REAL_RELAY") else { return };
        use crate::settings_share as ss;
        let c = Client::new(&gw(&url), Some("p2p_unused_in_open_mode".into())).unwrap();
        let bundle = br#"{"schema":"p2p-ide-settings/v1","exported_at":0,"gateways":[{"name":"Team","url":"https://gw.example.org","kind":"manual"}]}"#;
        // 1. share with one use, fetch, open, parse; a second fetch finds nothing.
        let code = ss::ShareCode::random().unwrap();
        let (_t, hash) = ss::revoke_token().unwrap();
        let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 + 3600;
        c.share_put(&code.lookup_id(), &ss::seal(bundle, &code).unwrap(), exp, 1, &hash).unwrap();
        let env = c.share_get(&code.lookup_id()).unwrap().expect("share present");
        let b = crate::settings_io::parse(&ss::open(&env, &code).unwrap()).unwrap();
        assert_eq!(b.gateways[0].name, "Team");
        assert_eq!(c.share_get(&code.lookup_id()).unwrap(), None, "use limit");
        println!("PASS real relay: share, fetch, open, parse, use limit");
        // 2. revoke: wrong token refused, right token removes it.
        let code = ss::ShareCode::random().unwrap();
        let (tok, hash) = ss::revoke_token().unwrap();
        c.share_put(&code.lookup_id(), &ss::seal(bundle, &code).unwrap(), exp, 5, &hash).unwrap();
        let (other, _) = ss::revoke_token().unwrap();
        assert!(matches!(c.share_delete(&code.lookup_id(), &other), Err(NetError::Gateway(_))));
        assert!(c.share_delete(&code.lookup_id(), &tok).unwrap());
        assert_eq!(c.share_get(&code.lookup_id()).unwrap(), None);
        println!("PASS real relay: wrong revoke token refused, right one removes");
        // 3. the relay stored ciphertext only: a wrong code cannot open what another code fetched.
        let code = ss::ShareCode::random().unwrap();
        c.share_put(&code.lookup_id(), &ss::seal(bundle, &code).unwrap(), exp, 1, &hash).unwrap();
        let env = c.share_get(&code.lookup_id()).unwrap().unwrap();
        assert!(!env.windows(4).any(|w| w == b"Team"));
        assert_eq!(ss::open(&env, &ss::ShareCode::random().unwrap()), Err(ss::WRONG));
        println!("PASS real relay: stored bytes are ciphertext; wrong code refused");
    }

    #[test]
    fn agent_step_sends_tools_and_returns_calls() {
        let body = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_a\",\"type\":\"function\",\"function\":{\"name\":\"list_dir\",\"arguments\":\"{\\\"path\\\":\\\"\\\"}\"}}]}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n".to_string();
        let (url, h) = fake("200 OK", body);
        let c = Client::new(&gw(&url), Some("p2p_secret_key_1".into())).unwrap();
        let tools = crate::agent::tool_defs();
        let msgs = vec![json!({"role": "user", "content": "list"})];
        let (end, calls) = c.agent_step("tiny", &msgs, &tools, &mut |_| true).unwrap();
        assert_eq!(end.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(
            calls,
            vec![ToolCall { id: "call_a".into(), name: "list_dir".into(), arguments: r#"{"path":""}"#.into() }]
        );
        let req = h.join().unwrap();
        assert!(req.contains("\"tools\":[") && req.contains("\"edit_file\"") && req.contains("\"stream\":true"));
    }

    fn gw(url: &str) -> Gateway {
        Gateway {
            id: "0123456789abcdef".into(),
            name: "dev".into(),
            url: url.into(),
            kind: Kind::Manual,
            ca_pem: None,
            account: None,
        }
    }

    #[test]
    fn streams_a_chat_from_a_fake_gateway_with_the_key_in_the_header() {
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"4\"}}]}\n\ndata: [DONE]\n\n".to_string();
        let (url, h) = fake("200 OK", body);
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        let mut got = String::new();
        let end = c
            .chat_stream("tiny", &msgs(), &mut |t| {
                got.push_str(t);
                true
            })
            .unwrap();
        assert_eq!(got, "4");
        assert_eq!(end.chars, 1);
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /v1/chat/completions HTTP/1.1"));
        assert!(
            req.contains("authorization: Bearer p2p_test_key_123")
                || req.contains("Authorization: Bearer p2p_test_key_123")
        );
        assert!(req.contains("\"stream\":true") && req.contains("\"model\":\"tiny\""));
        // SECURITY: the client's Debug output never shows the key.
        assert!(!format!("{c:?}").contains("p2p_test_key_123"));
    }

    #[test]
    fn routing_headers_are_sent_only_when_chosen() {
        // Default: no routing header at all (I8a is opt-in).
        let body = "data: [DONE]\n\n".to_string();
        let (url, h) = fake("200 OK", body.clone());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap();
        let req = h.join().unwrap().to_ascii_lowercase();
        assert!(!req.contains("x-p2p-engine-policy") && !req.contains("x-p2p-route"));
        // Chosen: both headers, exactly as stored.
        let (url, h) = fake("200 OK", body);
        let prefs = crate::routing::check_prefs(Some("nexus"), Some("custom:edge/ollama,*/nexus")).unwrap();
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap().with_routing(prefs);
        c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap();
        let req = h.join().unwrap().to_ascii_lowercase();
        assert!(req.contains("x-p2p-engine-policy: nexus\r\n"), "{req}");
        assert!(req.contains("x-p2p-route: custom:edge/ollama,*/nexus\r\n"), "{req}");
    }

    #[test]
    fn project_license_header_is_sent_only_when_valid_spdx_chosen() {
        let body = "data: [DONE]\n\n".to_string();
        let (url, h) = fake("200 OK", body.clone());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into()))
            .unwrap()
            .with_project_license(Some("MIT\r\nX-Evil: 1"));
        c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap();
        let req = h.join().unwrap().to_ascii_lowercase();
        assert!(!req.contains("x-p2p-project-license"), "{req}");

        let (url, h) = fake("200 OK", body);
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap().with_project_license(Some("mit"));
        c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap();
        let req = h.join().unwrap();
        assert!(
            req.contains("x-p2p-project-license: MIT\r\n") || req.contains("X-P2P-Project-License: MIT\r\n"),
            "{req}"
        );
    }

    #[test]
    fn a_routing_refusal_becomes_a_fixed_message_and_other_400s_do_not_echo() {
        let refusal =
            r#"{"error":{"message":"X-P2P-Route custom step names an unknown tier","code":"invalid_request"}}"#;
        let (url, h) = fake("400 Bad Request", refusal.to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        let err = c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap_err();
        h.join().unwrap();
        assert_eq!(err, NetError::Gateway("the gateway refused the route: it has no tier with that name"));
        let (url, h) = fake("400 Bad Request", r#"{"error":"<b>hi</b>"}"#.to_string());
        let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap_err(), NetError::Status(400));
        h.join().unwrap();
    }

    #[test]
    fn status_codes_map_to_fixed_errors_and_redirects_are_not_followed() {
        for (status, want) in [
            ("401 Unauthorized", NetError::Auth),
            ("404 Not Found", NetError::NotOffered),
            ("429 Too Many Requests", NetError::RateLimited),
            ("500 Internal Server Error", NetError::Status(500)),
            ("302 Found", NetError::Status(302)),
        ] {
            let (url, h) = fake(status, String::new());
            let c = Client::new(&gw(&url), Some("p2p_test_key_123".into())).unwrap();
            assert_eq!(c.models().unwrap_err(), want, "{status}");
            h.join().unwrap();
        }
    }

    /// Regression (2026-12-26): Stop did nothing until the next piece of text arrived, up to the 10 minute limit.
    #[test]
    fn stop_ends_a_turn_while_the_gateway_is_silent() {
        for head in ["", "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n"] {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", l.local_addr().unwrap());
            let (done, wait) = std::sync::mpsc::channel::<()>();
            let h = thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                s.write_all(head.as_bytes()).unwrap();
                let _ = wait.recv(); // silent until the test ends
            });
            let stop = Arc::new(AtomicBool::new(false));
            let c = Client::new(&gw(&url), None).unwrap().with_stop(stop.clone());
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::SeqCst);
            });
            let t = std::time::Instant::now();
            let mut got = String::new();
            let r = c.chat_stream("tiny", &msgs(), &mut |t| {
                got.push_str(t);
                true
            });
            assert_eq!(r.unwrap_err(), NetError::Stopped);
            assert!(t.elapsed() < Duration::from_secs(5));
            assert_eq!(got, if head.is_empty() { "" } else { "a" });
            done.send(()).unwrap();
            h.join().unwrap();
        }
    }

    #[test]
    fn a_stoppable_turn_gives_the_same_answers_and_errors() {
        let stop = || Arc::new(AtomicBool::new(false));
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"4\"}}]}\n\ndata: [DONE]\n\n".to_string();
        let (url, h) = fake("200 OK", body);
        let c = Client::new(&gw(&url), None).unwrap().with_stop(stop());
        assert_eq!(c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap().chars, 1);
        assert!(!h.join().unwrap().to_lowercase().contains("authorization"), "no key, no header");
        let (url, h) = fake("401 Unauthorized", String::new());
        let c = Client::new(&gw(&url), None).unwrap().with_stop(stop());
        assert_eq!(c.chat_stream("tiny", &msgs(), &mut |_| true).unwrap_err(), NetError::Auth);
        h.join().unwrap();
    }

    #[test]
    fn no_key_and_unreachable_gateways_fail_cleanly() {
        assert_eq!(Client::new(&gw("https://gw.example.org"), None).unwrap_err(), NetError::NoKey);
        assert!(Client::new(&gw("http://127.0.0.1:9"), None).is_ok(), "a gateway on this computer needs no key");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let c = Client::new(&gw(&format!("http://127.0.0.1:{port}")), Some("p2p_test_key_123".into())).unwrap();
        assert_eq!(c.models().unwrap_err(), NetError::Connect);
        assert!(!NetError::Connect.message().contains("127.0.0.1"));
    }

    #[test]
    fn a_pinned_ca_without_a_certificate_is_refused() {
        // The saved list only holds checked PEM (gateways::check_ca); this guards the client on its own too.
        let mut g = gw("https://gw.example.org");
        g.ca_pem = Some("not a pem file".into());
        assert_eq!(Client::new(&g, Some("p2p_test_key_123".into())).unwrap_err(), NetError::Tls);
    }

    #[test]
    fn nexus_client_allows_keyless_loopback_and_omits_authorization() {
        let mut bad = gw("https://gw.example.org");
        bad.kind = crate::gateways::Kind::Nexus;
        assert!(Client::new(&bad, None).is_err());

        let (base, handle) = fake("200 OK", r#"{"data":[{"id":"qwen3:8b"}]}"#.into());
        let mut nxgw = gw(&base);
        nxgw.kind = crate::gateways::Kind::Nexus;
        let client = Client::new(&nxgw, None).unwrap();
        let (models, _) = client.models().unwrap();
        assert_eq!(models, vec!["qwen3:8b"]);
        let raw = handle.join().unwrap();
        let headers_lower = raw.to_ascii_lowercase();
        assert!(!headers_lower.contains("authorization:"), "unexpected auth header in {raw}");
    }
}
