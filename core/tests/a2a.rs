//! File: core/tests/a2a.rs
//!
//! Purpose: checks of the A2A 1.0 dispatch module (plan A2A-3) against a small A2A agent served on 127.0.0.1 by
//! this test, plus a card signed by the real NEXUS P2P gateway (Go) to prove the Go signer and this Rust verifier
//! agree on the RFC 8785 form and the JWS layout.
//! Security checks covered: CWE-345/CWE-347 (pinned card signature, wrong key refused), CWE-918 (JSON-RPC only on
//! the card host), CWE-319 (plain http only to this computer), CWE-598 (no credentials in addresses), CWE-522
//! (token from NEXUS_A2A_TOKEN_* only), NIST SC-7 (Offline Mode fail closed), CWE-150 (remote control characters
//! removed), CWE-20 (any bad allow-list entry refuses the file), CWE-294/CWE-613 (hub directories: pinned key,
//! expiry, at most two hours valid, every entry re-checked).
//! Dependencies: ed25519-dalek (test signer, already a crate dependency), std::net (the mock agent); loopback only.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use p2p_ide_core::a2a::{
    canonical_json, check_url, decision_params, directory_url, item_task, load_agents, now_unix, parse_key,
    save_agents, send_params, task_view, verify_card, verify_directory, Agent, Net,
};
use serde_json::{json, Value};

/// Signs `card` like the Go gateway (JWS EdDSA, detached RFC 8785 payload).
fn sign(card: &Value, sk: &SigningKey) -> Value {
    let hdr = URL_SAFE_NO_PAD.encode(canonical_json(&json!({"alg": "EdDSA", "typ": "JOSE", "kid": "k1"})).unwrap());
    let payload = URL_SAFE_NO_PAD.encode(canonical_json(card).unwrap());
    let sig = sk.sign(format!("{hdr}.{payload}").as_bytes());
    let mut c = card.clone();
    c["signatures"] = json!([{"protected": hdr, "signature": URL_SAFE_NO_PAD.encode(sig.to_bytes())}]);
    c
}

/// What the mock agent saw.
#[derive(Default)]
struct Seen {
    auth: Vec<String>,
    versions: Vec<String>,
    methods: Vec<String>,
    decisions: Vec<Value>,
}

/// Starts the mock agent; returns its base URL. `offline` is what /v1/nexus/offline reports; `rpc_host` is the
/// host the card names for JSON-RPC.
fn start(sk: SigningKey, offline: bool, rpc_host: Option<&str>, seen: Arc<Mutex<Seen>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let rpc = format!("{}/a2a/v1", rpc_host.map(str::to_string).unwrap_or_else(|| base.clone()));
    let card = sign(
        &json!({"name": "Mock agent", "description": "test", "version": "1.0.0",
            "supportedInterfaces": [{"url": rpc, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "capabilities": {"streaming": false}, "skills": [{"id": "s", "name": "s", "description": "d"}]}),
        &sk,
    );
    // A signed hub directory (A2A-4a) that lists this agent itself as member "self-1", plus a bad entry when the
    // card's JSON-RPC host is foreign (never reached in that case).
    let now = now_unix();
    let directory = sign(
        &json!({"version": 1, "issuedAt": now, "expiresAt": now + 600, "agents": [
            {"id": "self-1", "name": "Self\u{1b}[2J member", "cardUrl": format!("{base}/.well-known/agent-card.json"),
             "key": sk.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()}]}),
        &sk,
    );
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = vec![];
            let mut tmp = [0u8; 8192];
            let (head, body) = loop {
                let n = s.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break (String::new(), vec![]);
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..p]).to_string();
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    while buf.len() < p + 4 + len {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    break (head, buf[p + 4..].to_vec());
                }
            };
            let line = head.lines().next().unwrap_or("").to_string();
            let hdr = |name: &str| {
                head.lines().find_map(|l| {
                    l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string())
                })
            };
            let reply: Value = if line.starts_with("GET /v1/nexus/offline") {
                json!({"offline_mode": offline})
            } else if line.starts_with("GET /.well-known/agent-card.json") {
                card.clone()
            } else if line.starts_with("GET /a2a/directory") {
                directory.clone()
            } else if line.starts_with("POST /a2a/v1") {
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let mut sn = seen.lock().unwrap();
                sn.auth.push(hdr("authorization").unwrap_or_default());
                sn.versions.push(hdr("a2a-version").unwrap_or_default());
                let m = req["method"].as_str().unwrap_or("").to_string();
                sn.methods.push(m.clone());
                let msg = &req["params"]["message"];
                if m == "SendMessage" && msg.get("taskId").is_some() {
                    sn.decisions.push(msg["parts"][0]["data"].clone());
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {"task": {"id": "run_1", "contextId": "run_1",
                        "status": {"state": "TASK_STATE_COMPLETED"},
                        "artifacts": [{"artifactId": "result", "parts": [{"text": "written\u{1b}[2J ok"}]}]}}})
                } else if m == "SendMessage" {
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {"task": {"id": "run_1", "contextId": "run_1",
                        "status": {"state": "TASK_STATE_INPUT_REQUIRED", "message": {"role": "ROLE_AGENT", "parts": [
                            {"text": "approve the write\u{202e}"},
                            {"data": {"approvalId": "ap_1", "tool": "write_file", "access": "write",
                                "arguments": {"path": "a.txt"}, "argumentsSha256": "ab".repeat(32),
                                "expiresAt": "2026-12-21T05:00:00.000Z"}}]}}}}})
                } else {
                    json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32001, "message": "Task not found"}})
                }
            } else {
                json!({"error": "not found"})
            };
            let b = serde_json::to_vec(&reply).unwrap();
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            );
            let _ = s.write_all(&b);
        }
    });
    base
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn agent(base: &str, sk: &SigningKey, token_env: Option<&str>) -> Agent {
    Agent {
        name: "mock".into(),
        card_url: format!("{base}/.well-known/agent-card.json"),
        key: sk.verifying_key().to_bytes(),
        token_env: token_env.map(str::to_string),
    }
}

/// A card signed by the Go gateway (seed bytes 1..=32) verifies here, and a changed byte breaks it.
#[test]
fn go_signed_card_verifies() {
    let raw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/a2a_go_card.json")).unwrap();
    let k = parse_key("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664").unwrap();
    let card = verify_card(&raw, &k).expect("Go-signed card must verify");
    assert_eq!(card["supportedInterfaces"][0]["protocolBinding"], "JSONRPC");
    let mut v: Value = serde_json::from_slice(&raw).unwrap();
    v["description"] = json!("changed");
    assert!(verify_card(&serde_json::to_vec(&v).unwrap(), &k).is_err());
    assert!(verify_card(&raw, &[7u8; 32]).is_err());
}

/// Address rules: https anywhere, http only to this computer, no user info, no fragment.
#[test]
fn address_rules() {
    assert!(check_url("https://agent.example.test/.well-known/agent-card.json").is_ok());
    assert!(check_url("http://127.0.0.1:8080/x").is_ok());
    assert!(check_url("http://[::1]:8080/x").is_ok());
    assert!(check_url("http://agent.example.test/x").is_err());
    assert!(check_url("https://user:pw@agent.example.test/x").is_err());
    assert!(check_url("https://agent.example.test/x#frag").is_err());
    assert!(check_url("ftp://agent.example.test/x").is_err());
    assert!(check_url("https://agent.example.test/x\n").is_ok()); // trimmed
    assert!(check_url("https://agent.example.test/a b").is_err());
    let a = check_url("https://Agent.Example.test/x").unwrap();
    assert_eq!(a.host_str(), Some("agent.example.test"));
    assert_eq!(a.port_or_known_default(), Some(443));
}

/// Allow-list round trip; any bad entry refuses the whole file.
#[test]
fn allow_list_round_trip_and_fail_closed() {
    let dir = std::env::temp_dir().join(format!("p2pide-a2a-{}-{}", std::process::id(), line!()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(load_agents(&dir).unwrap().is_empty());
    let a = agent("https://agent.example.test", &key(3), Some("NEXUS_A2A_TOKEN_MOCK"));
    save_agents(&dir, std::slice::from_ref(&a)).unwrap();
    assert_eq!(load_agents(&dir).unwrap(), vec![a]);
    let path = dir.join("a2a").join("agents.json");
    for bad in [
        json!({"version": 1, "agents": [{"name": "Bad Name", "card_url": "https://x.test/c", "key": "00".repeat(32)}]}),
        json!({"version": 1, "agents": [{"name": "a", "card_url": "http://x.test/c", "key": "00".repeat(32)}]}),
        json!({"version": 1, "agents": [{"name": "a", "card_url": "https://x.test/c", "key": "00".repeat(32), "token_env": "AWS_SECRET"}]}),
        json!({"version": 2, "agents": []}),
    ] {
        std::fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(load_agents(&dir).is_err(), "{bad}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Request shapes: empty and oversized tasks refused, decisions need safe ids.
#[test]
fn request_shapes() {
    assert_eq!(item_task("Fix login", ""), "Fix login");
    assert_eq!(item_task("Fix login", "steps"), "Fix login\n\nsteps");
    assert!(send_params("  ", None, None, &[], false, "m1").is_err());
    assert!(send_params(&"x".repeat(70_000), None, None, &[], false, "m1").is_err());
    let p = send_params("do it", Some("proj_1"), None, &[], false, "m1").unwrap();
    assert_eq!(p["message"]["parts"][0]["text"], "do it");
    assert!(decision_params("run_1", "ap_1", &"ab".repeat(32), true, "m2").is_ok());
    assert!(decision_params("run_1", "ap 1", &"ab".repeat(32), true, "m2").is_err());
}

/// Env vars are process-wide, so the network scenarios run in one test, in order.
#[test]
fn dispatch_end_to_end_and_fail_closed() {
    let sk = key(9);
    let seen = Arc::new(Mutex::new(Seen::default()));
    let base = start(sk.clone(), false, None, seen.clone());
    let net = Net::new();

    // Offline Mode off on this runtime; on on another; a non-loopback runtime is refused.
    net.require_online(&base).expect("runtime says online");
    let off = start(key(9), true, None, Arc::new(Mutex::new(Seen::default())));
    assert!(net.require_online(&off).is_err());
    assert!(net.require_online("https://runtime.example.test").is_err());
    assert!(net.require_online("http://127.0.0.1:1").is_err());

    // Wrong pinned key: the card is refused before any JSON-RPC call.
    assert!(net.card(&agent(&base, &key(10), None)).is_err());

    // Token variable not set: refused before sending.
    std::env::remove_var("NEXUS_A2A_TOKEN_MOCKIDE");
    let with_tok = agent(&base, &sk, Some("NEXUS_A2A_TOKEN_MOCKIDE"));
    assert!(net.call(&with_tok, "SendMessage", json!({})).is_err());
    std::env::set_var("NEXUS_A2A_TOKEN_MOCKIDE", "t0k3n-for-test");

    // SendMessage -> input required with a write question.
    let params = send_params("write a.txt", None, None, &[], false, "m1").unwrap();
    let task = net.call(&with_tok, "SendMessage", params).unwrap();
    let view = task_view(&task);
    assert_eq!(view["id"], "run_1");
    assert_eq!(view["state"], "TASK_STATE_INPUT_REQUIRED");
    assert_eq!(view["question"]["approval_id"], "ap_1");
    assert_eq!(view["untrusted"], true);
    assert!(!view["text"].as_str().unwrap().contains('\u{202e}'), "bidi mark must be removed");
    assert!(!view["text"].as_str().unwrap().contains("nexus a2a approve"), "no terminal hint in the IDE view");

    // The approval answer goes back on the same task.
    let d = decision_params("run_1", "ap_1", &"ab".repeat(32), true, "m2").unwrap();
    let done = net.call(&with_tok, "SendMessage", d).unwrap();
    let view = task_view(&done);
    assert_eq!(view["state"], "TASK_STATE_COMPLETED");
    assert!(!view["text"].as_str().unwrap().contains('\u{1b}'), "escape must be removed");

    // A JSON-RPC error comes back as an error.
    assert!(net.call(&with_tok, "GetTask", json!({"id": "nope"})).is_err());

    {
        let sn = seen.lock().unwrap();
        assert!(sn.auth.iter().all(|a| a == "Bearer t0k3n-for-test"));
        assert!(sn.versions.iter().all(|v| v == "1.0"));
        assert_eq!(sn.methods, vec!["SendMessage", "SendMessage", "GetTask"]);
        assert_eq!(sn.decisions[0]["decision"], "approve");
        assert_eq!(sn.decisions[0]["approvalId"], "ap_1");
    }

    // A card that points JSON-RPC at another host is refused, so the token never leaves for it.
    let foreign_seen = Arc::new(Mutex::new(Seen::default()));
    let foreign = start(key(11), false, Some("https://elsewhere.example.test"), foreign_seen.clone());
    assert!(net.call(&agent(&foreign, &key(11), Some("NEXUS_A2A_TOKEN_MOCKIDE")), "GetTask", json!({})).is_err());
    assert!(foreign_seen.lock().unwrap().methods.is_empty());
    std::env::remove_var("NEXUS_A2A_TOKEN_MOCKIDE");
}

/// A2A-4a in the IDE: a hub's signed directory is fetched from the card's host, verified with the hub's key and the
/// clock, and each bad form is refused.
#[test]
fn hub_directory_is_verified_before_adoption() {
    let sk = key(21);
    let base = start(sk.clone(), false, None, Arc::new(Mutex::new(Seen::default())));
    let net = Net::new();
    let hub = agent(&base, &sk, None);

    // The directory address is derived from the verified card, on its own host.
    let (card, cu) = net.card(&hub).unwrap();
    assert_eq!(
        directory_url(&card, &cu).unwrap().as_str(),
        format!("http://127.0.0.1:{}/a2a/directory", cu.port_or_known_default().unwrap())
    );

    // The live directory verifies; its names are cleaned and its member card verifies with the listed key.
    let list = net.directory(&hub).expect("signed directory verifies");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "self-1");
    assert!(!list[0].name.contains('\u{1b}'), "escape removed from the member name");
    let member = Agent { name: "member".into(), card_url: list[0].card_url.clone(), key: list[0].key, token_env: None };
    net.card(&member).expect("member card verifies with the listed key");

    // A hub pinned with another key cannot vouch for anyone.
    assert!(net.directory(&agent(&base, &key(22), None)).is_err());

    // Offline checks of the verifier: expired, too long, future-dated, bad id, unknown version, wrong key.
    let k = sk.verifying_key().to_bytes();
    let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
    let entry =
        json!({"id": "a", "name": "A", "cardUrl": "https://a.example.test/.well-known/agent-card.json", "key": hex});
    let doc = |v: i64, issued: i64, expires: i64, e: Value| {
        serde_json::to_vec(&sign(&json!({"version": v, "issuedAt": issued, "expiresAt": expires, "agents": [e]}), &sk))
            .unwrap()
    };
    let t = 1_800_000_000;
    assert_eq!(verify_directory(&doc(1, t, t + 600, entry.clone()), &k, t).unwrap().len(), 1);
    assert!(verify_directory(&doc(1, t, t + 600, entry.clone()), &k, t + 600).is_err(), "expired");
    assert!(verify_directory(&doc(1, t, t + 7201, entry.clone()), &k, t).is_err(), "valid too long");
    assert!(verify_directory(&doc(1, t + 301, t + 900, entry.clone()), &k, t).is_err(), "issued in the future");
    assert!(verify_directory(&doc(2, t, t + 600, entry.clone()), &k, t).is_err(), "unknown version");
    assert!(verify_directory(&doc(1, t, t + 600, entry.clone()), &key(23).verifying_key().to_bytes(), t).is_err());
    let mut bad = entry.clone();
    bad["id"] = json!("<script>");
    assert!(verify_directory(&doc(1, t, t + 600, bad), &k, t).is_err(), "bad id");
    let mut plain = entry.clone();
    plain["cardUrl"] = json!("http://a.example.test/card");
    assert!(verify_directory(&doc(1, t, t + 600, plain), &k, t).is_err(), "plain http off this computer");
    let mut short = entry;
    short["key"] = json!("abcd");
    assert!(verify_directory(&doc(1, t, t + 600, short), &k, t).is_err(), "bad key");
    // Unsigned lists are refused whatever they say.
    assert!(verify_directory(br#"{"version":1,"issuedAt":1,"expiresAt":2,"agents":[]}"#, &k, 1).is_err());
}
