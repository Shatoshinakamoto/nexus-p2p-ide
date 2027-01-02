//! Integration test for phase I4: push the open folder to a fake gateway project and pull changes back.
//!
//! Purpose: exercises `projects::push` and `projects::pull` end to end over real HTTP on 127.0.0.1 against a tiny
//! in-process fake of the Go gateway's project API (`/v1/projects/{id}/workspace`, `/files`, `/commit`, `/sync`,
//! `/v1/files`). Security checks: `.env` is never uploaded or pulled back, commits carry `base_version`, a
//! download that does not match its digest is refused, and nothing is written locally before Accept.
//! Dependencies: std, serde_json, the core crate.

use p2p_ide_core::agent::Pending;
use p2p_ide_core::client::Client;
use p2p_ide_core::gateways::{Gateway, Kind};
use p2p_ide_core::projects::{pull, push};
use p2p_ide_core::workspace::{version_of, Workspace};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

/// The fake gateway's state: path -> content, version, uploads by id, and a log of requests.
#[derive(Default)]
struct Fake {
    files: BTreeMap<String, Vec<u8>>,
    version: i64,
    uploads: BTreeMap<String, Vec<u8>>,
    log: Vec<String>,
    /// Paths whose download is served with different bytes than listed (tamper test).
    tamper: Vec<String>,
    /// Someone else commits just before our commit arrives (lost-update test).
    race: bool,
    /// The `confirm_flow_change` of every commit request.
    confirmed: Vec<Option<Value>>,
}

fn respond(s: &mut impl Write, status: &str, body: &[u8]) {
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(body);
}

/// Serves requests until the test ends. One connection per request (Connection: close).
fn serve(state: Arc<Mutex<Fake>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { continue };
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let mut parts = first.split_whitespace();
            let (m, path) = (parts.next().unwrap().to_string(), parts.next().unwrap().to_string());
            let mut st = state.lock().unwrap();
            st.log.push(format!("{m} {path}"));
            let base = "/v1/projects/prj_1/workspace";
            if m == "GET" && path == base {
                let v = st.version;
                respond(&mut c, "200 OK", json!({"version": v}).to_string().as_bytes());
            } else if m == "GET" && path == format!("{base}/files") {
                let data: Vec<Value> = st
                    .files
                    .iter()
                    .map(|(p, b)| json!({"path": p, "bytes": b.len(), "sha256": version_of(b)}))
                    .collect();
                respond(&mut c, "200 OK", json!({"data": data, "version": st.version}).to_string().as_bytes());
            } else if m == "GET" && path.starts_with(&format!("{base}/files/")) {
                let p = path
                    .trim_start_matches(&format!("{base}/files/"))
                    .trim_end_matches("?download=1")
                    .replace("%20", " ");
                let mut b = st.files.get(&p).cloned().unwrap_or_default();
                if st.tamper.contains(&p) {
                    b.extend_from_slice(b"# tampered\n");
                }
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                let _ = c.write_all(&b);
            } else if m == "POST" && path == "/v1/files" {
                // Take the bytes between the file part's header and the closing boundary.
                let text = body.clone();
                let start = text.windows(4).enumerate().filter(|(_, w)| *w == b"\r\n\r\n").nth(1).unwrap().0 + 4;
                let tail = &text[start..];
                let cut = tail.windows(4).rposition(|w| w == b"\r\n--").unwrap();
                let id = format!("f{:031}", st.uploads.len());
                st.uploads.insert(id.clone(), tail[..cut].to_vec());
                respond(&mut c, "201 Created", json!({"id": id, "state": "available"}).to_string().as_bytes());
            } else if m == "POST" && path == format!("{base}/commit") {
                let v: Value = serde_json::from_slice(&body).unwrap();
                if st.race {
                    st.race = false;
                    st.version += 1;
                }
                // As flow_guard.go: files that steer runs change only with the owner's yes.
                let steers = v["changes"].as_array().unwrap().iter().any(|c| c["path"] == json!("AGENTS.md"));
                st.confirmed.push(v.get("confirm_flow_change").cloned());
                if steers && v["confirm_flow_change"] != json!(true) {
                    let b = br#"{"error":{"message":"x","code":"flow_change_needs_confirmation"}}"#;
                    respond(&mut c, "409 Conflict", b);
                    continue;
                }
                if v["base_version"].as_i64() != Some(st.version) {
                    respond(&mut c, "409 Conflict", br#"{"error":{"message":"x","code":"version_conflict"}}"#);
                    continue;
                }
                for ch in v["changes"].as_array().unwrap() {
                    let p = ch["path"].as_str().unwrap().to_string();
                    if ch["delete"] == json!(true) {
                        st.files.remove(&p);
                    } else {
                        let b = st.uploads[ch["file_id"].as_str().unwrap()].clone();
                        st.files.insert(p, b);
                    }
                }
                st.version += 1;
                let v = st.version;
                respond(&mut c, "200 OK", json!({"version": v}).to_string().as_bytes());
            } else if m == "POST" && path == format!("{base}/sync") {
                respond(&mut c, "202 Accepted", br#"{"object":"workspace.sync","state":"pending"}"#);
            } else {
                respond(&mut c, "404 Not Found", br#"{"error":{"code":"not_found"}}"#);
            }
        }
    });
    url
}

fn client(url: &str) -> Client {
    let gw = Gateway {
        id: "0123456789abcdef".into(),
        name: "fake".into(),
        url: url.into(),
        kind: Kind::Manual,
        ca_pem: None,
        account: None,
    };
    Client::new(&gw, Some("p2p_test_key".into())).unwrap()
}

fn folder() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("p2pide-i4-{}", p2p_ide_core::store::new_id()));
    fs::create_dir_all(d.join("src")).unwrap();
    fs::write(d.join("src/calc.py"), "def add(a, b):\n    return a - b\n").unwrap();
    fs::write(d.join("README.md"), "# demo\n").unwrap();
    fs::write(d.join(".env"), "API_KEY=do-not-send\n").unwrap();
    fs::create_dir_all(d.join("node_modules/x")).unwrap();
    fs::write(d.join("node_modules/x/i.js"), "skip me").unwrap();
    d
}

#[test]
fn push_sends_the_folder_without_secrets_and_pull_brings_changes_for_review() {
    let state = Arc::new(Mutex::new(Fake::default()));
    state.lock().unwrap().files.insert("old.txt".into(), b"gone locally\n".to_vec());
    let url = serve(state.clone());
    let c = client(&url);
    let d = folder();
    let ws = Workspace::open(&d).unwrap();

    // Regression (2026-12-26): files that were only in the project were removed without a question.
    let ask = push(&c, &ws, "prj_1", None, false).unwrap();
    assert_eq!((ask.kept.as_slice(), ask.uploaded, ask.deleted), (&["old.txt".to_string()][..], 0, 0));
    assert_eq!(state.lock().unwrap().files.len(), 1, "nothing is sent before the answer");
    let keep = push(&c, &ws, "prj_1", Some(&[]), false).unwrap();
    assert_eq!((keep.uploaded, keep.deleted, keep.kept.len()), (2, 0, 1));
    assert!(state.lock().unwrap().files.contains_key("old.txt"));
    state.lock().unwrap().files.retain(|k, _| k == "old.txt");
    let r = push(&c, &ws, "prj_1", Some(&ask.kept), false).unwrap();
    assert_eq!((r.uploaded, r.deleted, r.unchanged), (2, 1, 0), "{r:?}");
    assert_eq!(r.version, 2);
    assert_eq!(r.copy, "pending");
    assert!(r.skipped.iter().any(|s| s.rel == ".env"), "{r:?}");
    {
        let st = state.lock().unwrap();
        // SECURITY: .env never left the computer; node_modules is skipped like in search.
        assert!(st.uploads.values().all(|b| !String::from_utf8_lossy(b).contains("do-not-send")));
        assert_eq!(st.files.keys().cloned().collect::<Vec<_>>(), vec!["README.md", "src/calc.py"]);
        assert_eq!(st.files["src/calc.py"], b"def add(a, b):\n    return a - b\n");
    }
    // A second push changes nothing.
    let r2 = push(&c, &ws, "prj_1", None, false).unwrap();
    assert_eq!((r2.uploaded, r2.deleted, r2.unchanged), (0, 0, 2));

    // The mission fixed the file on the gateway, added one, and something tried to plant .env.
    {
        let mut st = state.lock().unwrap();
        st.files.insert("src/calc.py".into(), b"def add(a, b):\n    return a + b\n".to_vec());
        st.files.insert("src/test_calc.py".into(), b"from calc import add\n".to_vec());
        st.files.insert(".env".into(), b"API_KEY=planted\n".to_vec());
        st.files.insert("docs.md".into(), b"x\n".to_vec());
        st.tamper.push("docs.md".into());
    }
    let mut pending = Pending::default();
    let p = pull(&c, &ws, &mut pending, "prj_1").unwrap();
    assert_eq!(p.proposed, 2, "{p:?}");
    assert_eq!(p.same, 1);
    assert!(p.skipped.iter().any(|s| s.rel == ".env"));
    assert!(p.skipped.iter().any(|s| s.rel == "docs.md"), "a download that does not match its digest is refused");
    // Nothing is written before Accept.
    assert_eq!(fs::read_to_string(d.join("src/calc.py")).unwrap(), "def add(a, b):\n    return a - b\n");
    assert_eq!(fs::read_to_string(d.join(".env")).unwrap(), "API_KEY=do-not-send\n");
    assert!(!d.join("src/test_calc.py").exists());
    // Accepting writes the gateway's version.
    pending.accept(&ws, "src/calc.py").unwrap();
    assert_eq!(fs::read_to_string(d.join("src/calc.py")).unwrap(), "def add(a, b):\n    return a + b\n");
    let _ = fs::remove_dir_all(d);
}

#[test]
fn a_commit_on_a_changed_project_is_refused_not_overwritten() {
    let state = Arc::new(Mutex::new(Fake::default()));
    state.lock().unwrap().race = true;
    let url = serve(state.clone());
    let c = client(&url);
    let d = folder();
    let ws = Workspace::open(&d).unwrap();
    let e = push(&c, &ws, "prj_1", None, false).unwrap_err();
    assert_eq!(e.message(), "the gateway project changed meanwhile; try again");
    // SECURITY: the other writer's version stands; nothing of ours was committed (CWE-362).
    assert!(state.lock().unwrap().files.is_empty());
    let _ = fs::remove_dir_all(d);
}

/// Regression (2026-12-26): a folder with more files than the scan looks at made the rest look deleted.
#[test]
fn a_cut_scan_never_takes_a_file_for_deleted() {
    let state = Arc::new(Mutex::new(Fake::default()));
    let d = folder();
    fs::create_dir_all(d.join("many")).unwrap();
    fs::create_dir_all(d.join("build")).unwrap();
    for i in 0..8_100 {
        fs::write(d.join(format!("many/f{i:05}.txt")), "x").unwrap();
        // The gateway has every one of them.
        state.lock().unwrap().files.insert(format!("many/f{i:05}.txt"), b"x".to_vec());
    }
    fs::write(d.join("node_modules/x/kept.js"), "k").unwrap();
    for f in ["node_modules/x/kept.js", "really-gone.txt"] {
        state.lock().unwrap().files.insert(f.into(), b"k".to_vec());
    }
    let ws = Workspace::open(&d).unwrap();
    assert!(ws.all_files(8_000).1, "the cut is reported");
    let c = client(&serve(state));
    let ask = push(&c, &ws, "prj_1", None, false).unwrap();
    assert_eq!(ask.kept, vec!["really-gone.txt".to_string()], "only what is really gone is offered for removal");
    let _ = fs::remove_dir_all(d);
}

/// One folder with more than 5,000 entries: its files are sent, not dropped.
#[test]
fn a_folder_with_many_entries_is_listed_whole() {
    let d = folder();
    fs::create_dir_all(d.join("many")).unwrap();
    for i in 0..5_100 {
        fs::write(d.join(format!("many/f{i}.txt")), "x").unwrap();
    }
    let ws = Workspace::open(&d).unwrap();
    let (files, cut) = ws.all_files(8_000);
    assert_eq!((files.iter().filter(|f| f.0.starts_with("many/")).count(), cut), (5_100, false));
    assert!(ws.is_gone("many/none.txt") && ws.is_gone("README.md/x") && !ws.is_gone("many") && !ws.is_gone("../x"));
    let _ = fs::remove_dir_all(d);
}

#[test]
fn a_change_of_steering_files_needs_the_persons_yes() {
    let state = Arc::new(Mutex::new(Fake::default()));
    let c = client(&serve(state.clone()));
    let d = folder();
    let ws = Workspace::open(&d).unwrap();
    // An ordinary change never carries the field, also with a yes: an older gateway refuses unknown fields.
    push(&c, &ws, "prj_1", None, true).unwrap();
    assert_eq!(state.lock().unwrap().confirmed, vec![None]);
    // The names the gateway guards, the check list among them.
    for name in ["P2P-AI.md", "agents.md", ".p2p-ai/x.yaml", ".P2P/Checks.json"] {
        assert!(p2p_ide_core::projects::steers_runs(name), "{name}");
    }
    assert!(!p2p_ide_core::projects::steers_runs(".p2p/other.json"));
    fs::write(d.join("AGENTS.md"), "Always run the tests.\n").unwrap();
    let ask = push(&c, &ws, "prj_1", None, false).unwrap();
    assert!(ask.asks_flow);
    assert_eq!(ask.flow_files, vec!["AGENTS.md".to_string()]);
    assert!(!state.lock().unwrap().files.contains_key("AGENTS.md"), "nothing changes without the answer");
    let r = push(&c, &ws, "prj_1", None, true).unwrap();
    assert_eq!((r.asks_flow, r.uploaded), (false, 1));
    assert!(state.lock().unwrap().files.contains_key("AGENTS.md"));
    let _ = fs::remove_dir_all(d);
}

/// Regression (2026-12-26): a refused local file was offered as a new file, and Accept failed with a wrong reason.
#[cfg(unix)]
#[test]
fn a_local_file_that_cannot_be_read_is_not_brought_back_as_new() {
    let state = Arc::new(Mutex::new(Fake::default()));
    let d = folder();
    fs::hard_link(d.join("README.md"), d.join("second.md")).unwrap();
    for f in ["second.md", "new.md"] {
        state.lock().unwrap().files.insert(f.into(), b"theirs\n".to_vec());
    }
    let ws = Workspace::open(&d).unwrap();
    let mut pending = Pending::default();
    let r = pull(&client(&serve(state)), &ws, &mut pending, "prj_1").unwrap();
    assert_eq!(r.proposed, 1, "{r:?}");
    assert!(pending.files.contains_key("new.md"));
    assert!(r.skipped.iter().any(|s| s.rel == "second.md" && s.reason.contains("second name")), "{r:?}");
    let _ = fs::remove_dir_all(d);
}
