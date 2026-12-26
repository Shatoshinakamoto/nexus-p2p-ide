//! tests/community_publish.rs -- CSH-23: publishing from the workspace through `nexus-share`.
//!
//! Security references: CWE-22, CWE-59, CWE-78, CWE-88, CWE-345, CWE-400, CWE-426, CWE-532; NIST SSDF PW.8, SP 800-53
//! SI-7, SI-10.
//!
//! Purpose: hostile inputs (path escapes, links, option-like names, an endless printer, a program that never ends, a
//! program that makes a different package) and that no secret reaches what the panel gets. Most tests use a small stand-in
//! script; `real_nexus_share_end_to_end` is ignored by default and runs the real program:
//!   `NEXUS_SHARE_BIN=/path/to/nexus-share cargo test --test community_publish -- --ignored`
//! With `HUB_PORT` and `HUB_KEY` also set it lists the packages on a real gateway (`GATEWAY_HUB=on`) on 127.0.0.1 and
//! reads them back through the Browse calls.
//! Key-shaped values are put together at run time, so none is in the repository.
#![cfg(unix)]
use ed25519_dalek::{Signer, SigningKey};
use p2p_ide_core::client::Client;
use p2p_ide_core::community::{
    canonical, cid_of, fetch_manifest, install_into_workspace, search, verify_manifest, Search,
};
use p2p_ide_core::community_publish::*;
use p2p_ide_core::gateways::{Gateway, Kind};
use p2p_ide_core::workspace::Workspace;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Tests that write and start scripts run one at a time: a script still open for writing in a sibling's fork cannot be
/// started ("text file busy").
static ONE: Mutex<()> = Mutex::new(());

struct T {
    root: PathBuf,
    ws: Workspace,
    at: Places,
    _one: MutexGuard<'static, ()>,
}

impl Drop for T {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn setup(tag: &str) -> T {
    let one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("ide-publish-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(root.join("ws/skill/docs")).unwrap();
    let root = fs::canonicalize(root).unwrap();
    fs::write(root.join("ws/skill/SKILL.md"), SKILL).unwrap();
    let ws = Workspace::open(&root.join("ws")).unwrap();
    let at = Places { data: root.join("data"), keys: root.join("keys") };
    T { ws, at, root, _one: one }
}

const SKILL: &str = "---\nname: lint-helper\ndescription: Helps lint.\n---\n# Lint helper\n";

fn form(sources: &[&str]) -> PublishForm {
    PublishForm {
        sources: sources.iter().map(|s| s.to_string()).collect(),
        kind: "skill".into(),
        name: "lint-helper".into(),
        version: "1.0.0".into(),
        title: "Lint helper; $(touch pwned)".into(),
        summary: "Helps lint.".into(),
        licence: "MIT".into(),
        categories: vec!["skills/code-review".into()],
        ..Default::default()
    }
}

fn script(t: &T, body: &str) -> Tool {
    let p = t.root.join("nexus-share");
    fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    Tool { path: check_tool(&p, Some(t.ws.root())).unwrap(), origin: "setting" }
}

const USAGE: &str = "if [ $# = 0 ]; then echo 'nexus-share pack --apply-redaction --keep-staged nexus-share verify' >&2; exit 2; fi\n[ \"$1\" = verify ] && exit 0\n";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A stand-in `nexus-share` whose `pack` copies a package signed here, as if it had cleaned `SKILL.md`.
fn fake_packer(t: &T, clean: &str, removed: u64, change: impl Fn(&mut serde_json::Value)) -> Tool {
    let pkg = t.root.join("prepared");
    let _ = fs::remove_dir_all(&pkg);
    fs::create_dir_all(pkg.join("content")).unwrap();
    fs::write(pkg.join("content/SKILL.md"), clean).unwrap();
    fs::write(pkg.join("content.car"), "car").unwrap();
    let files = if removed > 0 { json!([{"path": "SKILL.md", "removed": removed}]) } else { json!([]) };
    let report = json!({"format": "nexus-share-redaction-v1", "rules": ["nxred1"], "files": files, "removed": removed});
    let report = report.to_string();
    fs::write(pkg.join("redaction-report.json"), &report).unwrap();
    let f = form(&["skill"]);
    let mut m = json!({"format": "nexus-share-v1", "kind": "skill", "name": f.name, "version": f.version, "title": f.title,
        "summary": f.summary, "categories": f.categories, "tags": [], "licence": f.licence,
        "files": [{"path": "SKILL.md", "bytes": clean.len(), "sha256": hex(&Sha256::digest(clean)),
            "cid": "bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye"}],
        "root_cid": "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y",
        "redaction": {"rules": ["nxred1"], "removed": removed, "report_sha256": hex(&Sha256::digest(&report))},
        "labels": {"contains_scripts": false, "mature": false}, "pointer_only": false, "created_at": "2026-12-22T05:00:00Z"});
    change(&mut m);
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let sig = key.sign(canonical(&m).unwrap().as_bytes());
    m["sig"] = json!({"public_key": hex(key.verifying_key().as_bytes()), "signature": hex(&sig.to_bytes())});
    fs::write(pkg.join("manifest.json"), canonical(&m).unwrap()).unwrap();
    let body = format!(
        "{USAGE}for a in \"$@\"; do echo \"$a\"; done > '{log}'\n\
         while [ $# -gt 0 ]; do [ \"$1\" = --out ] && out=\"$2\"; shift; done\n/bin/cp -R '{pkg}' \"$out\"\necho '{{}}'",
        log = t.root.join("args").display(),
        pkg = pkg.display()
    );
    script(t, &body)
}

fn msg<X>(r: Result<X, PublishError>) -> String {
    r.err().expect("must be refused").message()
}

#[test]
fn review_names_places_and_never_the_secret() {
    let t = setup("review");
    let secret = format!("{}{}", "sk-ant-", "abcdefghijklmnopqrstuvwx");
    fs::write(t.root.join("ws/skill/SKILL.md"), format!("{SKILL}Use {secret} here\n")).unwrap();
    fs::write(t.root.join("ws/skill/.env"), format!("API_KEY={secret}\n")).unwrap();
    let tool = fake_packer(&t, &format!("{SKILL}Use [REDACTED_TOKEN] here\n"), 1, |_| {});
    let (r, d) = review(&t.ws, &form(&["skill"]), &tool, &t.at).unwrap();
    assert_eq!((r.removed, r.blocked), (1, false));
    assert_eq!(r.findings.len(), 1);
    let f = &r.findings[0];
    assert_eq!((f.rule, f.path.as_str(), f.line, f.state), ("access token", "SKILL.md", Some(6), "removed"));
    assert_eq!(r.left_out, vec!["skill/.env"]);
    // SECURITY: nothing sent to the panel holds the secret, and the uncleaned copy is gone (CWE-532).
    assert!(!serde_json::to_string(&r).unwrap().contains(&secret));
    let left = std::process::Command::new("/bin/grep").args(["-rl", &secret]).arg(&t.at.data).output().unwrap();
    assert!(left.stdout.is_empty(), "a copy of the secret is left in the data folder");
    // SECURITY: values reach the program as single arguments, never through a shell (CWE-78).
    let args = fs::read_to_string(t.root.join("args")).unwrap();
    assert!(args.lines().any(|l| l == "Lint helper; $(touch pwned)"));
    assert!(args.lines().nth(1).unwrap().starts_with(t.at.data.to_str().unwrap()));

    // Nothing is final before the confirmation; afterwards the same version cannot be replaced.
    assert!(published(&t.at).is_empty());
    let p = confirm(&d, &t.at).unwrap();
    assert!(Path::new(&p.folder).join("content/SKILL.md").is_file());
    assert!(!p.folder.starts_with(t.ws.root().to_str().unwrap()));
    assert_eq!(published(&t.at), vec![p]);
    let (_, d2) = review(&t.ws, &form(&["skill"]), &tool, &t.at).unwrap();
    assert!(msg(confirm(&d2, &t.at)).contains("raise the version"));
    discard(&d2);
    assert_eq!(fs::read_dir(t.at.data.join("community/drafts")).unwrap().count(), 0);
}

#[test]
fn a_secret_the_packer_missed_blocks_the_publish() {
    let t = setup("missed");
    let secret = format!("{}{}", "glpat-", "abcdefghijklmnopqrst");
    let text = format!("{SKILL}Use {secret} here\n");
    fs::write(t.root.join("ws/skill/SKILL.md"), &text).unwrap();
    let tool = fake_packer(&t, &text, 0, |_| {});
    let (r, d) = review(&t.ws, &form(&["skill"]), &tool, &t.at).unwrap();
    assert!(r.blocked && r.findings[0].state == "blocked" && r.findings[0].line == Some(6));
    assert!(!serde_json::to_string(&r).unwrap().contains(&secret));
    assert!(msg(confirm(&d, &t.at)).contains("still in the files"));
}

#[test]
fn sources_must_be_plain_paths_inside_the_folder_without_links() {
    let t = setup("paths");
    let tool = fake_packer(&t, SKILL, 0, |_| {});
    fs::write(t.root.join("outside.md"), "x").unwrap();
    let outside = t.root.join("outside.md");
    for s in ["../outside.md", "/etc/hostname", "", "skill/../..", "skill//SKILL.md", "a\\b", "--key", "none"] {
        assert!(review(&t.ws, &form(&[s]), &tool, &t.at).is_err(), "{s:?} must be refused");
    }
    // A link as the source, on the way to it, and inside the folder.
    symlink(&t.root, t.root.join("ws/up")).unwrap();
    for s in ["up", "up/outside.md"] {
        assert!(msg(review(&t.ws, &form(&[s]), &tool, &t.at)).contains("links"));
    }
    symlink(&outside, t.root.join("ws/skill/docs/x.md")).unwrap();
    assert_eq!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)), "links are not published: skill/docs/x.md");
    fs::remove_file(t.root.join("ws/skill/docs/x.md")).unwrap();
    // A file called like an option (CWE-88), in a folder and named alone.
    fs::write(t.root.join("ws/skill/--key"), "x").unwrap();
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)).contains("rename this first"));
    assert!(msg(review(&t.ws, &form(&["skill/--key"]), &tool, &t.at)).contains("starts with a dash"));
    fs::remove_file(t.root.join("ws/skill/--key")).unwrap();
    assert!(msg(review(&t.ws, &form(&["skill", "skill/SKILL.md"]), &tool, &t.at)).contains("not a mix"));
    assert!(!t.root.join("args").exists(), "the packer never ran for a refused source");
    // The app's own data below the chosen folder: refused, so the output is never inside the source.
    let inside = Places { data: t.root.join("ws/skill/data"), keys: t.at.keys.clone() };
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &inside)).contains("own data"));
    // SECURITY: names that usually hold secrets are left out of a folder and refused when chosen by hand; a second name
    // of a hidden file is refused as well (CWE-200).
    fs::write(t.root.join("ws/.env"), "API=x").unwrap();
    for f in ["id_rsa", "server.pem"] {
        fs::write(t.root.join("ws/skill").join(f), "x").unwrap();
        assert!(msg(review(&t.ws, &form(&[&format!("skill/{f}")]), &tool, &t.at)).contains("often hold secrets"));
    }
    let (r, _) = review(&t.ws, &form(&["skill"]), &tool, &t.at).unwrap();
    assert!(["skill/id_rsa", "skill/server.pem"].iter().all(|f| r.left_out.iter().any(|l| l == f)), "{:?}", r.left_out);
    fs::hard_link(t.root.join("ws/.env"), t.root.join("ws/skill/notes.md")).unwrap();
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)).contains("second name"));
    fs::remove_file(t.root.join("ws/skill/notes.md")).unwrap();
    // A single file works and keeps only its name.
    assert!(review(&t.ws, &form(&["skill/SKILL.md"]), &tool, &t.at).is_ok());
}

#[test]
fn a_program_that_lies_about_the_package_is_refused() {
    let t = setup("lies");
    let tool = fake_packer(&t, SKILL, 0, |m| m["name"] = json!("other"));
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)).contains("different package"));
    let tool = fake_packer(&t, SKILL, 0, |m| m["files"][0]["sha256"] = json!("0".repeat(64)));
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)).contains("does not match the signed manifest"));
    let tool = fake_packer(&t, SKILL, 0, |_| {});
    fs::write(t.root.join("prepared/content/extra.md"), "x").unwrap();
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)).contains("not in the signed manifest"));
    fs::remove_file(t.root.join("prepared/content/extra.md")).unwrap();
    // A changed manifest no longer verifies.
    let mf = t.root.join("prepared/manifest.json");
    fs::write(&mf, fs::read_to_string(&mf).unwrap().replace("Helps lint.", "Helps link.")).unwrap();
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)).contains("signature"));
    // Every refused draft was removed.
    assert_eq!(fs::read_dir(t.at.data.join("community/drafts")).unwrap().count(), 0);
}

#[test]
fn a_draft_changed_after_the_review_is_refused() {
    let t = setup("toctou");
    let tool = fake_packer(&t, SKILL, 0, |_| {});
    let (r, d) = review(&t.ws, &form(&["skill"]), &tool, &t.at).unwrap();
    fs::write(t.at.data.join("community/drafts").join(&r.id).join("pkg/content.car"), "other").unwrap();
    assert!(msg(confirm(&d, &t.at)).contains("changed since the review"));
}

#[test]
fn output_time_and_program_are_bounded() {
    let t = setup("limits");
    let lim = |ms, out| ToolLimits { timeout: Duration::from_millis(ms), max_stdout: out, max_stderr: 1000 };
    let start = Instant::now();
    let tool = script(&t, "while :; do echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; done");
    assert!(msg(run_tool(&tool.path, &[], &t.root, lim(20_000, 10_000))).contains("printed far more"));
    let tool = script(&t, "while :; do echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa >&2; done");
    assert!(msg(run_tool(&tool.path, &[], &t.root, lim(20_000, 10_000))).contains("printed far more"));
    // The child it started is ended too, or the pipes would stay open for 60 s.
    let tool = script(&t, "/bin/sleep 60 & /bin/sleep 60");
    assert!(msg(run_tool(&tool.path, &[], &t.root, lim(300, 10_000))).contains("too long"));
    assert!(start.elapsed() < Duration::from_secs(15));
    // No inherited environment (CWE-526).
    let tool = script(&t, "echo \"[$HOME][$TMPDIR]\"");
    let o = run_tool(&tool.path, &[], &t.root, ToolLimits::default()).unwrap();
    assert_eq!(String::from_utf8(o.stdout).unwrap().trim(), format!("[][{}]", t.root.display()));
    // Something else called nexus-share is recognised before it gets any argument.
    assert!(msg(review(&t.ws, &form(&["skill"]), &tool, &t.at)).contains("something else"));
}

#[test]
fn the_program_is_chosen_safely() {
    let t = setup("tool");
    // Missing: said plainly, on PATH and by setting; an explicit setting never falls back to PATH.
    save_settings(&t.at.data, Some(&t.root.join("nowhere"))).unwrap();
    assert_eq!(find_tool(&t.at.data, None), Err(PublishError::Tool(NOT_INSTALLED)));
    let tool = script(&t, "exit 0");
    save_settings(&t.at.data, Some(&tool.path)).unwrap();
    assert_eq!(find_tool(&t.at.data, Some(t.ws.root())).unwrap(), tool);
    // Inside the open folder, also through a link (CWE-426).
    let planted = t.root.join("ws/nexus-share");
    fs::copy(&tool.path, &planted).unwrap();
    assert!(msg(check_tool(&planted, Some(t.ws.root()))).contains("inside the open folder"));
    symlink(&planted, t.root.join("link")).unwrap();
    assert!(msg(check_tool(&t.root.join("link"), Some(t.ws.root()))).contains("inside the open folder"));
    // Writable by others, or not a program (CWE-732).
    fs::set_permissions(&tool.path, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(msg(find_tool(&t.at.data, None)).contains("other accounts"));
    fs::set_permissions(&tool.path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(msg(find_tool(&t.at.data, None)).contains("not marked as a program"));
    fs::write(t.at.data.join("community-publish.json"), "{\"tool\": 1}").unwrap();
    assert!(msg(find_tool(&t.at.data, None)).contains("damaged"));
}

/// A one-request hub on loopback; returns its address and what it received.
fn hub(status: &'static str, body: String) -> (u16, std::thread::JoinHandle<String>) {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let (mut got, mut b) = (Vec::new(), [0u8; 4096]);
        loop {
            let n = s.read(&mut b).unwrap();
            got.extend_from_slice(&b[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                let len = head.to_lowercase().split("content-length: ").nth(1).unwrap().lines().next().unwrap().parse();
                if n == 0 || rest.len() >= len.unwrap() {
                    break;
                }
            }
        }
        write!(s, "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        String::from_utf8(got).unwrap()
    });
    (port, h)
}

fn client(port: u16) -> Client {
    client_with(port, "test-key-not-real".into())
}

fn client_with(port: u16, key: String) -> Client {
    let g = Gateway {
        id: "0123456789abcdef".into(),
        name: "hub".into(),
        url: format!("http://127.0.0.1:{port}"),
        kind: Kind::Local,
        ca_pem: None,
        account: None,
    };
    Client::new(&g, Some(key)).unwrap()
}

/// Lists `p` on a stand-in hub and checks that exactly the signed text was sent.
fn list_and_check(at: &Places, p: &Published) {
    let (port, h) = hub("201 Created", json!({ "cid": p.cid }).to_string());
    list_on_hub(&client(port), at, &p.cid).unwrap();
    let got = h.join().unwrap();
    assert!(got.starts_with("POST /v1/hub/listings HTTP/1.1\r\n"));
    let v: serde_json::Value = serde_json::from_str(got.split_once("\r\n\r\n").unwrap().1).unwrap();
    let text = fs::read_to_string(Path::new(&p.folder).join("manifest.json")).unwrap();
    assert_eq!(v, json!({ "manifest": text }));
    assert_eq!(cid_of(text.as_bytes()), p.cid);
}

#[test]
fn listing_sends_the_exact_manifest_of_a_known_package_only() {
    let t = setup("list");
    let tool = fake_packer(&t, SKILL, 0, |_| {});
    let (_, d) = review(&t.ws, &form(&["skill"]), &tool, &t.at).unwrap();
    let p = confirm(&d, &t.at).unwrap();
    list_and_check(&t.at, &p);
    // An id that is not one of our packages sends nothing (nothing listens on this port).
    assert_eq!(msg(list_on_hub(&client(9), &t.at, &cid_of(b"x"))), "package not found");
    let (port, h) = hub("409 Conflict", json!({"error": {"code": "conflict", "message": "<b>x</b>"}}).to_string());
    assert!(msg(list_on_hub(&client(port), &t.at, &p.cid)).contains("raise the version"));
    h.join().unwrap();
    // An answer about another item is not success.
    let (port, h) = hub("200 OK", json!({ "cid": cid_of(b"x") }).to_string());
    assert!(list_on_hub(&client(port), &t.at, &p.cid).is_err());
    h.join().unwrap();
}

/// The real program, end to end: review with real redaction, confirm, list, install into a second workspace.
#[test]
#[ignore = "needs NEXUS_SHARE_BIN, a built nexus-share"]
fn real_nexus_share_end_to_end() {
    let bin = std::env::var("NEXUS_SHARE_BIN").expect("set NEXUS_SHARE_BIN");
    let t = setup("real");
    let tool = Tool { path: check_tool(Path::new(&bin), Some(t.ws.root())).unwrap(), origin: "setting" };
    let token = format!("{}{}", "ghp_", "0123456789abcdefghijABCDEFghij");
    let key = format!("-----BEGIN {0}-----\nMIIabc\nMIIdef\n-----END {0}-----", "PRIVATE KEY");
    let text = format!(
        "{SKILL}Token {token}\n{key}\nMail a.b@example.org or c@example.org\nPath /home/alice/x at 192.168.1.20\nEnd\n"
    );
    fs::write(t.root.join("ws/skill/SKILL.md"), &text).unwrap();
    fs::write(t.root.join("ws/skill/docs/run.sh"), "#!/bin/sh\nexport DB_PASSWORD=hunter22hunter\necho hi\n").unwrap();
    for pq in [false, true] {
        let mut f = form(&["skill"]);
        f.pq = pq;
        f.version = if pq { "1.0.1".into() } else { "1.0.0".into() };
        let (r, d) = review(&t.ws, &f, &tool, &t.at).unwrap();
        let places: Vec<_> = r.findings.iter().map(|f| (f.path.as_str(), f.line, f.rule, f.count, f.state)).collect();
        assert_eq!(
            places,
            [
                ("SKILL.md", Some(6), "access token", 1, "removed"),
                ("SKILL.md", Some(7), "private key", 1, "removed"),
                ("SKILL.md", Some(11), "e-mail address", 2, "removed"),
                ("SKILL.md", Some(12), "user name in a home folder path", 1, "removed"),
                ("SKILL.md", Some(12), "private network address", 1, "removed"),
                ("docs/run.sh", Some(2), "password, key or secret value", 1, "removed"),
            ]
        );
        assert_eq!((r.removed, r.blocked, r.manifest.hybrid), (7, false, pq));
        assert!(r.manifest.contains_scripts);
        let shown = serde_json::to_string(&r).unwrap();
        for s in [token.as_str(), "MIIabc", "a.b@example.org", "alice", "192.168.1.20", "hunter22"] {
            assert!(!shown.contains(s), "{s} reached the panel");
        }
        let p = confirm(&d, &t.at).unwrap();
        list_and_check(&t.at, &p);
        if let (Ok(port), Ok(key)) = (std::env::var("HUB_PORT"), std::env::var("HUB_KEY")) {
            let c = client_with(port.parse().unwrap(), key);
            list_on_hub(&c, &t.at, &p.cid).unwrap_or_else(|e| panic!("real hub: {}", e.message()));
            list_on_hub(&c, &t.at, &p.cid).expect("listing the same package again is fine");
            let s = Search { text: "lint".into(), kind: "skill".into(), ..Default::default() };
            assert!(search(&c, &s).unwrap().iter().any(|i| i.cid == p.cid && i.pq == pq));
            let (m, text) = fetch_manifest(&c, &p.cid).unwrap();
            assert_eq!((m.cid.as_str(), cid_of(text.as_bytes())), (p.cid.as_str(), p.cid.clone()));
            // CSH-33: the real hub's vote page is understood; nobody has voted for a package listed a moment ago.
            assert_eq!(p2p_ide_core::community_scores::from_gateway(&c, &m).unwrap().state, "none");
            // Another key votes with the real program; the count comes back through the same call.
            let vote = t.root.join(format!("vote-{pq}.json"));
            let ran = std::process::Command::new(&tool.path)
                .args(["vote", "--works", "--with", "qwen2.5"])
                .arg("--manifest")
                .arg(Path::new(&p.folder).join("manifest.json"))
                .arg("--key-dir")
                .arg(t.root.join("voter"))
                .arg("--out")
                .arg(&vote)
                .status()
                .unwrap();
            assert!(ran.success());
            let body = json!({ "vote": fs::read_to_string(&vote).unwrap() });
            c.api("POST", "/v1/hub/votes", Some(&body)).unwrap();
            let got = p2p_ide_core::community_scores::from_gateway(&c, &m).unwrap();
            assert_eq!((got.state, got.votes.len()), ("votes", 1));
            assert_eq!(
                (got.votes[0].with.as_deref(), got.votes[0].works, got.votes[0].broken),
                (Some("qwen2.5"), 1, 0)
            );
            std::thread::sleep(Duration::from_millis(2100)); // the hub takes one listing per key per 2 s
        }
        // The IDE can install what it published: the loop is closed.
        let m = fs::read_to_string(Path::new(&p.folder).join("manifest.json")).unwrap();
        let m = verify_manifest(&m, &p.cid).unwrap();
        let other = t.root.join(format!("ws-{pq}"));
        fs::create_dir_all(&other).unwrap();
        let ws2 = Workspace::open(&other).unwrap();
        let done = install_into_workspace(&ws2, &m, &Path::new(&p.folder).join("content"), true).unwrap();
        assert_eq!(done.files.len(), 2);
    }
    // The person's files are untouched.
    assert_eq!(fs::read_to_string(t.root.join("ws/skill/SKILL.md")).unwrap(), text);
    // The program's own content rules come back as fixed sentences.
    let mut f = form(&["skill"]);
    f.kind = "prompt".into();
    assert_eq!(msg(review(&t.ws, &f, &tool, &t.at)), "this kind of package may not hold this file: docs/run.sh");
    f.kind = "quorum".into();
    f.sources = vec!["skill/SKILL.md".into()];
    assert!(msg(review(&t.ws, &f, &tool, &t.at)).contains("nxquorum.json"));
    // Every other text kind packs too.
    let q = r#"{"id":"c","name":"Council","voting_rule":"majority","members":[{"id":"a","role_name":"Critic"}]}"#;
    fs::write(t.root.join("ws/c.nxquorum.json"), q).unwrap();
    fs::write(t.root.join("ws/conf.json"), "{\"a\": 1}").unwrap();
    fs::write(t.root.join("ws/p.md"), "You are careful.\n").unwrap();
    for (kind, src) in [
        ("quorum", "c.nxquorum.json"),
        ("workflow", "conf.json"),
        ("mcp", "conf.json"),
        ("router", "conf.json"),
        ("prompt", "p.md"),
    ] {
        let mut f = form(&[src]);
        f.kind = kind.into();
        f.categories = vec![];
        let (_, d) = review(&t.ws, &f, &tool, &t.at).unwrap_or_else(|e| panic!("{kind}: {}", e.message()));
        confirm(&d, &t.at).unwrap();
    }
    assert_eq!(published(&t.at).len(), 7);
}
