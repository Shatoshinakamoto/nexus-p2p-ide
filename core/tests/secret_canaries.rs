//! secret_canaries.rs -- plan row FQK-13: made-up secrets are pushed at every place of the core that stores or sends
//! free text, and must not arrive; ordinary sentences must still be accepted.
//!
//! Purpose: one test per promise. 352 canaries in 22 families go to the Agent workspace board (as the person and as a
//! model), saved chats, repository notes and proposals, a run receipt, an A2A task, the board export (v1 and v2) and
//! the hand-off folder; passwords as people make them up go to the same places. 500 put-together sentences and the
//! documents of this repository check that the detector does not get in the way (at most 2 % refused).
//!
//! Inputs: random bytes of the operating system. The secrets are put together while the test runs, so this file holds
//! no text that a secret scanner would stop. Outputs: files in a temporary folder that is removed again.
//!
//! Security: covers CWE-200, CWE-201, CWE-312, CWE-532. The list of families is this repository's own; a list shared
//! with the other NEXUS programs does not exist yet.
//!
//! Dependencies: the crate itself, getrandom, base64 and serde_json (already in the crate).

use base64::Engine;
use p2p_ide_core::ade::{self, Actor, AdeError, AdeStore};
use p2p_ide_core::chats::{Chat, ChatMessage, ChatStore};
use p2p_ide_core::exec_receipt::ExecOutcome;
use p2p_ide_core::repo_memory::{MemError, Memory, Proposals};
use p2p_ide_core::secret_redactor::{contains_secret, redact, redact_export};
use p2p_ide_core::{a2a, develop_exchange, handoff, store};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const PER_FAMILY: usize = 16;

/// A temporary folder that is removed when the test ends, also after a failure.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let d = std::env::temp_dir().join(format!("p2p-ide-canary-{}", store::random_id()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    /// Every byte below the folder, for "is it anywhere?" checks.
    fn all(&self) -> Vec<u8> {
        fn walk(d: &Path, out: &mut Vec<u8>) {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                match e.file_type().unwrap().is_dir() {
                    true => walk(&e.path(), out),
                    false => out.extend(std::fs::read(e.path()).unwrap()),
                }
            }
        }
        let mut out = vec![];
        walk(&self.0, &mut out);
        out
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `n` random characters of `set`, at least one digit and one letter among the first ones (as real keys have).
fn rnd(n: usize, set: &[u8]) -> String {
    let mut raw = vec![0u8; n];
    getrandom::getrandom(&mut raw).unwrap();
    let mut s: Vec<u8> = raw.iter().map(|b| set[*b as usize % set.len()]).collect();
    s[0] = *set.iter().find(|c| c.is_ascii_alphabetic()).unwrap();
    s[1] = b'7';
    String::from_utf8(s).unwrap()
}

/// One made-up secret: the family, the part that must never be seen again, and a text that carries it.
struct Canary {
    family: &'static str,
    secret: String,
    text: String,
}

fn canaries() -> Vec<Canary> {
    const AN: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const UP: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let b64 = |s: String| base64::engine::general_purpose::STANDARD.encode(s);
    let mut out = vec![];
    for n in 0..PER_FAMILY {
        let mut add = |family, secret: String, before: &str, after: &str| {
            // Different places in a sentence: alone, in the middle, at the end of a line, in quotes.
            let (l, r) = [("", ""), ("use ", " for the demo"), ("first line\n", "\nlast line"), ("see `", "`.")][n % 4];
            out.push(Canary { family, text: format!("{l}{before}{secret}{after}{r}"), secret });
        };
        let head = |a: &str, b: &str, len| format!("{a}{b}{}", rnd(len, AN));
        add("github", head("gh", "p_", 36), "", "");
        add("github-fine", head("github", "_pat_", 60), "", "");
        add("gitlab", head("glp", "at-", 20), "", "");
        add("slack", head("xo", "xb-", 40), "", "");
        add(
            "slack-hook",
            format!("T{}/B{}/{}", rnd(8, UP), rnd(8, UP), rnd(24, AN)),
            "https://hooks.slack.com/services/",
            "",
        );
        add("openai", head("s", "k-", 40), "", "");
        add("anthropic", head("s", "k-ant-api03-", 60), "", "");
        add("google", head("AI", "za", 35), "", "");
        add("aws-id", format!("AK{}{}", "IA", rnd(16, UP)), "", "");
        add("aws-secret", rnd(40, AN), "aws_secret_access_key = ", "");
        add("huggingface", head("h", "f_", 34), "", "");
        add("npm", head("np", "m_", 36), "", "");
        add("pypi", head("py", "pi-", 80), "", "");
        add("docker", head("dckr", "_pat_", 27), "", "");
        add("stripe", head("sk", "_live_", 24), "", "");
        add("digitalocean", head("dop", "_v1_", 64), "", "");
        let jwt = [b64(r#"{"alg":"HS256"}"#.into()), b64(format!(r#"{{"sub":"{n}"}}"#)), rnd(43, AN)].join(".");
        add("jwt", jwt.replace('=', ""), "", "");
        add("bearer", rnd(32, AN), "authorization: bearer ", "");
        add("basic", b64(format!("svc:{}", rnd(18, AN))), "Authorization: Basic ", "");
        add("url", rnd(20, AN), "postgres://app:", "@db.example.org/main");
        add("env", rnd(16, AN), "DB_PASSWORD=", "");
        let pem = [rnd(64, AN), rnd(64, AN), rnd(30, AN)].join("\n");
        add("pem", pem, &["-----BEGIN PRIVATE", " KEY-----\n"].concat(), &["\n-----END PRIVATE", " KEY-----"].concat());
    }
    out
}

/// Whether the secret, or a line of it, is anywhere in `hay`.
fn leaks(hay: &[u8], c: &Canary) -> bool {
    c.secret.lines().any(|l| hay.windows(l.len()).any(|w| w == l.as_bytes()))
}

#[test]
fn canaries_are_never_stored_or_sent() {
    let all = canaries();
    let families: std::collections::BTreeSet<_> = all.iter().map(|c| c.family).collect();
    assert!(all.len() >= 300 && families.len() >= 12, "{} canaries, {} families", all.len(), families.len());

    let dir = Dir::new();
    let board = AdeStore::new(dir.0.join("ade"));
    let ws = store::new_id();
    let mem = Memory::open(&dir.0, &store::new_id()).unwrap();
    let chats = ChatStore::new(&dir.0, &store::new_id()).unwrap();
    let mut said: Vec<String> = vec![]; // every message and answer a caller could show or log
    let before = board.act(&ws, Actor::Person, "noteAdd", &json!({"title": "start"})).unwrap().1;

    for c in &all {
        let t = &c.text;
        let writes = [
            ("itemAdd", json!({"kind": "todo", "title": "x", "body": t})),
            ("noteAdd", json!({"title": "x", "body": t})),
            ("checkAdd", json!({"title": "x", "argv": ["curl", "-H", t]})),
            ("creditAdd", json!({"what": t.replace('\n', " "), "licence": "MIT"})),
            ("instructionsSet", json!({"text": t})),
        ];
        for (action, p) in &writes {
            for actor in [Actor::Person, Actor::Model] {
                let e = board.act(&ws, actor, action, p).expect_err(c.family);
                // Refused before the secret check: a model may not set instructions, a command has no line breaks, and
                // a credit is short.
                let earlier = (*action == "instructionsSet" && actor == Actor::Model)
                    || (*action == "checkAdd" && t.contains('\n'))
                    || (*action == "creditAdd" && t.chars().count() > ade::MAX_TITLE);
                assert!(e == AdeError::Secret || earlier, "{} {action}: {e:?}", c.family);
                said.push(e.message().into());
            }
        }

        assert_eq!(Memory::check_text(t), Err(MemError::Secret), "{}", c.family);
        assert!(mem.save("note", t, None).is_err());
        let (target, answer, ok) = Proposals::default().propose(&mem, &json!({"name": "n", "content": t}).to_string());
        assert!(!ok, "{}", c.family);
        said.extend([target, answer]);

        let msg = |role: &str| ChatMessage { role: role.into(), content: t.clone(), at: 1, checkpoint: None };
        let chat = Chat {
            id: store::new_id(),
            title: p2p_ide_core::chats::title_from(t),
            gateway: "g".into(),
            model: "m".into(),
            created: 1,
            updated: 1,
            messages: vec![msg("user"), msg("assistant")],
        };
        chats.save(chat).unwrap();

        let run = ExecOutcome::from_parts(&["sh".into(), "-c".into(), t.clone()], "", 0, 1, b"", b"");
        said.push(run.command);

        let sent = a2a::send_params(&a2a::item_task("title", t), None, None, &[], false, "m1");
        said.push(sent.expect_err(c.family));
        assert!(!leaks(redact(t).text.as_bytes(), c), "{}: masked text", c.family);
    }
    // The refused writes changed nothing, and nothing on disk or in a message holds any canary.
    assert_eq!(board.load(&ws).unwrap().rev, before);
    let disk = dir.all();
    assert!(disk.len() > 10_000, "the saved chats are there");
    let said = said.join("\n");
    for c in &all {
        assert!(!leaks(&disk, c), "{} was stored", c.family);
        assert!(!leaks(said.as_bytes(), c), "{} is in a message", c.family);
    }
}

/// A board from before the check may already hold a secret. It stays readable, but nothing of it leaves.
#[test]
fn canaries_on_an_old_board_do_not_leave_in_an_export() {
    let all = canaries();
    let dir = Dir::new();
    let mut b = ade::Board::default();
    let private = ["marlowe-pc".to_string()];
    let paths =
        ["C:\\Users\\Jane Doe\\src\\x.rs", "/home/jane/src", "jane@example.org", "192.168.7.9", "on Marlowe-PC"];
    for (n, c) in all.iter().enumerate() {
        let add = |b: &mut ade::Board, action: &str, p: Value| {
            ade::apply(b, Actor::Person, action, &p, 1).unwrap();
        };
        // Written with a harmless text first, then replaced: the way the file looks when an older version made it.
        add(&mut b, "itemAdd", json!({"kind": if n % 9 == 0 { "note" } else { "todo" }, "title": "t"}));
        b.items[n].body = format!("{}\n{}", c.text, paths[n % paths.len()]);
        if n < 200 {
            add(&mut b, "checkAdd", json!({"title": "t", "argv": ["x"]}));
            b.checks[n].argv = vec!["tool".into(), "--header".into(), c.text.clone()];
        }
        if n % 2 == 0 {
            add(&mut b, "noteAdd", json!({"title": "t"}));
            b.notes[n / 2].body = c.text.clone();
        }
    }
    let project = "pj_0123456789abcdef";
    let mut emitted = serde_json::to_string(&ade::export_develop(&b, project, &private).unwrap()).unwrap();
    let (v2, counts) = develop_exchange::export_v2(&b, project, &private).unwrap();
    let counted: u64 = counts.values().sum();
    assert!(counted as usize >= all.len(), "{counted} counted");
    emitted += &serde_json::to_string(&v2).unwrap();
    // A hand-off folder holds at most 256 KiB, so the board goes out in parts.
    for part in b.items.chunks(60) {
        let few = ade::Board {
            items: part.iter().cloned().map(|mut i| (i.checks.clear(), i).1).collect(),
            ..Default::default()
        };
        let bundle = handoff::bundle(&few, project, &private).unwrap();
        bundle.write(&dir.0, &format!("part-{}", part[0].id)).unwrap();
    }
    emitted += &String::from_utf8(dir.all()).unwrap();
    for c in &all {
        assert!(!leaks(emitted.as_bytes(), c), "{} left in an export", c.family);
        assert!(!leaks(emitted.replace("\\n", "\n").as_bytes(), c), "{} left in an export", c.family);
    }
    for word in ["Jane", "jane", "192.168.7.9", "arlowe"] {
        assert!(!emitted.contains(word), "{word} left in an export");
    }
    // The summary for a model holds titles only.
    let few = ade::Board { items: b.items, ..Default::default() };
    assert!(all.iter().all(|c| !leaks(ade::summary_for_model(&few, 100_000).as_bytes(), c)));
}

/// Short and made-up passwords, and some that begin like a placeholder or like code: every place that stores or sends
/// refuses them, and an import masks them (review of 2026-12-26).
#[test]
fn passwords_that_people_make_up_are_refused_everywhere() {
    let random = rnd(17, b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789");
    let words = "correct horse battery staple";
    let all = [
        ("hunter2", "password: @"),
        ("S3cr3t!", "db password: @"),
        (words, "PASSWORD = '@'"),
        ("Password123!", "password=@"),
        ("Example2026Corp!", "DB_PASSWORD=@"),
        ("Changeme2026!", "password=@"),
        (&random, "password=ab[@"),
        (&random, "password=<@>"),
        (&random, "password=your-@"),
        ("Password123!", "smtp://bot:@@mail.host"),
        ("abc123", "token: @"),
    ];
    for (secret, form) in all {
        let text = form.replacen('@', secret, 1);
        assert_eq!(Memory::check_text(&text), Err(MemError::Secret), "{form}");
        assert!(a2a::send_params(&text, None, None, &[], false, "m1").is_err(), "{form}");
        let mut b = ade::Board::default();
        let r = ade::apply(&mut b, Actor::Person, "noteAdd", &json!({"title": "t", "body": text}), 1);
        assert_eq!(r, Err(AdeError::Secret), "{form}");
        let doc = json!({"schema": "develop-export/v2", "projectId": "pj_0123456789abcdef",
            "notes": [{"id": "nt_0123456789abcdef", "title": "t", "body": text}]});
        let r = develop_exchange::import(&mut b, &doc, "o", &Default::default(), &[], 1);
        assert!(r.is_ok() && !b.notes[0].body.contains(secret), "{form}: {}", b.notes[0].body);
        assert!(!redact(&text).text.contains(secret), "{form}");
    }
}

/// The documents of this repository are full of examples with tokens and passwords. At most one line in a thousand may
/// look like a secret. The rules were improved with these documents, so this shows that they do not get worse, not how
/// they do on text nobody has seen.
#[test]
fn the_documents_of_this_repository_are_hardly_ever_refused() {
    fn walk(d: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            match e.path() {
                p if p.is_dir() => walk(&p, out),
                p if p.extension().is_some_and(|x| x == "md") => {
                    out.extend(std::fs::read_to_string(p).unwrap().lines().map(str::to_string));
                }
                _ => {}
            }
        }
    }
    let mut lines = vec![];
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs"), &mut lines);
    lines.retain(|l| !l.trim().is_empty());
    let refused: Vec<&String> = lines.iter().filter(|l| contains_secret(l)).collect();
    println!("{} of {} lines of docs/ refused", refused.len(), lines.len());
    assert!(lines.len() > 1_000 && refused.len() * 1_000 <= lines.len(), "{refused:#?}");
}

/// 500 sentences, put together from 20 subjects and 25 endings, many of them about passwords, keys and hashes. They
/// are regular, so they do not stand for everything people write; the test above and the unit tests add real lines.
#[test]
fn ordinary_sentences_are_not_refused() {
    let subjects = [
        "The login form",
        "The token refresh",
        "The password reset page",
        "The API key screen",
        "The secret scanner",
        "The settings importer",
        "The bearer header",
        "The session cookie",
        "The signing key rotation",
        "The build",
        "The risk-assessment-for-the-new-parser-module",
        "The task-board-and-agent-workspace-view page",
        "The access_token field",
        "The private key file format",
        "The basic auth fallback",
        "The npm_config_cache setting",
        "The database URL",
        "The webhook secret name",
        "The passwordless sign-in",
        "The tokenizer",
    ];
    let facts = [
        "is covered by three tests in `core/tests/a2a.rs`.",
        "token: refreshed every ten minutes by the gateway.",
        "password: rotation happens in the settings page, not here.",
        "needs `DATABASE_PASSWORD=${DB_PASSWORD}` in the shell, never a real value.",
        "reads postgres://user:password@localhost/dev in the example only.",
        "was fixed in commit 9f2c4e1ab77d03c5e6f8a9b0c1d2e3f405162738.",
        "has the SHA-256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 in the lock file.",
        "belongs to record 123e4567-e89b-12d3-a456-426614174000.",
        "asks for `Authorization: Bearer <token>` and says so in the docs.",
        "takes `--token $TOKEN` from the environment.",
        "secret = os.environ[\"WEBHOOK_SECRET\"] is how the script gets it.",
        "calls `let token = parse_header(line)?;` and returns early.",
        "stores nothing; see https://example.org/docs/tokens?page=2#refresh.",
        "is slower than the old one by 12 % on Windows 11 24H2.",
        "uses AES-256-GCM with a 96-bit nonce and a key from the operating system.",
        "waits for the owner's answer: keep, change or remove?",
        "accepts keys that start with sk- or ghp_ and masks them.",
        "moved to src/components/PasswordField.tsx on 2026-12-20 at 14:05.",
        "prints `[REDACTED:api-key]` where a key was.",
        "api_key: required, client_secret: optional, both as strings.",
        "must not log the header \"Authorization\"; add a check for it.",
        "is documented under \"token: string\" in the schema.",
        "passwd: see man 5 passwd for the format of the file.",
        "has a limit of 64 KiB, 500 checks and 2000 notes.",
        "breaks when the name is très-long-nom-de-fichier-avec-des-accents.rs.",
    ];
    let all: Vec<String> = subjects.iter().flat_map(|s| facts.iter().map(move |f| format!("{s} {f}"))).collect();
    assert_eq!(all.len(), 500);
    let refused = |f: &dyn Fn(&str) -> bool| all.iter().filter(|t| f(t)).cloned().collect::<Vec<_>>();
    let board = refused(&|t| contains_secret(t));
    let notes = refused(&|t| Memory::check_text(t).is_err());
    println!("board: {} of 500 refused; repository notes: {} of 500 refused", board.len(), notes.len());
    assert!(board.len() <= 10, "the board refused {}: {board:#?}", board.len());
    assert!(notes.len() <= 10, "the repository notes refused {}: {notes:#?}", notes.len());
    // An export may mask hashes and ids; it must not lose the sentence.
    assert!(all.iter().all(|t| redact_export(t, &[]).text.len() > t.len() / 3));
}
