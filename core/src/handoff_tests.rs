//! Tests of `handoff.rs` (FQK-6, FQK-8) on real folders below the system's temp folder, removed afterwards.

use super::*;
use crate::ade::{apply, Actor};
use crate::develop_exchange::{import, Choices};
use std::fs;
use std::path::PathBuf;

const PJ: &str = "pj_0123456789abcdef";

/// A temp folder that is removed when the test ends, also when it fails.
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        let d = std::env::temp_dir().join(format!("p2pide-handoff-{}", store::new_id()));
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn board() -> Board {
    let mut b = Board::default();
    for (a, p) in [
        ("itemAdd", json!({"kind": "goal", "title": "ship", "body": "one\ntwo"})),
        ("checkAdd", json!({"title": "tests", "argv": ["cargo", "test"]})),
        ("noteAdd", json!({"title": "idea", "body": "words"})),
        ("instructionsSet", json!({"text": "PERSON-ONLY-RULES"})),
    ] {
        apply(&mut b, Actor::Person, a, &p, 1).unwrap();
    }
    b
}

/// Writes a folder by hand, as another program would, with a correct manifest unless `f` breaks something.
fn folder(root: &Path, files: &[(&str, &str)], f: impl FnOnce(&Path, &mut Value)) -> PathBuf {
    let dir = root.join(format!("x-{}{SUFFIX}", store::new_id()));
    let mut list = vec![];
    for (rel, text) in files {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        list.push(json!({"path": rel, "sha256": sha256(text.as_bytes()), "bytes": text.len()}));
    }
    let mut manifest = json!({"schema": SCHEMA, "files": list, "redactionCounts": {"R06": 2}});
    f(&dir, &mut manifest);
    fs::write(dir.join(MANIFEST), manifest.to_string()).unwrap();
    dir
}

fn board_json() -> String {
    exchange::export_v2(&board(), PJ, &[]).unwrap().0.to_string()
}

/// The person is shown exactly what is written; the folder reads back; nothing else is left in the parent.
#[test]
fn what_is_shown_is_written_and_reads_back() {
    let t = Tmp::new();
    let b = board();
    let shown = bundle(&b, PJ, &[]).unwrap();
    let name = shown.write(&t.0, "my-app").unwrap();
    assert_eq!(name, "my-app.nexus-handoff");
    let dir = t.0.join(&name);
    for f in &shown.files {
        assert_eq!(fs::read_to_string(dir.join(&f.path)).unwrap(), f.text);
        assert!(!f.text.contains("PERSON-ONLY-RULES"), "the instructions for agents do not travel");
    }
    assert_eq!(fs::read_dir(&t.0).unwrap().count(), 1, "no temporary folder is left");
    let o = read(&dir).unwrap();
    assert_eq!((o.name.as_str(), o.not_imported), ("my-app.nexus-handoff", 0));
    let mut other = Board::default();
    let r = import(&mut other, &o.board, "o", &Choices::default(), &[], 9).unwrap();
    assert_eq!((r.added.len(), &other.items[0].id), (3, &b.items[0].id));
    // Never overwritten, and the name is no path.
    let before = fs::read(dir.join(MANIFEST)).unwrap();
    assert!(shown.write(&t.0, "my-app").is_err());
    assert_eq!(fs::read(dir.join(MANIFEST)).unwrap(), before);
    for bad in ["", "..", "../x", "/tmp/x", "a/b", "a\\b", "My App", "-a", "a-", "c:", &"a".repeat(65)] {
        assert!(shown.write(&t.0, bad).is_err(), "{bad}");
    }
    assert!(shown.write(&t.0.join("missing"), "ok").is_err());
    assert_eq!(fs::read_dir(&t.0).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&dir.join(BOARD)), mode(&dir.join(MANIFEST))), (0o700, 0o600, 0o600));
    }
}

/// A folder as NEXUS writes it, with memory and plan files and fields in its manifest this version does not use.
#[test]
fn a_folder_with_memory_and_plans_is_accepted() {
    let t = Tmp::new();
    let b = board_json();
    let files = [
        (BOARD, b.as_str()),
        ("HANDOFF.md", "# x"),
        ("memory/README.md", "x"),
        ("memory/PROJECT-INSTRUCTIONS.md", "x"),
        ("memory/STANDING-RULES.md", "x"),
        ("memory/MEMORY.md", "x"),
        ("memory/build-notes.md", "x"),
        ("plans/it_0123456789abcdef.md", "x"),
    ];
    let d = folder(&t.0, &files, |_, m| m["future"] = json!(1));
    assert_eq!(read(&d).unwrap().not_imported, 6);
}

/// The names a memory note may have, the same as in NEXUS.
#[test]
fn names_that_mean_another_file_are_not_allowed() {
    for ok in ["memory/a.md", "memory/com.md", "memory/com10.md", "memory/console.md", "memory/README.md"] {
        assert!(name_ok(ok), "{ok}");
    }
    for bad in ["con", "nul", "com1", "lpt0", "readme", "memory", "standing-rules", "Readme", "a.b", ""] {
        assert!(!name_ok(&format!("memory/{bad}.md")), "{bad}");
    }
    let mut b = Board::default();
    for k in 0..=exchange::MAX_RECORDS {
        let n = json!({"id": format!("{k:016x}"), "title": "t", "body": "", "by": "person", "at": 1});
        b.notes.push(serde_json::from_value(n).unwrap());
    }
    assert!(bundle(&b, PJ, &[]).unwrap_err().0.contains("too many records"));
}

/// Gate `handoff_hostile_folders_refused`: one case per refusal rule of the plan (4.4), and a few more. Each refuses
/// the folder, so no board can change.
#[test]
fn handoff_hostile_folders_refused() {
    let t = Tmp::new();
    let b = board_json();
    let ok = [(BOARD, b.as_str()), ("HANDOFF.md", "# x")];
    assert!(read(&folder(&t.0, &ok, |_, _| {})).is_ok(), "the base case is good");
    let entry = |path: &str, text: &str| json!({"path": path, "sha256": sha256(text.as_bytes()), "bytes": text.len()});
    let big = "x".repeat(MAX_FILE_BYTES + 1);
    let full = "x".repeat(MAX_FILE_BYTES);
    type Break<'a> = Box<dyn FnOnce(&Path, &mut Value) + 'a>;
    let cases: Vec<(&str, &str, Break)> = vec![
        (
            "not UTF-8, with the right size and sum",
            "not UTF-8",
            Box::new(|d, m| {
                let bytes = [0xff, 0xfe];
                fs::write(d.join("HANDOFF.md"), bytes).unwrap();
                m["files"][1] = json!({"path": "HANDOFF.md", "sha256": sha256(&bytes), "bytes": 2});
            }),
        ),
        ("unknown version", "version", Box::new(|_, m| m["schema"] = json!("nexus-handoff/v2"))),
        ("no version", "version", Box::new(|_, m| m["schema"] = Value::Null)),
        (
            "file not in the manifest",
            "does not name",
            Box::new(|d, _| fs::write(d.join("plans.md"), "x").unwrap_or(())),
        ),
        (
            "unlisted but allowed name",
            "does not name",
            Box::new(|d, _| {
                fs::create_dir(d.join("memory")).unwrap();
                fs::write(d.join("memory/extra.md"), "x").unwrap();
            }),
        ),
        (
            "name not on the list",
            "belong",
            Box::new(|d, m| {
                fs::write(d.join("run.sh"), "x").unwrap();
                m["files"].as_array_mut().unwrap().push(entry("run.sh", "x"));
            }),
        ),
        ("folder not on the list", "belong", Box::new(|d, _| fs::create_dir(d.join("scripts")).unwrap())),
        ("folder below memory", "belong", Box::new(|d, _| fs::create_dir_all(d.join("memory/deep")).unwrap())),
        ("dots in the manifest", "names a file", Box::new(|_, m| m["files"][1]["path"] = json!("../HANDOFF.md"))),
        ("dots inside", "names a file", Box::new(|_, m| m["files"][1]["path"] = json!("memory/../HANDOFF.md"))),
        ("absolute path", "names a file", Box::new(|_, m| m["files"][1]["path"] = json!("/etc/passwd"))),
        ("drive path", "names a file", Box::new(|_, m| m["files"][1]["path"] = json!("C:\\x"))),
        ("named twice", "names a file", Box::new(|_, m| m["files"][1]["path"] = json!(BOARD))),
        ("manifest names itself", "names a file", Box::new(|_, m| m["files"][1]["path"] = json!(MANIFEST))),
        ("size", "SHA-256", Box::new(|_, m| m["files"][1]["bytes"] = json!(4))),
        ("no size", "SHA-256", Box::new(|_, m| m["files"][1]["bytes"] = Value::Null)),
        ("digest", "SHA-256", Box::new(|_, m| m["files"][1]["sha256"] = json!("0".repeat(64)))),
        ("changed file", "SHA-256", Box::new(|d, _| fs::write(d.join("HANDOFF.md"), "# y").unwrap())),
        ("missing file", "missing", Box::new(|d, _| fs::remove_file(d.join("HANDOFF.md")).unwrap())),
        (
            "too many files",
            "too many",
            Box::new(|d, m| {
                fs::create_dir(d.join("memory")).unwrap();
                for i in 0..MAX_FILES {
                    fs::write(d.join(format!("memory/n{i}.md")), "x").unwrap();
                    m["files"].as_array_mut().unwrap().push(entry(&format!("memory/n{i}.md"), "x"));
                }
            }),
        ),
        (
            "file over 256 KiB",
            "256 KiB",
            Box::new(|d, m| {
                fs::write(d.join("HANDOFF.md"), &big).unwrap();
                m["files"][1] = entry("HANDOFF.md", &big);
            }),
        ),
        (
            "over 4 MiB together",
            "4 MiB",
            Box::new(|d, m| {
                fs::create_dir(d.join("memory")).unwrap();
                for i in 0..16 {
                    fs::write(d.join(format!("memory/n{i}.md")), &full).unwrap();
                    m["files"].as_array_mut().unwrap().push(entry(&format!("memory/n{i}.md"), &full));
                }
            }),
        ),
        ("no board", "missing", Box::new(|d, _| fs::remove_file(d.join(BOARD)).unwrap())),
        ("no files list", "damaged", Box::new(|_, m| m["files"] = json!("all"))),
        #[cfg(unix)]
        (
            "link to a file",
            "link",
            Box::new(|d, _| {
                fs::remove_file(d.join("HANDOFF.md")).unwrap();
                std::os::unix::fs::symlink("/etc/hostname", d.join("HANDOFF.md")).unwrap();
            }),
        ),
        #[cfg(unix)]
        ("link to a folder", "link", Box::new(|d, _| std::os::unix::fs::symlink("/etc", d.join("memory")).unwrap())),
        #[cfg(unix)]
        (
            "not a regular file",
            "belong",
            Box::new(|d, _| {
                fs::remove_file(d.join("HANDOFF.md")).unwrap();
                drop(std::os::unix::net::UnixListener::bind(d.join("HANDOFF.md")).unwrap());
            }),
        ),
    ];
    for (what, why, f) in cases {
        let d = folder(&t.0, &ok, f);
        let e = read(&d).expect_err(what);
        // The unlisted root file has a name outside the list, which is found first.
        let found = e.0.contains(why) || (what == "file not in the manifest" && e.0.contains("belong"));
        assert!(found, "{what}: {}", e.0);
    }
    // The board itself, an older document, damaged JSON, and things that are no folder.
    for text in ["{", "[]", r#"{"schema":"develop-export/v1"}"#] {
        assert!(read(&folder(&t.0, &[(BOARD, text)], |_, _| {})).is_err(), "{text}");
    }
    let good = folder(&t.0, &ok, |_, _| {});
    fs::write(good.join(MANIFEST), "{").unwrap();
    assert!(read(&good).is_err());
    fs::remove_file(good.join(MANIFEST)).unwrap();
    assert!(read(&good).unwrap_err().0.contains("no manifest"));
    assert!(read(&t.0.join("nothing")).is_err());
    assert!(read(&good.join(BOARD)).is_err(), "a file is not a folder");
    #[cfg(unix)]
    {
        let link = t.0.join("link");
        std::os::unix::fs::symlink(folder(&t.0, &ok, |_, _| {}), &link).unwrap();
        assert!(read(&link).is_err());
    }
}

/// A single export file is read with the same size limit and without following a link.
#[test]
fn a_single_export_file_is_bounded() {
    let t = Tmp::new();
    let f = t.0.join("board.json");
    fs::write(&f, board_json()).unwrap();
    assert_eq!(read_export(&f).unwrap().board["schema"], exchange::V2);
    fs::write(&f, "not json").unwrap();
    assert!(read_export(&f).is_err());
    fs::write(&f, " ".repeat(MAX_TOTAL_BYTES + 1)).unwrap();
    assert!(read_export(&f).is_err());
    assert!(read_export(&t.0).is_err());
    #[cfg(unix)]
    {
        fs::write(&f, board_json()).unwrap();
        std::os::unix::fs::symlink(&f, t.0.join("link.json")).unwrap();
        assert!(read_export(&t.0.join("link.json")).is_err());
    }
}

/// A board that cannot fit is refused before anything is written, not cut.
#[test]
fn a_board_that_is_too_large_is_refused() {
    let mut b = board();
    for _ in 0..20 {
        let p = json!({"kind": "todo", "title": "t", "body": "a b ".repeat(4096)});
        apply(&mut b, Actor::Person, "itemAdd", &p, 1).unwrap();
    }
    assert!(bundle(&b, PJ, &[]).unwrap_err().0.contains("too large"));
    assert!(bundle(&board(), "pj_x", &[]).is_err());
}
