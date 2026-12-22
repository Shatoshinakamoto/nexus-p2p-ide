//! Integration tests for repository notes (SHP-5, `repo_memory.rs`) with the real git and temporary repositories: the
//! main checkout, an agent worktree made by SHP-3 and a worktree made by plain `git worktree add` all resolve to ONE
//! note store; another repository gets another store; a folder that is no repository gets none.
//!
//! Security checks: a read needs a repository (no scope, no read); notes of one repository are never visible from
//! another (CWE-639); the store is outside the working tree, so git never sees a note (CWE-538).
//! Dependencies: std, the core crate, git on PATH.

use p2p_ide_core::agent_worktrees::AgentWorktrees;
use p2p_ide_core::repo_memory::{scope_of, MemError, Memory, INDEX_NAME};
use p2p_ide_core::workspace::Workspace;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A path as text for git's command line. On Windows `fs::canonicalize` gives the `\\?\` form, and git cannot make
/// folders under a path written that way: `git worktree add` ended with "could not create leading directories" in
/// the PC check of 2026-12-22. The plain form names the same folder; on other systems the text is unchanged.
/// (The app itself never hands git such a path: `agent_worktrees.rs` strips the prefix the same way.)
fn plain(p: &Path) -> String {
    let s = p.to_str().unwrap();
    s.strip_prefix(r"\\?\").unwrap_or(s).to_string()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(plain(dir))
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

/// A temporary folder; removed on drop.
struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let d = std::env::temp_dir().join(format!("p2pide-mem-it {tag}-{}-{t}", std::process::id())); // a space on purpose
        fs::create_dir_all(&d).unwrap();
        Tmp(fs::canonicalize(d).unwrap())
    }

    /// A repository with one commit on main.
    fn repo(&self, name: &str) -> PathBuf {
        let d = self.0.join(name);
        fs::create_dir_all(&d).unwrap();
        git(&d, &["init", "-q", "-b", "main"]);
        fs::write(d.join("a.txt"), "one\n").unwrap();
        git(&d, &["add", "."]);
        git(&d, &["commit", "-q", "-m", "init"]);
        d
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn every_worktree_of_a_repository_shares_one_note_store() {
    let t = Tmp::new("share");
    let data = t.0.join("data");
    let main = t.repo("repo");
    let main_ws = Workspace::open(&main).unwrap();
    // An agent worktree as SHP-3 makes it, and one made by hand.
    let wts = AgentWorktrees::open(&main_ws, &data).unwrap();
    let agent_dir = wts.folder_of(&wts.create("ann", None).unwrap().id).unwrap();
    let hand_dir = t.0.join("by-hand");
    git(&main, &["worktree", "add", "-q", "-b", "side", &plain(&hand_dir)]);
    let (agent_ws, hand_ws) = (Workspace::open(&agent_dir).unwrap(), Workspace::open(&hand_dir).unwrap());

    let scope = scope_of(&main_ws).unwrap();
    assert_eq!(scope_of(&agent_ws).unwrap(), scope);
    assert_eq!(scope_of(&hand_ws).unwrap(), scope);

    // Written in the main checkout, read and edited in the worktrees, deleted from the third.
    let in_main = Memory::for_workspace(&data, &main_ws).unwrap();
    let in_agent = Memory::for_workspace(&data, &agent_ws).unwrap();
    let in_hand = Memory::for_workspace(&data, &hand_ws).unwrap();
    let saved = in_main.save("build.md", "# Build\nRun make.", None).unwrap();
    in_main.save(INDEX_NAME, "See build.md.", None).unwrap();
    assert_eq!(in_agent.read("build.md").unwrap().text, "# Build\nRun make.\n");
    let edited = in_agent.save("build.md", "# Build\nRun ninja.", Some(&saved.version)).unwrap();
    assert_eq!(in_hand.search("ninja", 5).unwrap()[0].name, "build.md");
    assert_eq!(in_main.list().unwrap().len(), 2);
    // The main checkout still holds the version from before the worktree's edit: its save is refused, not merged.
    assert_eq!(in_main.save("build.md", "stale", Some(&saved.version)).unwrap_err(), MemError::Conflict);
    in_hand.delete("build.md", &edited.version).unwrap();
    assert_eq!(in_main.read("build.md").unwrap_err(), MemError::NotFound);

    // The notes are not in any working tree: git sees nothing new anywhere.
    for d in [&main, &agent_dir, &hand_dir] {
        assert_eq!(git(d, &["status", "--porcelain"]), "", "{}", d.display());
    }
    assert!(data.join("repo-memory").join(&scope).join("notes").join(INDEX_NAME).is_file());
}

#[test]
fn another_repository_has_another_store_and_a_plain_folder_has_none() {
    let t = Tmp::new("other");
    let data = t.0.join("data");
    let (a, b) = (Workspace::open(&t.repo("a")).unwrap(), Workspace::open(&t.repo("b")).unwrap());
    assert_ne!(scope_of(&a).unwrap(), scope_of(&b).unwrap());
    Memory::for_workspace(&data, &a).unwrap().save("only-a.md", "about a", None).unwrap();
    let in_b = Memory::for_workspace(&data, &b).unwrap();
    assert!(in_b.list().unwrap().is_empty());
    assert!(in_b.search("about", 5).unwrap().is_empty());
    assert!(in_b.turn_notes("about a", Default::default()).unwrap().is_none());

    // No repository, no scope: there is nothing to read from.
    let plain = t.0.join("plain");
    fs::create_dir_all(&plain).unwrap();
    let plain_ws = Workspace::open(&plain).unwrap();
    assert_eq!(scope_of(&plain_ws).unwrap_err(), MemError::NotRepo);
    assert_eq!(Memory::for_workspace(&data, &plain_ws).unwrap_err(), MemError::NotRepo);
    assert_eq!(Memory::open(&data, "").unwrap_err(), MemError::NoScope);
}
