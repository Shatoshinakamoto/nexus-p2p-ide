//! Integration tests for agent worktrees (SHP-3) and overlap reports (SHP-4) with the real git and temporary
//! repositories: create, use, open, report and remove; source control and checkpoints inside a linked worktree; plans
//! shared by the worktrees of one repository.
//!
//! Security checks: hooks never run; hostile names, ids, links, settings and records are refused; nothing is removed
//! without the token of what would be lost; a folder cannot attach itself to another repository (CWE-20, CWE-22, CWE-59,
//! CWE-346, CWE-367, CWE-829).
//! Dependencies: std, the core crate, git on PATH.

use p2p_ide_core::agent_worktrees::{branch_ok, id_ok, name_ok, AgentWorktrees, State, WorktreeError, MAX_WORKTREES};
use p2p_ide_core::checkpoints::{CheckpointError, Checkpoints};
use p2p_ide_core::overlap::{self, Kind, OverlapError, Plans, MAX_PLANS};
use p2p_ide_core::scm::{Repo, ScmError};
use p2p_ide_core::workspace::Workspace;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The path without Windows' `\\?\` form, which git does not take (the temporary folder here is canonical).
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

/// A temporary folder holding `repo` (one commit on main) and `data`; removed on drop.
struct Env {
    dir: PathBuf,
    main: PathBuf,
    data: PathBuf,
}

impl Env {
    fn new() -> Env {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("p2pide-wt {}-{n}-{t}", std::process::id())); // a space on purpose
        fs::create_dir_all(dir.join("repo")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        let e = Env { main: dir.join("repo"), data: dir.join("data"), dir };
        e.init(&e.main);
        e
    }

    fn init(&self, d: &Path) {
        fs::create_dir_all(d.join("src")).unwrap();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["config", "user.name", "Test"]);
        git(d, &["config", "user.email", "test@example.invalid"]);
        // The tests compare file bytes; Git for Windows would otherwise check files out with CRLF.
        git(d, &["config", "core.autocrlf", "false"]);
        fs::write(d.join("src/a.txt"), "one\n").unwrap();
        fs::write(d.join(".gitignore"), "*.log\nbuild/\n").unwrap();
        git(d, &["add", "."]);
        git(d, &["commit", "-q", "-m", "init"]);
    }

    fn ws(&self, d: &Path) -> Workspace {
        Workspace::open(d).unwrap()
    }

    fn wt(&self) -> AgentWorktrees {
        self.at(&self.main)
    }

    fn at(&self, d: &Path) -> AgentWorktrees {
        AgentWorktrees::open(&self.ws(d), &self.data).unwrap()
    }

    /// Makes a worktree and returns its id and folder.
    fn make(&self, agent: &str) -> (String, PathBuf) {
        let v = self.wt().create(agent, None).unwrap();
        let p = self.wt().folder_of(&v.id).unwrap();
        (v.id, p)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_worktree_is_made_outside_the_repository_listed_opened_and_left_again() {
    let e = Env::new();
    // A post-checkout hook would run on `worktree add`.
    let marker = e.dir.join("hook-ran");
    let hook = e.main.join(".git/hooks/post-checkout");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let v = e.wt().create("Builder.1", None).unwrap();
    assert!(!marker.exists(), "SECURITY: no repository hook runs");
    assert_eq!((v.branch.as_str(), v.state, v.current), ("agent/Builder.1", State::Ready, false));
    assert!(id_ok(&v.id) && v.id.starts_with("builder-1-"), "{}", v.id);
    let path = e.wt().folder_of(&v.id).unwrap();
    assert!(path.starts_with(&e.data) && !path.starts_with(&e.main));
    assert_eq!(fs::read_to_string(path.join("src/a.txt")).unwrap(), "one\n");
    assert_eq!(git(&path, &["symbolic-ref", "--short", "HEAD"]), "agent/Builder.1");
    assert_eq!(git(&e.main, &["status", "--porcelain"]), "", "the main checkout is untouched");
    // The same list from inside, where it is the current one; and the way back.
    let inside = e.at(&path);
    let list = inside.list();
    assert_eq!((list.len(), list[0].current), (1, true));
    assert_eq!(inside.main_folder().unwrap(), e.main);
    assert_eq!(e.wt().main_folder(), Err(WorktreeError::NotOurs), "already in the main folder");
    // One agent, one branch; a second worktree from inside the first is not nested in it.
    assert_eq!(e.wt().create("Builder.1", None), Err(WorktreeError::BranchExists));
    let second = inside.create("two", Some("feature/two")).unwrap();
    assert!(!e.wt().folder_of(&second.id).unwrap().starts_with(&path));
    assert_eq!(e.wt().list().len(), 2);
}

#[test]
fn source_control_and_checkpoints_work_inside_a_linked_worktree() {
    let e = Env::new();
    let (_, path) = e.make("scm");
    let ws = e.ws(&path);
    let repo = Repo::open(&ws).unwrap();
    assert_eq!(repo.key(), Repo::open(&e.ws(&e.main)).unwrap().key(), "one key for all worktrees");
    fs::write(path.join("src/a.txt"), "two\n").unwrap();
    fs::write(path.join("new.txt"), "new\n").unwrap();
    let cp = Checkpoints::open(&ws, &e.data).unwrap();
    let c = cp.create("in worktree").unwrap();
    assert_eq!(c.branch, "agent/scm");
    // Stage, diff text, commit.
    repo.stage(&ws, Some("src/a.txt")).unwrap();
    assert_eq!(repo.staged_paths().unwrap(), ["src/a.txt"]);
    assert!(repo.staged_diff().unwrap().contains("+two"));
    assert_eq!(repo.head_text(&ws, "src/a.txt").unwrap(), "one\n");
    repo.commit("work in the worktree").unwrap();
    let st = repo.status(&ws).unwrap();
    assert_eq!((st.branch.as_str(), st.files.len()), ("agent/scm", 1));
    assert_eq!(repo.log().unwrap()[0].subject, "work in the worktree");
    assert_eq!(repo.head_text(&ws, ".git"), Err(ScmError::BadPath));
    // Restore: files and this branch go back; the main checkout and its branch do not move.
    let main_head = git(&e.main, &["rev-parse", "HEAD"]);
    fs::write(path.join("later.txt"), "x").unwrap();
    // A merge under way is seen although its files live in the worktree's own git folder.
    let own = PathBuf::from(git(&path, &["rev-parse", "--absolute-git-dir"]));
    fs::write(own.join("MERGE_HEAD"), &main_head).unwrap();
    assert_eq!(cp.restore(&c.id), Err(CheckpointError::Busy));
    fs::remove_file(own.join("MERGE_HEAD")).unwrap();
    cp.restore(&c.id).unwrap();
    assert_eq!(fs::read_to_string(path.join("src/a.txt")).unwrap(), "two\n");
    assert!(path.join("new.txt").exists() && !path.join("later.txt").exists());
    assert_eq!(git(&e.main, &["rev-parse", "HEAD"]), main_head);
    assert_eq!(git(&e.main, &["status", "--porcelain"]), "");
    // The main checkout's own branch has no such checkpoint.
    assert!(Checkpoints::open(&e.ws(&e.main), &e.data).unwrap().list().unwrap().is_empty());
}

#[test]
fn the_settings_check_covers_the_common_folder_and_worktree_settings() {
    let e = Env::new();
    let (_, path) = e.make("cfg");
    let ws = e.ws(&path);
    assert!(Repo::open(&ws).is_ok());
    let own = PathBuf::from(git(&path, &["rev-parse", "--absolute-git-dir"]));
    let evil = "[filter \"x\"]\n\tclean = touch pwned\n";
    for f in [own.join("config.worktree"), e.main.join(".git/config.worktree")] {
        fs::write(&f, evil).unwrap();
        assert_eq!(Repo::open(&ws).err(), Some(ScmError::Unsafe), "{f:?}");
        fs::remove_file(&f).unwrap();
    }
    let cfg = e.main.join(".git/config");
    let good = fs::read_to_string(&cfg).unwrap();
    for bad in [evil, "[extensions]\n\tworktreeConfig = true\n", "[core]\n\tworktree = /elsewhere\n"] {
        fs::write(&cfg, format!("{good}{bad}")).unwrap();
        assert_eq!(Repo::open(&ws).err(), Some(ScmError::Unsafe), "from the worktree: {bad}");
        assert_eq!(Repo::open(&e.ws(&e.main)).err(), Some(ScmError::Unsafe), "from the main folder: {bad}");
    }
    fs::write(&cfg, &good).unwrap();
    // SECURITY: a `.git` folder with a `commondir` file makes git read its settings from another place.
    let away = e.dir.join("away");
    fs::create_dir_all(&away).unwrap();
    fs::write(away.join("config"), evil).unwrap();
    fs::write(e.main.join(".git/commondir"), away.to_str().unwrap()).unwrap();
    assert_eq!(Repo::open(&e.ws(&e.main)).err(), Some(ScmError::Unsafe));
}

#[test]
fn a_folder_cannot_attach_itself_to_another_repository() {
    let e = Env::new();
    let (_, path) = e.make("victim");
    let theirs = fs::read_to_string(path.join(".git")).unwrap();
    let evil = e.dir.join("download");
    fs::create_dir_all(&evil).unwrap();
    let open = |dot: &str| {
        fs::write(evil.join(".git"), dot).unwrap();
        Repo::open(&e.ws(&evil)).err()
    };
    // The victim worktree's own git folder: it names the victim's `.git`, not this one.
    assert_eq!(open(&theirs), Some(ScmError::BadLink));
    // The main repository's git folder has no `commondir`, like a submodule's.
    assert_eq!(open(&format!("gitdir: {}\n", e.main.join(".git").display())), Some(ScmError::NotRepo));
    for bad in ["", "gitdir:\n", "nonsense\n", "gitdir: /nowhere\n", "gitdir: a\nb\n", "gitdir: \u{0}\n"] {
        assert_eq!(open(bad), Some(ScmError::BadLink), "{bad:?}");
    }
    assert_eq!(open(&"x".repeat(9000)), Some(ScmError::BadLink));
    // A git folder of its own that is not in `<common>/worktrees/` but claims the victim as its common folder.
    let own = evil.join("fake");
    fs::create_dir_all(&own).unwrap();
    fs::write(own.join("commondir"), e.main.join(".git").to_str().unwrap()).unwrap();
    fs::write(own.join("gitdir"), evil.join(".git").to_str().unwrap()).unwrap();
    assert_eq!(open("gitdir: fake\n"), Some(ScmError::BadLink));
    #[cfg(unix)]
    {
        fs::remove_file(evil.join(".git")).unwrap();
        std::os::unix::fs::symlink(e.main.join(".git"), evil.join(".git")).unwrap();
        assert_eq!(Repo::open(&e.ws(&evil)).err(), Some(ScmError::NotRepo), "a linked .git");
    }
}

#[test]
fn removal_shows_what_would_be_lost_and_needs_that_reports_token() {
    let e = Env::new();
    let (id, path) = e.make("lossy");
    let w = e.wt();
    fs::write(path.join("src/a.txt"), "edited\n").unwrap();
    fs::write(path.join("new.txt"), "x").unwrap();
    fs::write(path.join("secret.log"), "ignored").unwrap();
    fs::create_dir_all(path.join("build/deep")).unwrap();
    fs::write(path.join("build/deep/o.bin"), "ignored").unwrap();
    let r = w.report(&id).unwrap();
    assert_eq!((r.changed_total, r.ignored_total, r.commits_total, r.loose_total), (2, 2, 0, 0));
    assert_eq!(r.changed, ["src/a.txt", "new.txt"]);
    assert_eq!(r.ignored, ["build/", "secret.log"]);
    assert_eq!(w.remove(&id, None, false), Err(WorktreeError::NotConfirmed));
    assert_eq!(w.remove(&id, Some("0"), false), Err(WorktreeError::NotConfirmed));
    // Something new since the person looked: the old token is worth nothing.
    fs::write(path.join("newer.txt"), "y").unwrap();
    assert_eq!(w.remove(&id, Some(&r.token), false), Err(WorktreeError::NotConfirmed));
    assert!(path.join("newer.txt").exists());
    // Committed work on no other branch counts too; the branch keeps it.
    git(&path, &["add", "-A"]);
    git(&path, &["commit", "-q", "-m", "only here"]);
    let r = w.report(&id).unwrap();
    assert_eq!((r.changed_total, r.commits_total, r.loose_total), (0, 1, 0));
    assert_eq!(r.commits[0].subject, "only here");
    assert_eq!(w.remove(&id, None, false), Err(WorktreeError::NotConfirmed));
    // From inside the open worktree it is refused, even with the right token.
    assert_eq!(e.at(&path).remove(&id, Some(&r.token), false), Err(WorktreeError::Current));
    let tip = git(&path, &["rev-parse", "HEAD"]);
    assert_eq!(w.remove(&id, Some(&r.token), false), Ok(false));
    assert!(!path.exists() && w.list().is_empty());
    assert_eq!(git(&e.main, &["rev-parse", "agent/lossy"]), tip, "the branch is kept by default");
    assert_eq!(git(&e.main, &["worktree", "list"]).lines().count(), 1);
    assert_eq!(w.remove(&id, Some(&r.token), false), Err(WorktreeError::NotOurs), "gone");
}

#[test]
fn a_clean_worktree_goes_at_once_and_the_branch_only_when_asked() {
    let e = Env::new();
    let (id, path) = e.make("clean");
    assert!(!e.wt().report(&id).unwrap().loses_something());
    assert_eq!(e.wt().remove(&id, None, true), Ok(true));
    assert!(!path.exists());
    assert_eq!(git(&e.main, &["branch", "--list", "agent/*"]), "");
    // Work that was merged into another branch is not "only here".
    let (id, path) = e.make("merged");
    fs::write(path.join("m.txt"), "m").unwrap();
    git(&path, &["add", "-A"]);
    git(&path, &["commit", "-q", "-m", "m"]);
    assert_eq!(e.wt().report(&id).unwrap().commits_total, 1);
    git(&e.main, &["merge", "-q", "agent/merged"]);
    assert_eq!(e.wt().remove(&id, None, false), Ok(false));
    // Commits on a detached HEAD are on no branch: counted apart, because keeping the branch does not keep them.
    let (id, path) = e.make("loose");
    git(&path, &["checkout", "-q", "--detach"]);
    fs::write(path.join("l.txt"), "l").unwrap();
    git(&path, &["add", "-A"]);
    git(&path, &["commit", "-q", "-m", "loose"]);
    let r = e.wt().report(&id).unwrap();
    assert_eq!((r.commits_total, r.loose_total), (1, 1));
    assert_eq!(e.wt().remove(&id, None, false), Err(WorktreeError::NotConfirmed));
    // The folder was deleted by hand: it can still be finished, and git forgets it too.
    fs::remove_dir_all(&path).unwrap();
    assert_eq!(e.wt().list()[0].state, State::Missing);
    assert_eq!(e.wt().folder_of(&id), Err(WorktreeError::Damaged));
    assert_eq!(e.wt().remove(&id, None, false), Ok(false));
    assert_eq!(git(&e.main, &["worktree", "list"]).lines().count(), 1);
}

#[test]
fn only_worktrees_the_app_recorded_are_touched() {
    let e = Env::new();
    let (id, path) = e.make("mine");
    let base = path.parent().unwrap().to_path_buf();
    // The person's own worktree, even placed among the app's: no record, so it is neither listed nor removed.
    let own = base.join("own-00000000");
    git(&e.main, &["worktree", "add", "-q", "-b", "own", &plain(&own)]);
    assert_eq!(e.wt().list().len(), 1);
    assert_eq!(e.wt().remove("own-00000000", None, true), Err(WorktreeError::NotOurs));
    for bad in ["", "..", "../repo", "mine", "a/b-00000000", "-x-00000000", "x-0000000G", &"a".repeat(80)] {
        assert_eq!(e.wt().remove(bad, None, true), Err(WorktreeError::NotOurs), "{bad}");
        assert_eq!(e.wt().report(bad).err(), Some(WorktreeError::NotOurs), "{bad}");
        assert_eq!(e.wt().folder_of(bad), Err(WorktreeError::NotOurs), "{bad}");
    }
    // A record copied under another id, or with hostile fields, is ignored.
    let rec = fs::read_to_string(base.join(format!("{id}.json"))).unwrap();
    fs::write(base.join("own-00000000.json"), &rec).unwrap();
    assert_eq!(e.wt().remove("own-00000000", None, true), Err(WorktreeError::NotOurs));
    let hostile = rec.replace(&id, "own-00000000").replace("agent/mine", "--force");
    fs::write(base.join("own-00000000.json"), hostile).unwrap();
    assert_eq!(e.wt().remove("own-00000000", None, true), Err(WorktreeError::NotOurs));
    assert!(own.join("src/a.txt").exists());
    // The recorded folder was swapped for something else: never opened, reported on or removed.
    fs::remove_dir_all(&path).unwrap();
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("keep.txt"), "mine").unwrap();
    // With no `.git` entry it is what an interrupted removal leaves: listed in full, removed only with that token.
    assert_eq!(e.wt().list()[0].state, State::Leftover);
    assert_eq!(e.wt().remove(&id, None, true), Err(WorktreeError::NotConfirmed));
    assert!(path.join("keep.txt").exists());
    // With a `.git` entry that is not this repository's worktree it stays untouched.
    fs::write(path.join(".git"), "gitdir: /nowhere\n").unwrap();
    assert_eq!(e.wt().list()[0].state, State::Damaged);
    assert_eq!(e.wt().report(&id).err(), Some(WorktreeError::Damaged));
    assert_eq!(e.wt().remove(&id, None, true), Err(WorktreeError::Damaged));
    assert!(path.join("keep.txt").exists());
    #[cfg(unix)]
    {
        fs::remove_dir_all(&path).unwrap();
        std::os::unix::fs::symlink(&own, &path).unwrap();
        assert_eq!(e.wt().remove(&id, None, true), Err(WorktreeError::Damaged), "a link to a real worktree");
        assert!(own.join("src/a.txt").exists());
    }
}

#[test]
fn names_are_allow_listed_and_failures_leave_nothing_behind() {
    let long = "a".repeat(41);
    for bad in ["", "-f", ".x", "a b", "a/b", "a\nb", "ä", "a;rm", long.as_str()] {
        assert!(!name_ok(bad), "{bad:?}");
    }
    let deep = "a/".repeat(60) + "a";
    for bad in [
        "",
        "-b",
        "--force",
        "a//b",
        "/a",
        "a/",
        "a..b",
        "a.lock",
        "a.LOCK/b",
        ".a",
        "a/.b",
        "a.",
        "HEAD",
        "a b",
        "a~1",
        "a^",
        "a:b",
        "a?",
        "a*",
        "a[b",
        "a\\b",
        "@{-1}",
        "a\u{7f}",
        deep.as_str(),
    ] {
        assert!(!branch_ok(bad), "{bad:?}");
    }
    assert!(branch_ok("agent/Builder.1") && branch_ok("feature/x_y-z"));
    let e = Env::new();
    assert_eq!(e.wt().create("--force", None), Err(WorktreeError::BadName));
    assert_eq!(e.wt().create("x", Some("--detach")), Err(WorktreeError::BadBranch));
    // `agent` as a branch makes `agent/x` impossible: git fails, and folder, record and branch are gone again.
    git(&e.main, &["branch", "agent"]);
    assert_eq!(e.wt().create("x", None), Err(WorktreeError::Git(ScmError::Failed)));
    assert!(e.wt().list().is_empty());
    assert_eq!(git(&e.main, &["worktree", "list"]).lines().count(), 1);
    let left = fs::read_dir(e.data.join("agent-worktrees")).unwrap().flatten().next().unwrap().path();
    assert_eq!(fs::read_dir(left).unwrap().count(), 0);
    // A data folder inside the repository is refused.
    let inside = AgentWorktrees::open(&e.ws(&e.main), &e.main.join("data")).unwrap();
    assert_eq!(inside.create("y", None), Err(WorktreeError::InsideRepo));
    // No commit yet.
    let empty = e.dir.join("empty");
    fs::create_dir_all(&empty).unwrap();
    git(&empty, &["init", "-q"]);
    assert_eq!(e.at(&empty).create("z", None), Err(WorktreeError::NoHead));
}

#[test]
fn the_number_of_worktrees_is_capped() {
    let e = Env::new();
    for i in 0..MAX_WORKTREES {
        e.wt().create(&format!("a{i}"), None).unwrap();
    }
    assert_eq!(e.wt().create("more", None), Err(WorktreeError::TooMany));
}

// ---- SHP-4 overlap reports

fn own(h: &str) -> Vec<String> {
    vec![h.to_string()]
}

#[test]
fn plans_are_shared_by_the_worktrees_of_one_repository_only() {
    let e = Env::new();
    let (_, path) = e.make("bob");
    let ann = Plans::open(&e.ws(&e.main), &e.data, "agent:ann").unwrap();
    let bob = Plans::open(&e.ws(&path), &e.data, "agent:bob").unwrap();
    ann.announce("src", None).unwrap();
    ann.announce("./lib//x.rs", Some("Parser::next")).unwrap();
    let all = bob.all();
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|a| a.holder == "agent:ann" && a.tree_name == "repo"));
    let t = |p: &str, s: Option<&str>| (p.to_string(), s.map(str::to_string));
    let hits = |targets: &[(String, Option<String>)]| {
        overlap::overlaps(&all, &own("agent:bob"), targets)
            .iter()
            .map(|o| (o.other.plan.path.clone(), o.kind))
            .collect::<Vec<_>>()
    };
    assert_eq!(hits(&[t("src/a.txt", None)]), [("src".to_string(), Kind::Path)]);
    assert_eq!(hits(&[t("srcfoo/a.txt", None)]), [], "component prefix, not text prefix");
    assert_eq!(hits(&[t("moved/y.rs", Some("Parser::next"))]), [("lib/x.rs".to_string(), Kind::Symbol)]);
    assert_eq!(hits(&[t("moved/y.rs", Some("Parser::prev"))]), []);
    assert!(overlap::overlaps(&all, &own("agent:ann"), &[t("src", None)]).is_empty(), "never one's own");
    // Another repository has another store.
    let other = e.dir.join("other");
    e.init(&other);
    assert!(Plans::open(&e.ws(&other), &e.data, "agent:bob").unwrap().all().is_empty());
    // Withdraw one, clear the rest.
    ann.withdraw("src", None).unwrap();
    assert_eq!(bob.all().len(), 1);
    let a = bob.all()[0].clone();
    bob.clear(&a.holder, &a.tree).unwrap();
    assert!(bob.all().is_empty());
}

#[test]
fn the_staged_check_reports_and_never_blocks_the_commit() {
    let e = Env::new();
    let (_, path) = e.make("bob");
    Plans::open(&e.ws(&e.main), &e.data, "agent:ann").unwrap().announce("src", None).unwrap();
    let ws = e.ws(&path);
    let bob = Plans::open(&ws, &e.data, "agent:bob").unwrap();
    bob.announce("src/a.txt", None).unwrap();
    fs::write(path.join("src/a.txt"), "two\n").unwrap();
    fs::write(path.join("free.txt"), "x\n").unwrap();
    let repo = Repo::open(&ws).unwrap();
    assert!(overlap::staged(&ws, &bob.all(), &own("agent:bob")).unwrap().is_empty(), "nothing staged yet");
    repo.stage(&ws, None).unwrap();
    let o = overlap::staged(&ws, &bob.all(), &own("agent:bob")).unwrap();
    assert_eq!(o.len(), 1);
    assert_eq!((o[0].path.as_str(), o[0].other.holder.as_str(), o[0].kind), ("src/a.txt", "agent:ann", Kind::Path));
    assert!(repo.commit("goes through").is_ok(), "a hint, not a gate");
}

#[test]
fn hostile_plans_are_refused_and_damaged_files_do_not_hide_others() {
    let e = Env::new();
    let ws = e.ws(&e.main);
    assert_eq!(Plans::open(&ws, &e.data, "a b").err(), Some(OverlapError::BadHolder));
    let p = Plans::open(&ws, &e.data, "agent:ann").unwrap();
    for bad in ["../x", "/etc/passwd", "C:\\x", "a\nb"] {
        assert_eq!(p.announce(bad, None), Err(OverlapError::BadPath), "{bad:?}");
    }
    let long = "s".repeat(129);
    for bad in ["", "a b", "a\nb", "a\u{202e}b", long.as_str()] {
        assert_eq!(p.announce("x", Some(bad)), Err(OverlapError::BadSymbol), "{bad:?}");
    }
    assert_eq!(p.clear("../../x", "0"), Err(OverlapError::BadHolder));
    for i in 0..MAX_PLANS {
        p.announce(&format!("f{i}"), None).unwrap();
    }
    assert_eq!(p.announce("one-more", None), Err(OverlapError::Full));
    p.announce("f0", None).unwrap(); // renewing is not a new plan
    assert_eq!(p.all().len(), MAX_PLANS);
    // Files planted beside it: damaged, too large, a valid plan under a wrong name, an escaping path.
    let dir = fs::read_dir(e.data.join("overlap-plans")).unwrap().flatten().next().unwrap().path();
    let good_file = fs::read_dir(&dir).unwrap().flatten().next().unwrap().path();
    let good = fs::read_to_string(&good_file).unwrap();
    fs::write(dir.join("a.json"), "{not json").unwrap();
    fs::write(dir.join("b.json"), vec![b'x'; (1 << 20) + 1]).unwrap();
    fs::write(dir.join("c.json"), &good).unwrap();
    assert_eq!(p.all().len(), MAX_PLANS, "only the real file counts");
    fs::write(&good_file, good.replace("\"f1\"", "\"../f1\"")).unwrap();
    assert!(p.all().is_empty(), "a file with one bad path is not trusted at all");
    // Ended plans are gone.
    let at = good.find("\"announced_ms\":").unwrap() + 15;
    let ms = &good[at..at + 13];
    fs::write(&good_file, good.replace(&ms[..6], "100000")).unwrap();
    assert!(p.all().is_empty());
    assert!(!good_file.exists(), "and their file is cleaned up");
}

/// PC check SHP-PC-3, bug 2: on Windows a removal that met an open file left the folder without its `.git` link and
/// without git's registration, and the app then refused to touch it. The same state is made by hand here.
#[test]
fn what_an_interrupted_removal_left_can_be_finished() {
    let e = Env::new();
    let (id, path) = e.make("stuck");
    fs::write(path.join("src/new.txt"), "work").unwrap();
    git(&path, &["add", "-A"]);
    git(&path, &["commit", "-q", "-m", "kept on the branch"]);
    fs::write(path.join("open.txt"), "held open").unwrap();
    fs::create_dir_all(path.join("deep/er")).unwrap();
    fs::write(path.join("deep/er/x.txt"), "x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&e.main, path.join("link")).unwrap();
    // What git had done before it stopped: the link file and the registration are gone, some files remain.
    fs::remove_file(path.join(".git")).unwrap();
    fs::remove_file(path.join("src/a.txt")).unwrap();
    git(&e.main, &["worktree", "prune"]);
    assert_eq!(git(&e.main, &["worktree", "list"]).lines().count(), 1);

    let v = &e.wt().list()[0];
    assert_eq!(v.state, State::Leftover);
    assert_eq!(e.wt().folder_of(&id), Err(WorktreeError::Damaged), "it cannot be opened as a workspace");
    let r = e.wt().report(&id).unwrap();
    assert!(r.loses_something());
    assert!(r.changed.contains(&"open.txt".to_string()) && r.changed.contains(&"deep/er/x.txt".to_string()), "{r:?}");
    assert_eq!(r.commits_total, 1, "the branch's commit is still reported");
    assert_eq!(e.wt().remove(&id, None, false), Err(WorktreeError::NotConfirmed));
    // The list changed since the person looked: refused, nothing deleted.
    fs::write(path.join("late.txt"), "late").unwrap();
    assert_eq!(e.wt().remove(&id, Some(&r.token), false), Err(WorktreeError::NotConfirmed));
    assert!(path.join("open.txt").exists());
    let r = e.wt().report(&id).unwrap();
    assert_eq!(e.wt().remove(&id, Some(&r.token), false), Ok(false));
    assert!(!path.exists());
    assert!(e.main.join("src/a.txt").exists(), "SECURITY: a link inside is removed, never followed");
    assert!(e.wt().list().is_empty());
    assert_eq!(git(&e.main, &["log", "-1", "--format=%s", "agent/stuck"]), "kept on the branch");
}

/// The folder is moved aside and back before git removes anything; when that cannot be done, nothing changes.
#[test]
fn a_folder_that_cannot_be_moved_is_not_half_removed() {
    let e = Env::new();
    let (id, path) = e.make("busy");
    // Stands in for "a program holds a file open" (Windows), which cannot be made on every system: the sibling
    // name the check moves to is taken, so the check fails before git runs.
    let aside = path.parent().unwrap().join(format!("{id}.leaving"));
    fs::create_dir_all(&aside).unwrap();
    assert_eq!(e.wt().remove(&id, None, false), Err(WorktreeError::Io));
    assert!(path.join(".git").exists() && path.join("src/a.txt").exists(), "untouched");
    assert_eq!(e.wt().list()[0].state, State::Ready);
    fs::remove_dir(&aside).unwrap();
    assert_eq!(e.wt().remove(&id, None, false), Ok(false));
    assert!(!path.exists() && !aside.exists());
}

/// PC check SHP-PC-3, bug 1: a file whose path is longer than 260 characters.
#[test]
fn a_worktree_with_a_very_long_path_is_made_reported_and_removed() {
    let e = Env::new();
    let long = (0..6).map(|i| format!("{}{i}", "d".repeat(48))).collect::<Vec<_>>().join("/");
    fs::create_dir_all(e.main.join(&long)).unwrap();
    fs::write(e.main.join(&long).join("f.txt"), "deep\n").unwrap();
    git(&e.main, &["-c", "core.longpaths=true", "add", "-A"]);
    git(&e.main, &["-c", "core.longpaths=true", "commit", "-q", "-m", "long"]);
    let (id, path) = e.make("long");
    assert_eq!(fs::read_to_string(path.join(&long).join("f.txt")).unwrap(), "deep\n");
    fs::write(path.join(&long).join("g.txt"), "new").unwrap();
    let r = e.wt().report(&id).unwrap();
    assert_eq!(r.changed_total, 1);
    assert_eq!(e.wt().remove(&id, Some(&r.token), true), Ok(true));
    assert!(!path.exists());
}
