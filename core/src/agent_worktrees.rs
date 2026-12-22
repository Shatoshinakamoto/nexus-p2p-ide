//! agent_worktrees.rs -- one Git worktree and branch per agent (roadmap SHP-3, docs/roadmap/SHEPRD-CONCEPTS-PLAN.md;
//! docs/features/agent-worktrees.md).
//!
//! Purpose: two agents in one checkout step on each other's files. Here an agent gets its own checkout of the open
//! repository (a linked Git worktree on a new branch) under the app's data folder, never inside the repository. The
//! person can list them, open one as the current folder, go back, and finish one. Idea credited to Sheprd (Apache-2.0,
//! <https://github.com/sheprd-labs/sheprd>, docs only, no code copied; CREDITS.md).
//!
//! Layout: `<data>/agent-worktrees/<repository key>/<id>/` is the checkout, `<id>.json` beside it is the app's record of
//! having made it. One file per record, so two IDE windows never overwrite each other's records.
//!
//! Inputs and trust boundaries:
//!   * the open repository, through `scm::Repo` (settings checked; hooks, network, fsmonitor off);
//!   * agent name, branch name, id and confirmation token from the webview (untrusted, allow-listed here);
//!   * file names and commit texts from git (untrusted, returned as cleaned data);
//!   * record files (checked on load; a damaged one is ignored, so its folder is never removed by the app).
//!
//! Security controls:
//!   * Removal only of what the app recorded making: the folder's path is computed from the record's id, never read from
//!     the record or the webview, must not be a link, and must still be a worktree of this repository (CWE-22, CWE-59,
//!     CWE-73, NIST AC-6).
//!   * No silent loss: with uncommitted, untracked or ignored files, or commits on no other branch, removal needs the
//!     token of the report the person was shown; if anything changed since, the token no longer fits (CWE-367, NIST
//!     CP-9). The branch stays unless the person asks for its deletion.
//!   * Arguments are a list, names cannot start with `-` (CWE-78, CWE-88); counts, sizes and time are capped (CWE-400).
//!   * Git LFS files stay pointers in a new worktree, because fetching them would let the repository's `.lfsconfig` choose
//!     a network address (CWE-918).
//!
//! Dependencies: std, serde, serde_json, sha2 -- already in this crate.

use crate::scm::{parse_log, parse_status, Commit, Repo, ScmError};
use crate::store::{self, StoreError};
use crate::workspace::{version_of, Workspace};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Most agent worktrees per repository.
pub const MAX_WORKTREES: usize = 32;
/// Longest agent name and branch name, in bytes.
pub const MAX_NAME: usize = 40;
pub const MAX_BRANCH: usize = 100;
/// Most file names and commits shown per list of a removal report (the totals are always given).
pub const MAX_SHOWN: usize = 50;
/// Time allowed for creating or removing one checkout.
const SLOW_GIT: Duration = Duration::from_secs(600);
/// Largest record file.
const MAX_RECORD: u64 = 4 << 10;
const SCHEMA: &str = "p2p-ide-agent-worktree/v1";

/// Why a call failed. Messages are fixed text (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeError {
    Git(ScmError),
    BadName,
    BadBranch,
    BranchExists,
    NoHead,
    TooMany,
    /// The app's data folder lies inside the repository.
    InsideRepo,
    /// No record of the app making this worktree.
    NotOurs,
    /// The folder of a recorded worktree is there but is no longer that worktree.
    Damaged,
    /// It is the folder open now.
    Current,
    /// Something would be lost and the token does not fit what would be lost now.
    NotConfirmed,
    /// The folder cannot be moved right now: a program has a file in it open (Windows). Nothing was changed.
    Busy,
    Io,
}

impl WorktreeError {
    /// A short, path-free message for the person.
    pub fn message(&self) -> &'static str {
        match self {
            WorktreeError::Git(e) => e.message(),
            WorktreeError::BadName => {
                "use 1 to 40 letters, digits, dots, dashes or underscores for the agent's name, starting with a letter or digit"
            }
            WorktreeError::BadBranch => "that branch name is not allowed",
            WorktreeError::BranchExists => "that branch already exists; choose another name",
            WorktreeError::NoHead => "make a first commit before adding a worktree",
            WorktreeError::TooMany => "this repository already has 32 agent worktrees; finish one first",
            WorktreeError::InsideRepo => "the app's data folder is inside this repository, so no worktree is made there",
            WorktreeError::NotOurs => "this app did not make that worktree",
            WorktreeError::Damaged => {
                "that folder is no longer the worktree the app made, so the app does not touch it; check it by hand"
            }
            WorktreeError::Current => "that worktree is open now; go back to the main folder first",
            WorktreeError::NotConfirmed => "it holds work that would be lost, or it changed since you looked; look again",
            WorktreeError::Busy => {
                "a file in that worktree is open in another program; close it and try again (nothing was changed)"
            }
            WorktreeError::Io => "the worktree's folder or record could not be written",
        }
    }
}

impl From<ScmError> for WorktreeError {
    fn from(e: ScmError) -> Self {
        WorktreeError::Git(e)
    }
}

impl From<StoreError> for WorktreeError {
    fn from(_: StoreError) -> Self {
        WorktreeError::Io
    }
}

/// Whether an agent name is allowed (CWE-20): 1..=40 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit.
pub fn name_ok(n: &str) -> bool {
    n.len() <= MAX_NAME
        && n.starts_with(|c: char| c.is_ascii_alphanumeric())
        && n.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Whether a branch name is allowed: `/`-separated parts, each like an agent name, without `..` and not ending in `.` or
/// `.lock`. Stricter than git's own rule (which is checked as well), so a name is never an option, a glob or a revision
/// expression (CWE-88).
pub fn branch_ok(b: &str) -> bool {
    b.len() <= MAX_BRANCH
        && b != "HEAD"
        && b.split('/').all(|p| {
            p.starts_with(|c: char| c.is_ascii_alphanumeric())
                && p.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
                && !p.contains("..")
                && !p.ends_with('.')
                && !p.to_ascii_lowercase().ends_with(".lock")
        })
}

/// Whether an id has the form this module makes: `[a-z0-9-]`, then `-` and 8 hex; at most 33 bytes.
pub fn id_ok(id: &str) -> bool {
    let Some((slug, hex)) = id.rsplit_once('-') else { return false };
    (1..=24).contains(&slug.len())
        && !slug.starts_with('-')
        && slug.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && hex.len() == 8
        && hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The app's record of one worktree it made. It holds no path: the folder follows from the id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub schema: String,
    pub id: String,
    pub agent: String,
    pub branch: String,
    /// The commit the branch started at.
    pub base: String,
    pub created_ms: u64,
}

/// Whether a recorded worktree is usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ready,
    /// The folder is gone (deleted outside the app); it can still be finished.
    Missing,
    /// The folder is something else now, or git refuses it.
    Damaged,
    /// What an interrupted removal left behind: a real folder at the worktree's place with no `.git` entry any more
    /// (for example a file was open in another program on Windows). It can be finished: the rest is listed and deleted.
    Leftover,
}

/// One worktree as the webview sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct View {
    pub id: String,
    pub agent: String,
    pub branch: String,
    pub created_ms: u64,
    pub state: State,
    /// It is the folder open now.
    pub current: bool,
}

/// What removing a worktree would lose, as shown to the person before the second click.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub id: String,
    pub branch: String,
    /// Changed and new files that are not committed (first `MAX_SHOWN`).
    pub changed: Vec<String>,
    pub changed_total: usize,
    /// Files git ignores (whole folders where everything is ignored), for example `.env` or build output.
    pub ignored: Vec<String>,
    pub ignored_total: usize,
    /// Commits on no other branch, newest first (first `MAX_SHOWN`). They stay on `branch` unless it is deleted too.
    pub commits: Vec<Commit>,
    pub commits_total: usize,
    /// How many of those are on no branch at all (made on a detached HEAD): lost with the worktree in any case.
    pub loose_total: usize,
    /// Confirms exactly this report.
    pub token: String,
}

impl Report {
    /// Whether removal needs the person's confirmation.
    pub fn loses_something(&self) -> bool {
        self.changed_total + self.ignored_total + self.commits_total + self.loose_total > 0
    }
}

fn text(v: Vec<u8>) -> String {
    String::from_utf8_lossy(&v).trim().to_string()
}

/// A cleaned file name for display (untrusted; no control characters, at most 300 characters).
fn shown(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).chars().filter(|c| !c.is_control()).take(300).collect()
}

/// Git on Windows refuses paths over 260 characters unless told otherwise, whatever the person's own setting is
/// (PC check SHP-PC-3). Harmless elsewhere.
const LONG: [&str; 2] = ["-c", "core.longpaths=true"];

/// `LONG` in front of `args`.
fn long<'a>(args: &[&'a str]) -> Vec<&'a str> {
    LONG.iter().copied().chain(args.iter().copied()).collect()
}

/// Most entries looked at when listing what an interrupted removal left behind (resource cap, CWE-400).
const MAX_LEFT: usize = 200_000;

/// The files still in a leftover folder, as `/`-separated relative names, sorted. Links are listed, never followed
/// (CWE-59). `None` when there are more than `MAX_LEFT` entries or the folder cannot be read.
fn left_files(root: &Path) -> Option<Vec<String>> {
    let (mut out, mut todo, mut seen) = (vec![], vec![PathBuf::new()], 0usize);
    while let Some(rel) = todo.pop() {
        for e in std::fs::read_dir(root.join(&rel)).ok()? {
            let e = e.ok()?;
            seen += 1;
            if seen > MAX_LEFT {
                return None;
            }
            let r = rel.join(e.file_name());
            // file_type() does not follow a link, so a linked folder is listed as one entry and not walked.
            if e.file_type().ok()?.is_dir() {
                todo.push(r);
            } else {
                out.push(r.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    Some(out)
}

/// The path as a git argument. Windows' `\\?\` prefix is dropped because git does not take it.
fn arg(p: &Path) -> Result<String, WorktreeError> {
    let s = p.to_str().ok_or(WorktreeError::Io)?;
    Ok(s.strip_prefix(r"\\?\").unwrap_or(s).to_string())
}

/// The agent worktrees of the repository open in one workspace (its main checkout or any of its worktrees).
pub struct AgentWorktrees {
    repo: Repo,
    /// `<data>/agent-worktrees/<repository key>`; canonical, so it can be compared with real paths.
    dir: PathBuf,
}

impl AgentWorktrees {
    /// Opens the workspace's repository. * `data_dir` -- the app's own data folder.
    pub fn open(ws: &Workspace, data_dir: &Path) -> Result<AgentWorktrees, WorktreeError> {
        let repo = Repo::open(ws)?;
        let dir = data_dir.join("agent-worktrees").join(repo.key());
        store::ensure_dir(&dir)?;
        let dir = std::fs::canonicalize(dir).map_err(|_| WorktreeError::Io)?;
        Ok(AgentWorktrees { repo, dir })
    }

    fn record_file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// The app's record of `id`; `NotOurs` when there is none or it does not check out (fail closed).
    fn record(&self, id: &str) -> Result<Record, WorktreeError> {
        if !id_ok(id) {
            return Err(WorktreeError::NotOurs);
        }
        let b = store::read_capped(&self.record_file(id), MAX_RECORD).map_err(|_| WorktreeError::NotOurs)?;
        let r: Record = serde_json::from_slice(&b).map_err(|_| WorktreeError::NotOurs)?;
        let ok = r.schema == SCHEMA && r.id == id && name_ok(&r.agent) && branch_ok(&r.branch);
        if ok {
            Ok(r)
        } else {
            Err(WorktreeError::NotOurs)
        }
    }

    fn records(&self) -> Vec<Record> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return vec![] };
        let mut v: Vec<Record> = rd
            .take(MAX_WORKTREES * 8)
            .flatten()
            .filter_map(|e| self.record(e.file_name().to_str()?.strip_suffix(".json")?).ok())
            .collect();
        v.sort_by(|a, b| (a.created_ms, &a.id).cmp(&(b.created_ms, &b.id)));
        v
    }

    /// The folder of a recorded worktree and, when it is ready, its repository.
    ///
    /// Security: the folder must be a real folder at exactly the computed place (not a link, CWE-59) and a worktree of
    /// this same repository, with the settings check of `Repo::open`.
    fn folder(&self, id: &str) -> (PathBuf, State, Option<(Workspace, Repo)>) {
        let path = self.dir.join(id);
        if std::fs::symlink_metadata(&path).is_err() {
            return (path, State::Missing, None);
        }
        let real = std::fs::canonicalize(&path).is_ok_and(|p| p == path);
        let open = if real { Workspace::open(&path).ok() } else { None };
        let open = open.and_then(|ws| Repo::open(&ws).ok().map(|r| (ws, r)));
        match open.filter(|(_, r)| r.common_dir() == self.repo.common_dir()) {
            Some(o) => (path, State::Ready, Some(o)),
            // A real folder (not a link) at exactly our place with no `.git` entry at all is what a removal that
            // git could not finish leaves behind. Anything else stays untouched.
            None if real && std::fs::symlink_metadata(path.join(".git")).is_err() => (path, State::Leftover, None),
            None => (path, State::Damaged, None),
        }
    }

    fn commit_of(repo: &Repo, rev: &str) -> Option<String> {
        let h = text(repo.run_env(&["rev-parse", "--verify", "-q", &format!("{rev}^{{commit}}")], None, &[]).ok()?);
        ((h.len() == 40 || h.len() == 64) && h.bytes().all(|c| c.is_ascii_hexdigit())).then_some(h)
    }

    /// Makes a worktree for `agent` at the open folder's current commit, on a new branch.
    ///
    /// * `agent` -- see [`name_ok`]; * `branch` -- see [`branch_ok`], default `agent/<agent>`; it must not exist yet.
    ///
    /// Uncommitted changes of the open folder are not carried over. If git fails, what it left is removed again.
    pub fn create(&self, agent: &str, branch: Option<&str>) -> Result<View, WorktreeError> {
        if !name_ok(agent) {
            return Err(WorktreeError::BadName);
        }
        let branch = branch.map_or_else(|| format!("agent/{agent}"), str::to_string);
        if !branch_ok(&branch) {
            return Err(WorktreeError::BadBranch);
        }
        // Never inside the repository, whatever the data folder is (its files would show up as changes there).
        let inside = |root: &Path| self.dir.starts_with(root);
        if self.repo.main_root().is_some_and(|m| inside(&m)) || inside(self.repo.root()) {
            return Err(WorktreeError::InsideRepo);
        }
        if self.records().len() >= MAX_WORKTREES {
            return Err(WorktreeError::TooMany);
        }
        let base = Self::commit_of(&self.repo, "HEAD").ok_or(WorktreeError::NoHead)?;
        let full = format!("refs/heads/{branch}");
        self.repo.run_env(&["check-ref-format", &full], None, &[]).map_err(|_| WorktreeError::BadBranch)?;
        if self.repo.run_env(&["show-ref", "--verify", "--quiet", &full], None, &[]).is_ok() {
            return Err(WorktreeError::BranchExists);
        }
        let slug: String = agent
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .take(24)
            .collect();
        let id = format!("{slug}-{}", &store::random_id()[..8]);
        let path = self.dir.join(&id);
        let created_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let rec = Record { schema: SCHEMA.into(), id: id.clone(), agent: agent.into(), branch, base, created_ms };
        // The record comes first, so a crash in the next step never leaves a worktree the app cannot remove.
        store::write_atomic(&self.record_file(&id), &serde_json::to_vec(&rec).map_err(|_| WorktreeError::Io)?)?;
        let slow = self.repo.with_timeout(SLOW_GIT);
        let dest = arg(&path)?;
        // SECURITY: LFS files stay pointers: their address could come from the repository itself (CWE-918).
        let env = [("GIT_LFS_SKIP_SMUDGE", OsStr::new("1"))];
        let add = ["worktree", "add", "-q", "--no-track", "-b", &rec.branch, "--", &dest, &rec.base];
        let made = slow.run_env(&long(&add), None, &env).map_err(WorktreeError::Git);
        let ready = made.and_then(|_| match self.folder(&id) {
            (_, State::Ready, _) => Ok(()),
            _ => Err(WorktreeError::Damaged),
        });
        if let Err(e) = ready {
            // Two --force: a killed `worktree add` leaves its worktree locked. The branch goes only if it still is at
            // the commit it was made at.
            let _ = slow.run_env(&long(&["worktree", "remove", "--force", "--force", "--", &dest]), None, &[]);
            let _ = self.repo.run_env(&["update-ref", "-d", &full, &rec.base], None, &[]);
            if std::fs::symlink_metadata(&path).is_err() {
                store::remove(&self.record_file(&id))?;
            }
            return Err(e);
        }
        Ok(self.view(&rec))
    }

    fn view(&self, r: &Record) -> View {
        let (path, state, _) = self.folder(&r.id);
        View {
            id: r.id.clone(),
            agent: r.agent.clone(),
            branch: r.branch.clone(),
            created_ms: r.created_ms,
            state,
            current: path == self.repo.root(),
        }
    }

    /// The worktrees the app made for this repository, oldest first.
    pub fn list(&self) -> Vec<View> {
        self.records().iter().map(|r| self.view(r)).collect()
    }

    /// The folder of worktree `id`, to open as the workspace.
    pub fn folder_of(&self, id: &str) -> Result<PathBuf, WorktreeError> {
        self.record(id)?;
        match self.folder(id) {
            (path, State::Ready, _) => Ok(path),
            _ => Err(WorktreeError::Damaged),
        }
    }

    /// The repository's main folder, to go back to. Only from a worktree the app made: the person started there.
    pub fn main_folder(&self) -> Result<PathBuf, WorktreeError> {
        if !self.list().iter().any(|v| v.current) {
            return Err(WorktreeError::NotOurs);
        }
        let main = self.repo.main_root().ok_or(WorktreeError::NotOurs)?;
        let repo = Repo::open(&Workspace::open(&main).map_err(|_| WorktreeError::Io)?)?;
        if repo.common_dir() == self.repo.common_dir() {
            Ok(main)
        } else {
            Err(WorktreeError::NotOurs)
        }
    }

    /// What removing worktree `id` would lose right now.
    pub fn report(&self, id: &str) -> Result<Report, WorktreeError> {
        let rec = self.record(id)?;
        let (_, state, open) = self.folder(id);
        if state == State::Damaged {
            return Err(WorktreeError::Damaged);
        }
        let (mut status, mut ignored, mut head) = (vec![], vec![], None);
        let mut changed = vec![];
        if let Some((ws, wt)) = &open {
            let st =
                ["status", "--porcelain=v2", "-z", "--no-renames", "--untracked-files=all", "--ignore-submodules=none"];
            status = wt.run_env(&long(&st), None, &[])?;
            changed = parse_status(&status, |p| ws.check_rel(p).is_ok()).files;
            let ig = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"];
            ignored = wt.run_env(&long(&ig), None, &[])?;
            head = Self::commit_of(wt, "HEAD");
        }
        // Leftover: git no longer knows the folder, so every file still in it counts as not committed.
        let mut left = None;
        if state == State::Leftover {
            let files = left_files(&self.dir.join(id)).ok_or(WorktreeError::Io)?;
            status = files.join("\0").into_bytes();
            left = Some(files);
        }
        let names: Vec<&[u8]> = ignored.split(|b| *b == 0).filter(|r| !r.is_empty()).collect();
        let tip = Self::commit_of(&self.repo, &format!("refs/heads/{}", rec.branch));
        let tips: Vec<&str> = [&head, &tip].into_iter().flatten().map(String::as_str).collect();
        // Reachable from the worktree or its branch, but from no other local or remote-tracking branch.
        let except = format!("--exclude={}", rec.branch);
        let only: [&str; 4] = ["--not", &except, "--branches", "--remotes"];
        let (mut commits, mut commits_total, mut loose_total) = (vec![], 0, 0);
        if !tips.is_empty() {
            let count = |args: Vec<&str>| -> Result<usize, WorktreeError> {
                text(self.repo.run_env(&args, None, &[])?).parse().map_err(|_| WorktreeError::Git(ScmError::Failed))
            };
            commits_total = count([&["rev-list", "--count"], &tips[..], &only[..]].concat())?;
            let n = format!("-n{MAX_SHOWN}");
            let log = ["log", &n, "--no-show-signature", "--format=%h%x1f%s%x1f%an%x1f%at%x1e"];
            commits = parse_log(&self.repo.run_env(&[&log[..], &tips[..], &only[..]].concat(), None, &[])?);
            if let Some(h) = &head {
                loose_total = count(vec!["rev-list", "--count", h, "--not", "--branches", "--remotes"])?;
            }
        }
        // The token covers the full lists, not only what is shown.
        let mut all = format!("{id}\0{head:?}\0{tip:?}\0{commits_total}\0{loose_total}\0").into_bytes();
        all.extend_from_slice(version_of(&status).as_bytes());
        all.extend_from_slice(version_of(&ignored).as_bytes());
        Ok(Report {
            id: rec.id,
            branch: rec.branch,
            changed_total: left.as_ref().map_or(changed.len(), Vec::len),
            changed: match left {
                Some(l) => l.iter().take(MAX_SHOWN).map(|n| shown(n.as_bytes())).collect(),
                None => changed.into_iter().take(MAX_SHOWN).map(|f| shown(f.rel.as_bytes())).collect(),
            },
            ignored_total: names.len(),
            ignored: names.iter().take(MAX_SHOWN).map(|n| shown(n)).collect(),
            commits,
            commits_total,
            loose_total,
            token: version_of(&all),
        })
    }

    /// Checks that nothing holds the folder, by moving it to a sibling name and back.
    ///
    /// Why: on Windows `git worktree remove` deletes the `.git` link and part of the files before it meets a file that
    /// another program has open, and then stops (PC check SHP-PC-3). A folder with an open file cannot be renamed
    /// there, so this fails first and changes nothing. On other systems the move always works.
    ///
    /// Security: both names are `<our canonical data folder>/<checked id>[.leaving]`; the sibling must not exist
    /// (nothing is replaced), and an id holds no dot at all (`id_ok`),
    /// so the sibling name cannot be another worktree or a record file (`.json`).
    fn movable(&self, path: &Path, id: &str) -> Result<(), WorktreeError> {
        let aside = self.dir.join(format!("{id}.leaving"));
        if std::fs::symlink_metadata(&aside).is_ok() {
            return Err(WorktreeError::Io);
        }
        std::fs::rename(path, &aside).map_err(|_| WorktreeError::Busy)?;
        // Moving back can only fail if something took the name in between; then the folder stays under the sibling
        // name with all its files, and the error says the folder could not be written.
        std::fs::rename(&aside, path).map_err(|_| WorktreeError::Io)
    }

    /// Removes worktree `id`; returns whether its branch was deleted too.
    ///
    /// * `token` -- from the [`Report`] the person was shown; needed when something would be lost.
    /// * `delete_branch` -- also delete the branch the app made for it (git still refuses if it is checked out elsewhere).
    ///
    /// Precondition: the person confirmed in the UI.
    pub fn remove(&self, id: &str, token: Option<&str>, delete_branch: bool) -> Result<bool, WorktreeError> {
        let rec = self.record(id)?;
        let (path, state, _) = self.folder(id);
        if path == self.repo.root() {
            return Err(WorktreeError::Current);
        }
        let now = self.report(id)?;
        // A wrong token is refused also when nothing would be lost now: the person looked at something else.
        if token.map_or(now.loses_something(), |t| t != now.token) {
            return Err(WorktreeError::NotConfirmed);
        }
        let dest = arg(&path)?;
        let slow = self.repo.with_timeout(SLOW_GIT);
        if state == State::Leftover {
            // Git has let go of this folder already. SECURITY: `path` is `<our canonical data folder>/<checked id>`,
            // a real folder and not a link (checked in `folder`), and remove_dir_all does not follow links inside it
            // (CWE-59, CWE-22). The person confirmed the list of what is in it.
            std::fs::remove_dir_all(&path).map_err(|_| WorktreeError::Busy)?;
            let _ = slow.run_env(&["worktree", "prune"], None, &[]);
        } else {
            if state == State::Ready {
                self.movable(&path, id)?;
            }
            let mut args = vec!["worktree", "remove"];
            // Without --force git checks once more that nothing is uncommitted.
            if now.changed_total > 0 {
                args.push("--force");
            }
            args.extend(["--", &dest]);
            slow.run_env(&long(&args), None, &[])?;
        }
        store::remove(&self.record_file(id))?;
        Ok(delete_branch && self.repo.run_env(&["branch", "-q", "-D", "--", &rec.branch], None, &[]).is_ok())
    }
}
