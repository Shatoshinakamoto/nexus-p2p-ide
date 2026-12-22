//! checkpoints.rs -- turn checkpoints of the open repository, kept as hidden Git refs (roadmap SHP-2,
//! docs/roadmap/SHEPRD-CONCEPTS-PLAN.md; docs/features/turn-checkpoints.md).
//!
//! Purpose: before and after each agent turn (or whenever the person asks) the IDE records the whole working tree --
//! tracked files with their unstaged edits AND untracked files that are not ignored -- as one Git commit that no branch
//! points at. The person can list them, diff two of them (or one against the files now), and restore one. This is
//! cheaper and wider than `mission_snapshot.rs` (which copies the files one mission touches): Git stores each file
//! once, and a checkpoint covers files the agent created or a shell command changed. Idea credited to Sheprd
//! (Apache-2.0, <https://github.com/sheprd-labs/sheprd>, docs only, no code copied; CREDITS.md).
//!
//! How: a private temporary index (`GIT_INDEX_FILE` in the IDE's data folder, never in the repository) is seeded from
//! `HEAD`, `git add -A` records the working tree into it, `write-tree` + `commit-tree` make the commit (parent `HEAD`),
//! and `update-ref` stores it under `refs/p2p-ide/checkpoints/<branch key>/<id>`. The newest `KEEP_PER_BRANCH` per
//! branch are kept. A restore first takes a checkpoint of the current state (so it can be undone), refuses while a
//! merge, rebase, cherry-pick or revert is in progress, refuses on another branch, then moves the branch back to the
//! commit the checkpoint was taken on, removes files that did not exist then, and writes the checkpoint's files.
//!
//! Inputs and trust boundaries:
//!   * the open folder's repository, opened through `scm::Repo` (its `.git/config` is checked and refused when it would
//!     run programs; git runs with hooks, fsmonitor, network protocols and auto-gc off);
//!   * the checkpoint id and label come from the webview (untrusted): the id must match `id_ok` (CWE-20), the label is
//!     cleaned and capped and goes to git on standard input only, never as an argument (CWE-88);
//!   * file names reported by git are untrusted and are re-checked by `Workspace::check_rel` before any removal
//!     (CWE-22, CWE-73); removals go through the workspace handle (cap-std, CWE-59).
//!
//! Security controls: CWE-367 (the person's index is never written while capturing; a restore saves the current state
//! first), CWE-400 (untracked file count and size caps before anything is hashed; output caps in `scm`), CWE-209 (fixed
//! error messages), NIST SI-7 (checkpoint commits are content-addressed), NIST CP-9/CP-10 (backup and recovery of the
//! working tree). Checkpoints are local refs: `git push` does not send `refs/p2p-ide/*` unless the person pushes them
//! by name. Untracked, not-ignored files (for example an unignored `.env`) ARE stored in the local object database;
//! see the feature page's limitations.
//!
//! Dependencies: std, serde, sha2 (branch key), getrandom (id suffix) -- all already in this crate.

use crate::scm::{Repo, ScmError};
use crate::workspace::Workspace;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Ref namespace for checkpoints. Not under `refs/heads` or `refs/tags`, so normal pushes and fetches ignore it.
pub const REF_PREFIX: &str = "refs/p2p-ide/checkpoints/";
/// Checkpoints kept per branch; older ones are deleted after each new checkpoint.
pub const KEEP_PER_BRANCH: usize = 50;
/// Most untracked, not-ignored files a checkpoint will record (CWE-400).
pub const MAX_UNTRACKED_FILES: usize = 20_000;
/// Largest single untracked file a checkpoint will record, in bytes (CWE-400).
pub const MAX_UNTRACKED_FILE_BYTES: u64 = 50 << 20;
/// Largest total of untracked bytes recorded per checkpoint (CWE-400).
pub const MAX_UNTRACKED_TOTAL_BYTES: u64 = 512 << 20;
/// Longest label kept, in characters.
pub const MAX_LABEL_CHARS: usize = 200;
/// Labels of the checkpoints the IDE takes by itself around an agent turn (only when the person switched them on).
pub const AUTO_TURN_START: &str = "agent turn start";
pub const AUTO_TURN_END: &str = "agent turn end";
/// Taken when the last proposed change was reviewed: that is when an agent turn's changes reach the disk.
pub const AUTO_REVIEWED: &str = "agent changes reviewed";
/// Automatic checkpoints beyond this many are pruned before any of the person's own.
pub const KEEP_AUTO: usize = 10;
/// First line of every checkpoint commit message; anything else under the ref prefix is ignored when listing.
const MAGIC: &str = "p2p-ide-checkpoint v1";

/// Why a checkpoint call failed. Messages are fixed text (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    /// A git step failed (see `scm::ScmError`).
    Git(ScmError),
    /// The repository has no commit yet (nothing to anchor a checkpoint to).
    NoHead,
    /// The id does not name a checkpoint of this repository.
    NotFound,
    /// The id is not in the allowed format.
    BadId,
    /// Too many or too large untracked files to record.
    TooLarge,
    /// A merge, rebase, cherry-pick or revert is in progress.
    Busy,
    /// The checkpoint was taken on another branch than the one checked out now.
    OtherBranch,
    /// The private temporary index could not be prepared.
    Io,
}

impl CheckpointError {
    /// A short, path-free message for the person.
    pub fn message(&self) -> &'static str {
        match self {
            CheckpointError::Git(e) => e.message(),
            CheckpointError::NoHead => "This repository has no commit yet, so there is nothing to checkpoint against.",
            CheckpointError::NotFound => "That checkpoint was not found.",
            CheckpointError::BadId => "That is not a checkpoint id.",
            CheckpointError::TooLarge => "Too many or too large new files to record in a checkpoint.",
            CheckpointError::Busy => "Finish or abort the merge, rebase, cherry-pick or revert first.",
            CheckpointError::OtherBranch => "That checkpoint was taken on another branch. Switch to it first.",
            CheckpointError::Io => "The checkpoint could not be prepared.",
        }
    }
}

impl From<ScmError> for CheckpointError {
    fn from(e: ScmError) -> Self {
        CheckpointError::Git(e)
    }
}

/// One checkpoint as the webview sees it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Checkpoint {
    /// `<13-digit unix millis>-<8 hex>`; sorts by time.
    pub id: String,
    /// The checkpoint commit (40 or 64 hex).
    pub commit: String,
    /// The commit `HEAD` pointed at when the checkpoint was taken.
    pub head: String,
    /// Branch name when it was taken (`(detached)` when none).
    pub branch: String,
    /// Cleaned label (`turn start`, `before restore`, a person's note ...).
    pub label: String,
    /// Unix milliseconds when it was taken.
    pub created_ms: u64,
}

/// Whether `id` has the checkpoint id format: 13 digits, `-`, 8 lowercase hex (CWE-20 allow-list).
pub fn id_ok(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 22
        && b[..13].iter().all(u8::is_ascii_digit)
        && b[13] == b'-'
        && b[14..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// Cleans a label: control characters become spaces, whitespace is collapsed, length capped (log-injection safe,
/// CWE-117).
pub fn clean_label(label: &str) -> String {
    let s: String = label.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let s: String = s.chars().take(MAX_LABEL_CHARS).collect();
    if s.is_empty() {
        "checkpoint".to_string()
    } else {
        s
    }
}

/// The ref folder for one branch: 16 hex of SHA-256 over the branch name, so no branch text reaches a ref name.
pub fn branch_key(branch: &str) -> String {
    Sha256::digest(branch.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn hex_ok(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn text(v: Vec<u8>) -> String {
    String::from_utf8_lossy(&v).trim().to_string()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// A private temporary index file in the IDE's data folder, removed on drop.
struct TempIndex(PathBuf);

impl TempIndex {
    fn new(data_dir: &Path) -> Result<TempIndex, CheckpointError> {
        let dir = data_dir.join("checkpoint-index");
        std::fs::create_dir_all(&dir).map_err(|_| CheckpointError::Io)?;
        let mut r = [0u8; 8];
        // SECURITY: an unguessable name from the OS CSPRNG, so another local process cannot pre-create it (CWE-377).
        getrandom::getrandom(&mut r).map_err(|_| CheckpointError::Io)?;
        let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
        Ok(TempIndex(dir.join(format!("index-{name}"))))
    }
}

impl Drop for TempIndex {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("lock"));
    }
}

/// Checkpoints of the repository open in one workspace.
pub struct Checkpoints {
    repo: Repo,
    ws: Workspace,
    data_dir: PathBuf,
}

impl Checkpoints {
    /// Opens the workspace's repository for checkpoints.
    ///
    /// * `ws` -- the open workspace; its root must hold a `.git` folder that passes `scm::check_config`.
    /// * `data_dir` -- the IDE's own data folder (temporary index files go in `checkpoint-index/` there).
    pub fn open(ws: &Workspace, data_dir: &Path) -> Result<Checkpoints, CheckpointError> {
        let repo = Repo::open(ws)?;
        Ok(Checkpoints { repo, ws: ws.clone(), data_dir: data_dir.to_path_buf() })
    }

    fn git(&self, args: &[&str]) -> Result<Vec<u8>, ScmError> {
        self.repo.run_env(args, None, &[])
    }

    fn git_idx(&self, idx: &TempIndex, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>, ScmError> {
        let env: [(&str, &OsStr); 1] = [("GIT_INDEX_FILE", idx.0.as_os_str())];
        self.repo.run_env(args, input, &env)
    }

    fn head(&self) -> Result<String, CheckpointError> {
        let h = text(self.git(&["rev-parse", "--verify", "-q", "HEAD^{commit}"]).map_err(|_| CheckpointError::NoHead)?);
        if hex_ok(&h) {
            Ok(h)
        } else {
            Err(CheckpointError::NoHead)
        }
    }

    fn branch(&self) -> String {
        match self.git(&["symbolic-ref", "-q", "--short", "HEAD"]) {
            Ok(b) => {
                let b = text(b);
                if b.is_empty() {
                    "(detached)".into()
                } else {
                    b
                }
            }
            Err(_) => "(detached)".into(),
        }
    }

    /// Checks the untracked, not-ignored files against the caps before git hashes any of them (CWE-400).
    fn check_untracked(&self) -> Result<(), CheckpointError> {
        let out = self.git(&["ls-files", "-z", "--others", "--exclude-standard"])?;
        let mut count = 0usize;
        let mut total = 0u64;
        for rel in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            count += 1;
            if count > MAX_UNTRACKED_FILES {
                return Err(CheckpointError::TooLarge);
            }
            let rel = String::from_utf8_lossy(rel);
            if self.ws.check_rel(&rel).is_err() {
                continue; // git will still record it; the size check only covers names we can safely stat.
            }
            if let Ok(m) = std::fs::symlink_metadata(self.ws.root().join(rel.as_ref())) {
                if m.is_file() {
                    if m.len() > MAX_UNTRACKED_FILE_BYTES {
                        return Err(CheckpointError::TooLarge);
                    }
                    total += m.len();
                    if total > MAX_UNTRACKED_TOTAL_BYTES {
                        return Err(CheckpointError::TooLarge);
                    }
                }
            }
        }
        Ok(())
    }

    /// Records the working tree as a tree object through a private index. Returns `(tree, head)`.
    fn snapshot_tree(&self) -> Result<(String, String), CheckpointError> {
        let head = self.head()?;
        self.check_untracked()?;
        let idx = TempIndex::new(&self.data_dir)?;
        // SECURITY: every write goes to the private index named by GIT_INDEX_FILE; the person's index is untouched.
        self.git_idx(&idx, &["read-tree", &head], None)?;
        self.git_idx(&idx, &["add", "-A", "--", "."], None)?;
        let tree = text(self.git_idx(&idx, &["write-tree"], None)?);
        if !hex_ok(&tree) {
            return Err(CheckpointError::Git(ScmError::Failed));
        }
        Ok((tree, head))
    }

    /// Takes a checkpoint of the working tree now.
    ///
    /// * `label` -- free text from the person or the agent loop (cleaned, capped).
    ///
    /// Returns the new checkpoint. Older checkpoints of the same branch beyond `KEEP_PER_BRANCH` are deleted.
    pub fn create(&self, label: &str) -> Result<Checkpoint, CheckpointError> {
        let (tree, head) = self.snapshot_tree()?;
        self.record(&tree, head, label)
    }

    /// Takes a checkpoint unless the newest one of this branch already records exactly the same files on the same
    /// commit (`Ok(None)`). Also `Ok(None)` when `cancel` was set while the files were being recorded: the caller
    /// stopped waiting, so the state may no longer be the one the label promises.
    ///
    /// Refused with `Busy` during a merge, rebase, cherry-pick or revert.
    pub fn create_if_changed(&self, label: &str, cancel: &AtomicBool) -> Result<Option<Checkpoint>, CheckpointError> {
        if self.in_progress()? {
            return Err(CheckpointError::Busy);
        }
        let (tree, head) = self.snapshot_tree()?;
        if let Some(last) = self.list()?.first() {
            let last_tree = text(self.git(&["rev-parse", "--verify", "-q", &format!("{}^{{tree}}", last.commit)])?);
            if last_tree == tree && last.head == head {
                return Ok(None);
            }
        }
        if cancel.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.record(&tree, head, label).map(Some)
    }

    /// Stores `tree` (taken on commit `head`) as a new checkpoint of the current branch and prunes old ones.
    fn record(&self, tree: &str, head: String, label: &str) -> Result<Checkpoint, CheckpointError> {
        let branch = self.branch();
        let label = clean_label(label);
        let created_ms = now_ms();
        let mut r = [0u8; 4];
        getrandom::getrandom(&mut r).map_err(|_| CheckpointError::Io)?;
        let id = format!("{created_ms:013}-{}", r.iter().map(|b| format!("{b:02x}")).collect::<String>());
        // The branch name and label go in the message on standard input, never on the command line (CWE-88).
        let msg = format!("{MAGIC}\n\nbranch: {}\nlabel: {label}\ncreated_ms: {created_ms}\n", clean_label(&branch));
        let ident: [(&str, &OsStr); 4] = [
            ("GIT_AUTHOR_NAME", OsStr::new("P2P-AI IDE checkpoint")),
            ("GIT_AUTHOR_EMAIL", OsStr::new("checkpoint@p2p-ide.invalid")),
            ("GIT_COMMITTER_NAME", OsStr::new("P2P-AI IDE checkpoint")),
            ("GIT_COMMITTER_EMAIL", OsStr::new("checkpoint@p2p-ide.invalid")),
        ];
        let commit =
            text(self.repo.run_env(&["commit-tree", tree, "-p", &head, "-F", "-"], Some(msg.as_bytes()), &ident)?);
        if !hex_ok(&commit) {
            return Err(CheckpointError::Git(ScmError::Failed));
        }
        let refname = format!("{REF_PREFIX}{}/{id}", branch_key(&branch));
        // `update-ref <ref> <new> ""` creates only: it fails if the ref already exists (no silent overwrite).
        self.git(&["update-ref", &refname, &commit, ""])?;
        self.prune(&branch)?;
        Ok(Checkpoint { id, commit, head, branch, label, created_ms })
    }

    fn prune(&self, branch: &str) -> Result<(), CheckpointError> {
        let mut list = self.list_branch_key(&branch_key(branch))?;
        while list.len() > KEEP_PER_BRANCH {
            // Newest first. Automatic ones go first, so many agent turns cannot push out the person's own checkpoints.
            let autos: Vec<usize> = (0..list.len()).filter(|i| is_auto(&list[*i].label)).collect();
            let oldest = if autos.len() > KEEP_AUTO { autos[autos.len() - 1] } else { list.len() - 1 };
            let c = list.remove(oldest);
            let refname = format!("{REF_PREFIX}{}/{}", branch_key(&c.branch), c.id);
            self.git(&["update-ref", "-d", &refname, &c.commit])?;
        }
        Ok(())
    }

    fn list_branch_key(&self, key: &str) -> Result<Vec<Checkpoint>, CheckpointError> {
        self.list_prefix(&format!("{REF_PREFIX}{key}/"))
    }

    /// Lists checkpoints under `prefix`, newest first. Entries that are not well-formed checkpoint commits are skipped.
    fn list_prefix(&self, prefix: &str) -> Result<Vec<Checkpoint>, CheckpointError> {
        // %00 separates fields, so no file or label text can forge a field boundary.
        let out =
            self.git(&["for-each-ref", "--format=%(refname)%00%(objectname)%00%(parent)%00%(contents)%00%00", prefix])?;
        let mut v = Vec::new();
        for rec in String::from_utf8_lossy(&out).split("\0\0") {
            let rec = rec.trim_start_matches('\n');
            let mut f = rec.splitn(4, '\0');
            let (Some(refname), Some(commit), Some(parent), Some(body)) = (f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            let id = refname.rsplit('/').next().unwrap_or("");
            if !id_ok(id) || !hex_ok(commit) || !hex_ok(parent) || !body.starts_with(MAGIC) {
                continue;
            }
            let field = |name: &str| {
                body.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(str::to_string)).unwrap_or_default()
            };
            v.push(Checkpoint {
                id: id.to_string(),
                commit: commit.to_string(),
                head: parent.to_string(),
                branch: field("branch"),
                label: field("label"),
                created_ms: field("created_ms").parse().unwrap_or(0),
            });
        }
        v.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(v)
    }

    /// Lists the checkpoints of the branch checked out now, newest first.
    pub fn list(&self) -> Result<Vec<Checkpoint>, CheckpointError> {
        self.list_branch_key(&branch_key(&self.branch()))
    }

    /// Lists the checkpoints of every branch, newest first.
    pub fn list_all(&self) -> Result<Vec<Checkpoint>, CheckpointError> {
        self.list_prefix(REF_PREFIX)
    }

    /// Finds one checkpoint by id on any branch.
    pub fn get(&self, id: &str) -> Result<Checkpoint, CheckpointError> {
        if !id_ok(id) {
            return Err(CheckpointError::BadId);
        }
        self.list_all()?.into_iter().find(|c| c.id == id).ok_or(CheckpointError::NotFound)
    }

    /// A unified diff from checkpoint `a` to checkpoint `b`, or to the working tree now when `b` is `None`.
    ///
    /// Security: external diff drivers and text conversion programs are off (`--no-ext-diff --no-textconv`), so a
    /// repository's attributes cannot make git run a program (CWE-829). Output is capped by `scm`.
    pub fn diff(&self, a: &str, b: Option<&str>) -> Result<String, CheckpointError> {
        let from = self.get(a)?;
        let to = match b {
            Some(id) => self.get(id)?.commit,
            None => self.snapshot_tree()?.0,
        };
        let out = self.git(&["diff", "--no-color", "--no-ext-diff", "--no-textconv", &from.commit, &to, "--"])?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Paths (relative, `/`-separated) whose content differs from `from` to `to`, with git's status letter.
    fn changed(&self, from: &str, to: &str) -> Result<Vec<(char, String)>, CheckpointError> {
        let out = self.git(&["diff-tree", "-r", "-z", "--no-renames", "--name-status", from, to])?;
        let mut parts = out.split(|b| *b == 0).filter(|p| !p.is_empty());
        let mut v = Vec::new();
        while let (Some(st), Some(path)) = (parts.next(), parts.next()) {
            let s = st.first().copied().unwrap_or(b'?') as char;
            v.push((s, String::from_utf8_lossy(path).into_owned()));
        }
        Ok(v)
    }

    fn in_progress(&self) -> Result<bool, CheckpointError> {
        let gitdir = text(self.git(&["rev-parse", "--absolute-git-dir"])?);
        let g = Path::new(&gitdir);
        Ok(["MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply"]
            .iter()
            .any(|n| g.join(n).exists()))
    }

    /// Restores the working tree to checkpoint `id`.
    ///
    /// Steps: refuse during a merge/rebase/cherry-pick/revert or on another branch; take a `before restore` checkpoint
    /// of the current state (returned, so the restore can be undone); move the branch back to the commit the checkpoint
    /// was taken on (`reset --hard`); remove files that exist now but not in the checkpoint; write the checkpoint's
    /// files through a private index (the person's index ends equal to that commit, i.e. unstaged).
    ///
    /// Precondition: the person confirmed in the UI (this call changes files and moves the branch).
    ///
    /// Security: every path git reports is re-checked with `Workspace::check_rel` and removed through the workspace
    /// handle (CWE-22, CWE-59); `checkout-index` writes only paths inside the repository's own tree (git refuses `..`
    /// and `.git` entries). The safety checkpoint is taken before anything changes (NIST CP-10).
    pub fn restore(&self, id: &str) -> Result<Checkpoint, CheckpointError> {
        let target = self.get(id)?;
        if self.in_progress()? {
            return Err(CheckpointError::Busy);
        }
        if target.branch != clean_label(&self.branch()) {
            return Err(CheckpointError::OtherBranch);
        }
        let safety = self.create(&format!("before restore of {id}"))?;
        // Files that exist now (in the safety snapshot) but not in the target are removed after the reset.
        let gone: Vec<String> = self
            .changed(&target.commit, &safety.commit)?
            .into_iter()
            .filter(|(s, _)| *s == 'A')
            .map(|(_, p)| p)
            .collect();
        self.git(&["reset", "--hard", "-q", &target.head])?;
        for rel in &gone {
            // SECURITY: git's path text is untrusted; refuse anything outside the allow-list (CWE-22).
            if self.ws.check_rel(rel).is_ok() {
                let _ = self.ws.remove_file(rel);
            }
        }
        let idx = TempIndex::new(&self.data_dir)?;
        self.git_idx(&idx, &["read-tree", &target.commit], None)?;
        self.git_idx(&idx, &["checkout-index", "-a", "-f"], None)?;
        Ok(safety)
    }
}

fn is_auto(label: &str) -> bool {
    [AUTO_TURN_START, AUTO_TURN_END, AUTO_REVIEWED].contains(&label)
}

/// The person's switch for one folder: `<data_dir>/checkpoint-auto/<folder key>` exists when it is on.
fn auto_file(data_dir: &Path, root: &Path) -> PathBuf {
    data_dir.join("checkpoint-auto").join(crate::projects::folder_key(root))
}

/// Whether the person switched automatic checkpoints on for this folder. Off by default and on any doubt.
///
/// Security: opt-in per folder, because a checkpoint copies untracked, not-ignored files (an unignored `.env`) into the
/// repository's local object store (CWE-538, NIST CM-7).
pub fn auto_enabled(data_dir: &Path, root: &Path) -> bool {
    crate::store::read_capped(&auto_file(data_dir, root), 16).is_ok_and(|b| b == b"on")
}

/// Stores the person's switch for this folder.
pub fn set_auto(data_dir: &Path, root: &Path, on: bool) -> Result<(), CheckpointError> {
    let f = auto_file(data_dir, root);
    if on { crate::store::write_atomic(&f, b"on") } else { crate::store::remove(&f) }.map_err(|_| CheckpointError::Io)
}

/// What an automatic checkpoint did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoOutcome {
    /// The person has not switched automatic checkpoints on for this folder.
    Off,
    Taken(Checkpoint),
    /// The newest checkpoint already holds these files, or the caller stopped waiting.
    Unchanged,
    /// Not possible now (no git repository, no commit yet, a merge under way, too many files, git failed). Never an
    /// error for the turn.
    Skipped,
}

/// Takes an automatic checkpoint if the person allowed it for this folder. Never fails.
///
/// * `label` -- one of the `AUTO_*` labels; * `cancel` -- set by a caller that stops waiting.
pub fn auto(ws: &Workspace, data_dir: &Path, label: &str, cancel: &AtomicBool) -> AutoOutcome {
    if !auto_enabled(data_dir, ws.root()) {
        return AutoOutcome::Off;
    }
    match Checkpoints::open(ws, data_dir).and_then(|c| c.create_if_changed(label, cancel)) {
        Ok(Some(c)) => AutoOutcome::Taken(c),
        Ok(None) => AutoOutcome::Unchanged,
        Err(_) => AutoOutcome::Skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn tmpdir(tag: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("p2pide-ckpt-{tag}-{}-{n}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let git = crate::scm::find_git(Path::new("/nonexistent")).expect("git on PATH");
        let o = Command::new(git)
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    /// A repository with one commit (a.txt, .gitignore ignoring *.log) and its data folder.
    fn repo(tag: &str) -> (PathBuf, PathBuf) {
        let d = tmpdir(tag);
        let data = tmpdir(&format!("{tag}-data"));
        git(&d, &["init", "-q", "-b", "main"]);
        std::fs::write(d.join("a.txt"), "one\n").unwrap();
        std::fs::write(d.join(".gitignore"), "*.log\n").unwrap();
        git(&d, &["add", "."]);
        git(&d, &["commit", "-q", "-m", "init"]);
        (d, data)
    }

    fn open(d: &Path, data: &Path) -> Checkpoints {
        Checkpoints::open(&Workspace::open(d).unwrap(), data).unwrap()
    }

    #[test]
    fn id_and_label_rules() {
        assert!(id_ok("1734000000000-0a1b2c3d"));
        assert!(!id_ok("1734000000000-0A1B2C3D"));
        assert!(!id_ok("../../heads/main"));
        assert!(!id_ok("1734000000000_0a1b2c3d"));
        assert_eq!(clean_label("a\nb\u{1b}[31m  c"), "a b [31m c");
        assert_eq!(clean_label(""), "checkpoint");
        assert_eq!(clean_label(&"x".repeat(500)).chars().count(), MAX_LABEL_CHARS);
        assert_eq!(branch_key("main").len(), 16);
    }

    #[test]
    fn create_records_untracked_but_not_ignored_and_leaves_index_alone() {
        let (d, data) = repo("create");
        std::fs::write(d.join("a.txt"), "two\n").unwrap();
        std::fs::write(d.join("new.txt"), "fresh\n").unwrap();
        std::fs::write(d.join("noise.log"), "ignored\n").unwrap();
        let before_status = git(&d, &["status", "--porcelain"]);
        let c = open(&d, &data).create("turn start").unwrap();
        assert_eq!(c.branch, "main");
        assert_eq!(c.label, "turn start");
        let files = git(&d, &["ls-tree", "-r", "--name-only", &c.commit]);
        assert!(files.contains("a.txt") && files.contains("new.txt"));
        assert!(!files.contains("noise.log"), "ignored files are not recorded");
        assert_eq!(git(&d, &["show", &format!("{}:a.txt", c.commit)]), "two\n");
        // SECURITY: the person's index and status are unchanged (CWE-367).
        assert_eq!(git(&d, &["status", "--porcelain"]), before_status);
        // Hidden ref, not a branch or tag.
        assert!(git(&d, &["branch", "--list"]).trim() == "* main");
        assert!(git(&d, &["for-each-ref", REF_PREFIX]).contains(&c.commit));
        // No temp index left behind.
        assert_eq!(std::fs::read_dir(data.join("checkpoint-index")).unwrap().count(), 0);
    }

    #[test]
    fn list_diff_and_restore_round_trip() {
        let (d, data) = repo("restore");
        let cp = open(&d, &data);
        std::fs::write(d.join("a.txt"), "two\n").unwrap();
        std::fs::write(d.join("keep.txt"), "untracked at checkpoint\n").unwrap();
        let first = cp.create("turn start").unwrap();
        // The "agent" edits, deletes, creates, and commits.
        std::fs::write(d.join("a.txt"), "three\n").unwrap();
        std::fs::remove_file(d.join("keep.txt")).unwrap();
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::write(d.join("src/later.rs"), "fn x() {}\n").unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-q", "-m", "agent work"]);
        std::fs::write(d.join("after.txt"), "untracked later\n").unwrap();
        let second = cp.create("turn end").unwrap();

        let list = cp.list().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, second.id, "newest first");

        let patch = cp.diff(&first.id, Some(&second.id)).unwrap();
        assert!(patch.contains("-two") && patch.contains("+three") && patch.contains("src/later.rs"));
        let now = cp.diff(&second.id, None).unwrap();
        assert!(now.is_empty(), "nothing changed since the second checkpoint");

        let safety = cp.restore(&first.id).unwrap();
        assert_eq!(std::fs::read_to_string(d.join("a.txt")).unwrap(), "two\n");
        assert_eq!(std::fs::read_to_string(d.join("keep.txt")).unwrap(), "untracked at checkpoint\n");
        assert!(!d.join("src/later.rs").exists(), "files created after the checkpoint are removed");
        assert!(!d.join("after.txt").exists());
        assert_eq!(git(&d, &["rev-parse", "HEAD"]).trim(), first.head, "branch moved back");
        // The restore can be undone from the safety checkpoint.
        cp.restore(&safety.id).unwrap();
        assert_eq!(std::fs::read_to_string(d.join("a.txt")).unwrap(), "three\n");
        assert!(d.join("src/later.rs").exists() && d.join("after.txt").exists());
        assert!(!d.join("keep.txt").exists());
    }

    #[test]
    fn restore_refuses_bad_ids_other_branches_and_merges() {
        let (d, data) = repo("refuse");
        let cp = open(&d, &data);
        assert_eq!(cp.restore("../../heads/main"), Err(CheckpointError::BadId));
        assert_eq!(cp.restore("1734000000000-00000000"), Err(CheckpointError::NotFound));
        let c = cp.create("x").unwrap();
        git(&d, &["checkout", "-q", "-b", "other"]);
        assert_eq!(cp.restore(&c.id), Err(CheckpointError::OtherBranch));
        git(&d, &["checkout", "-q", "main"]);
        let gitdir = d.join(".git");
        std::fs::write(gitdir.join("MERGE_HEAD"), format!("{}\n", c.head)).unwrap();
        assert_eq!(cp.restore(&c.id), Err(CheckpointError::Busy));
        std::fs::remove_file(gitdir.join("MERGE_HEAD")).unwrap();
        assert!(cp.restore(&c.id).is_ok());
    }

    #[test]
    fn keeps_newest_fifty_per_branch() {
        let (d, data) = repo("prune");
        let cp = open(&d, &data);
        let mut ids = Vec::new();
        for i in 0..(KEEP_PER_BRANCH + 3) {
            std::fs::write(d.join("a.txt"), format!("{i}\n")).unwrap();
            ids.push(cp.create(&format!("n{i}")).unwrap().id);
        }
        let list = cp.list().unwrap();
        assert_eq!(list.len(), KEEP_PER_BRANCH);
        assert_eq!(list[0].id, *ids.last().unwrap());
        assert!(!list.iter().any(|c| c.id == ids[0]), "oldest pruned");
    }

    #[test]
    fn automatic_checkpoints_are_opt_in_skip_unchanged_and_never_fail() {
        let (d, data) = repo("auto");
        let ws = Workspace::open(&d).unwrap();
        let go = AtomicBool::new(false);
        assert_eq!(auto(&ws, &data, AUTO_TURN_START, &go), AutoOutcome::Off, "off by default");
        assert!(open(&d, &data).list().unwrap().is_empty());
        set_auto(&data, ws.root(), true).unwrap();
        assert!(matches!(auto(&ws, &data, AUTO_TURN_START, &go), AutoOutcome::Taken(_)));
        assert_eq!(auto(&ws, &data, AUTO_TURN_END, &go), AutoOutcome::Unchanged, "no file changed");
        std::fs::write(d.join("a.txt"), "changed\n").unwrap();
        // A caller that stopped waiting gets no late, mislabelled checkpoint.
        assert_eq!(auto(&ws, &data, AUTO_TURN_START, &AtomicBool::new(true)), AutoOutcome::Unchanged);
        assert!(matches!(auto(&ws, &data, AUTO_TURN_END, &go), AutoOutcome::Taken(c) if c.label == AUTO_TURN_END));
        std::fs::write(d.join("a.txt"), "again\n").unwrap();
        let head = git(&d, &["rev-parse", "HEAD"]);
        std::fs::write(d.join(".git/MERGE_HEAD"), head).unwrap();
        assert_eq!(auto(&ws, &data, AUTO_TURN_END, &go), AutoOutcome::Skipped, "merge under way");
        std::fs::remove_file(d.join(".git/MERGE_HEAD")).unwrap();
        set_auto(&data, ws.root(), false).unwrap();
        assert_eq!(auto(&ws, &data, AUTO_TURN_END, &go), AutoOutcome::Off);
        assert_eq!(open(&d, &data).list().unwrap().len(), 2);
        // Not a git repository: skipped, not an error.
        let plain = tmpdir("auto-plain");
        let ws = Workspace::open(&plain).unwrap();
        assert!(!auto_enabled(&data, ws.root()), "the switch is per folder");
        set_auto(&data, ws.root(), true).unwrap();
        assert_eq!(auto(&ws, &data, AUTO_TURN_START, &go), AutoOutcome::Skipped);
    }

    #[test]
    fn automatic_checkpoints_do_not_push_out_the_persons_own() {
        let (d, data) = repo("autoprune");
        let cp = open(&d, &data);
        let mine = cp.create("mine").unwrap();
        for i in 0..(KEEP_PER_BRANCH + 2) {
            std::fs::write(d.join("a.txt"), format!("{i}\n")).unwrap();
            cp.create(AUTO_TURN_START).unwrap();
        }
        let list = cp.list().unwrap();
        assert_eq!(list.len(), KEEP_PER_BRANCH);
        assert!(list.iter().any(|c| c.id == mine.id), "the oldest is the person's own and stays");
    }

    #[test]
    fn refuses_repository_without_commit() {
        let d = tmpdir("nohead");
        let data = tmpdir("nohead-data");
        git(&d, &["init", "-q"]);
        std::fs::write(d.join("a.txt"), "x").unwrap();
        assert_eq!(open(&d, &data).create("x").unwrap_err(), CheckpointError::NoHead);
    }

    #[test]
    fn foreign_refs_under_prefix_are_ignored() {
        let (d, data) = repo("foreign");
        let head = git(&d, &["rev-parse", "HEAD"]).trim().to_string();
        // A ref someone planted under our prefix pointing at an ordinary commit is not listed.
        git(&d, &["update-ref", &format!("{REF_PREFIX}{}/1734000000000-deadbeef", branch_key("main")), &head]);
        assert!(open(&d, &data).list().unwrap().is_empty());
    }
}
