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
//! `HEAD`, `git add -u` plus a filtered list of new files record the working tree into it, `write-tree` + `commit-tree`
//! make the commit (parent `HEAD`), and `update-ref` stores it under `refs/p2p-ide/checkpoints/<branch key>/<id>`. The
//! newest `KEEP_PER_BRANCH` per branch are kept. A restore first takes a checkpoint of the current state (so it can be
//! undone), refuses while a merge, rebase, cherry-pick or revert is in progress, refuses on another branch, then moves
//! the branch back to the commit the checkpoint was taken on, removes files that did not exist then, and writes the
//! checkpoint's files.
//!
//! Likely secret files ([`likely_secret`]: `.env`, private keys, credentials files ...) that git does not track are left
//! out of every checkpoint unless the person names them for one checkpoint, and the checkpoint records which ones. The
//! rule that keeps this safe: **a restore never changes or removes a file whose content the safety checkpoint does not
//! hold, and never removes a likely secret file** ([`Checkpoints::restore`]).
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
//! by name. CWE-538 / CWE-312: likely secrets are never hashed into the object database unless the person chose them; the
//! list goes by name only, so a password in any other untracked file is still stored (feature page, limitations).
//!
//! Dependencies: std, serde, serde_json (file names in the record), sha2 (branch key), getrandom (id suffix) -- all
//! already in this crate.

use crate::scm::{Repo, ScmError};
use crate::workspace::Workspace;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Ref namespace for checkpoints. Not under `refs/heads` or `refs/tags`, so normal pushes and fetches ignore it.
pub const REF_PREFIX: &str = "refs/p2p-ide/checkpoints/";
/// Where NEXUS (Desktop and the `nexus` command) keeps its checkpoints of the same repository, in the same record format.
/// They are read and can be restored here; the IDE never writes or removes one.
pub const NEXUS_PREFIX: &str = "refs/nexus/checkpoints/";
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
/// Before the changed files of a project (the work of missions on the gateway) arrive for review.
pub const AUTO_PROJECT: &str = "before the project's files";
/// Automatic checkpoints beyond this many are pruned before any of the person's own.
pub const KEEP_AUTO: usize = 10;
/// Most file names a checkpoint records or a call returns per list; the real number is always given beside it.
pub const MAX_NAMED_FILES: usize = 50;
/// Most bytes of file names per list (every checkpoint's message is read when listing, CWE-400).
const MAX_NAMED_BYTES: usize = 4 << 10;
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

/// Settings pinned for every checkpoint git call, whatever the person's own git configuration says (found by PC
/// check SHP-PC-1 on Windows):
///
/// * `core.autocrlf=false` -- Git for Windows ships `core.autocrlf=true`, which made a restore write LF files back
///   with CRLF endings. With it off, capture stores the bytes on disk and restore writes those bytes back.
/// * `core.safecrlf=false` -- no line-ending warnings or refusals while capturing.
/// * `core.longpaths=true` -- without it Git for Windows silently left files with paths over 260 characters out of a
///   checkpoint (ignored on other systems).
///
/// Limit: a `.gitattributes` rule that marks files as text (`text`, `text=auto`, `eol=`) is the repository's own
/// choice and still converts line endings; documented in docs/features/turn-checkpoints.md.
const PINNED: [&str; 6] = ["-c", "core.autocrlf=false", "-c", "core.safecrlf=false", "-c", "core.longpaths=true"];

/// `args` with [`PINNED`] in front (global options go before the git subcommand).
fn pinned<'a>(args: &[&'a str]) -> Vec<&'a str> {
    PINNED.iter().copied().chain(args.iter().copied()).collect()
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
    /// Likely secret files that were on disk but left out (names only, untrusted text).
    pub skipped: Names,
    /// Likely secret files that git did not track and the person chose to include.
    pub included: Names,
    /// False for a checkpoint of an older version, which recorded nothing and may hold such files.
    pub skip_recorded: bool,
    /// Who took it: `ide` or `nexus` (from the ref it is stored under, not from its text).
    pub by: &'static str,
}

/// A capped list of file names and how many there really are.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Names {
    pub names: Vec<String>,
    pub total: usize,
}

impl Names {
    fn new<'a>(all: impl IntoIterator<Item = &'a Vec<u8>>) -> Names {
        let mut n = Names::default();
        let mut bytes = 0;
        for p in all {
            n.total += 1;
            bytes += p.len();
            if n.names.len() < MAX_NAMED_FILES && bytes <= MAX_NAMED_BYTES {
                n.names.push(String::from_utf8_lossy(p).into_owned());
            }
        }
        n
    }

    /// As one line of the checkpoint message: JSON escapes line breaks, so a file name cannot forge a field (CWE-117).
    fn line(&self) -> String {
        serde_json::json!([self.total, self.names]).to_string()
    }

    fn parse(line: &str) -> Names {
        serde_json::from_str::<(usize, Vec<String>)>(line)
            .map(|(total, names)| Names { names, total })
            .unwrap_or_default()
    }
}

/// What a restore did.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Restored {
    /// The checkpoint of the state before the restore; restore it to undo.
    pub saved: Checkpoint,
    /// Files the checkpoint would have changed or removed but that were left as they are, because their content is not
    /// saved anywhere or their names look like secrets.
    pub kept: Names,
}

/// Whether a path (relative, `/`-separated) looks like a file that holds secrets. By name only, ASCII
/// case-insensitive, in any folder: everything the agent may never read ([`crate::agent::denied`]) plus a few more. The
/// list is documented in docs/features/turn-checkpoints.md; `.env.example`, `.env.sample` and `.env.template` are not
/// on it.
pub fn likely_secret(rel: &str) -> bool {
    const NAMES: [&str; 6] = [".envrc", "credentials", ".credentials", ".pgpass", ".htpasswd", ".vault-token"];
    const EXTS: [&str; 5] = [".env", ".ppk", ".p8", ".pkcs12", ".kubeconfig"];
    const KEYS: [&str; 4] = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    const STEMS: [&str; 6] = ["credentials", ".credentials", "secret", "secrets", "service-account", "service_account"];
    const DATA: [&str; 10] = ["json", "yml", "yaml", "toml", "ini", "xml", "csv", "txt", "properties", "conf"];
    let rel = rel.trim_end_matches('/').to_ascii_lowercase();
    if crate::agent::denied(&rel) || rel.split('/').any(|p| p == ".kube") {
        return true;
    }
    let last = rel.rsplit('/').next().unwrap_or("");
    NAMES.contains(&last)
        || EXTS.iter().any(|e| last.ends_with(e))
        || KEYS.iter().any(|k| last.strip_prefix(k).is_some_and(|r| r.starts_with(['_', '-', '.']) || r.is_empty()))
        || last.rsplit_once('.').is_some_and(|(stem, ext)| STEMS.contains(&stem) && DATA.contains(&ext))
        || (last.starts_with("client_secret") && last.ends_with(".json"))
}

/// The working tree recorded as a tree object, and what was left out of it.
struct Snapshot {
    tree: String,
    head: String,
    /// Likely secrets on disk that git does not track and that were not asked for.
    skipped: BTreeSet<Vec<u8>>,
    /// The ones that were asked for.
    included: BTreeSet<Vec<u8>>,
}

/// One entry of `git diff-tree --raw`: status letter, mode and object on the first side, path.
struct Change {
    status: u8,
    old: String,
    path: Vec<u8>,
}

fn zsplit(out: &[u8]) -> impl Iterator<Item = &[u8]> {
    out.split(|b| *b == 0).filter(|p| !p.is_empty())
}

fn zjoin<'a>(paths: impl IntoIterator<Item = &'a Vec<u8>>) -> Vec<u8> {
    paths.into_iter().flat_map(|p| p.iter().copied().chain([0])).collect()
}

fn lossy_secret(p: &[u8]) -> bool {
    likely_secret(&String::from_utf8_lossy(p))
}

/// A path as git reports it (raw bytes on Unix, UTF-8 on Windows) as a native relative path.
fn native(p: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(OsStr::from_bytes(p))
    }
    #[cfg(not(unix))]
    PathBuf::from(String::from_utf8_lossy(p).into_owned())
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
        let file = dir.join(format!("index-{name}"));
        // Git does not take Windows' `\\?\` form (it reports "Invalid argument" for the index lock file), which a
        // canonicalized data folder carries. A UNC path (`\\?\UNC\...`) is left as it is.
        let plain = file.to_str().and_then(|s| s.strip_prefix(r"\\?\")).filter(|s| !s.starts_with("UNC\\"));
        Ok(TempIndex(plain.map(PathBuf::from).unwrap_or(file)))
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
        self.repo.run_env(&pinned(args), None, &[])
    }

    fn git_idx(&self, idx: &TempIndex, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>, ScmError> {
        let env: [(&str, &OsStr); 1] = [("GIT_INDEX_FILE", idx.0.as_os_str())];
        self.repo.run_env(&pinned(args), input, &env)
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

    /// Whether something (file, link, folder) is at `p`. SECURITY: any doubt counts as yes, so it is not overwritten.
    fn on_disk(&self, p: &[u8]) -> bool {
        match std::fs::symlink_metadata(self.ws.root().join(native(p))) {
            Ok(_) => true,
            Err(e) => !matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory),
        }
    }

    /// Checks the new files to record against the caps before git hashes any of them (CWE-400).
    fn check_new(&self, new: &BTreeSet<Vec<u8>>) -> Result<(), CheckpointError> {
        if new.len() > MAX_UNTRACKED_FILES {
            return Err(CheckpointError::TooLarge);
        }
        let mut total = 0u64;
        for rel in new {
            if let Ok(m) = std::fs::symlink_metadata(self.ws.root().join(native(rel))) {
                if m.is_file() {
                    total = total.saturating_add(m.len());
                    if m.len() > MAX_UNTRACKED_FILE_BYTES || total > MAX_UNTRACKED_TOTAL_BYTES {
                        return Err(CheckpointError::TooLarge);
                    }
                }
            }
        }
        Ok(())
    }

    /// Fills the private index `idx` with the tracked files as they are on disk and sorts the files git does not track
    /// into: to record, likely secrets left out, likely secrets asked for. Nothing untracked is hashed here.
    ///
    /// "Tracked" means in `HEAD` or staged. A likely secret that is still in `HEAD` but that the person took out of the
    /// index (`git rm --cached .env`) counts as untracked: its content on disk is no longer meant for git.
    fn sort_files(&self, idx: &TempIndex, head: &str, include: &[String]) -> Result<[BTreeSet<Vec<u8>>; 3], ScmError> {
        self.git_idx(idx, &["read-tree", head], None)?;
        // What the person staged as new (tracked, though not in HEAD) or took out of the index.
        let out = self.git(&[
            "diff-index",
            "--cached",
            "--no-renames",
            "--ita-invisible-in-index",
            "--name-status",
            "--diff-filter=AD",
            "-z",
            head,
            "--",
        ])?;
        let (mut new, mut skipped, mut included) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut parts = zsplit(&out);
        while let (Some(st), Some(p)) = (parts.next(), parts.next()) {
            if !self.on_disk(p) {
                continue;
            }
            if st == b"A" {
                new.insert(p.to_vec());
            } else if lossy_secret(p) {
                skipped.insert(p.to_vec());
            }
        }
        if !skipped.is_empty() {
            // SECURITY: out of the private index BEFORE `add -u`, which would otherwise store the file's content.
            self.git_idx(idx, &["update-index", "--force-remove", "-z", "--stdin"], Some(&zjoin(&skipped)))?;
        }
        // No pathspec: git 2.56 fails `add -u -- .` on an index made from an empty tree ("pathspec did not match"),
        // and without one `add -u` covers the whole tree since git 2.0 (the call runs at the repository root).
        self.git_idx(idx, &["add", "-u"], None)?;
        for p in zsplit(&self.git_idx(idx, &["ls-files", "-z", "--others", "--exclude-standard"], None)?) {
            if !lossy_secret(p) {
                // A nested repository is reported as `name/`; git records it as a link to its commit.
                new.insert(p.strip_suffix(b"/").unwrap_or(p).to_vec());
            } else if !new.contains(p) {
                skipped.insert(p.to_vec());
            }
        }
        skipped.retain(|p| {
            let wanted = std::str::from_utf8(p).is_ok_and(|s| include.iter().any(|i| i == s));
            if wanted {
                included.insert(p.clone());
            }
            !wanted
        });
        Ok([new, skipped, included])
    }

    /// Records the working tree as a tree object through a private index.
    ///
    /// * `include` -- exact paths of untracked likely secrets to record too; all others are left out and listed.
    fn snapshot(&self, include: &[String]) -> Result<Snapshot, CheckpointError> {
        let head = self.head()?;
        let idx = TempIndex::new(&self.data_dir)?;
        // SECURITY: every write goes to the private index named by GIT_INDEX_FILE; the person's index is untouched.
        let [mut new, skipped, included] = self.sort_files(&idx, &head, include)?;
        new.extend(included.iter().cloned());
        self.check_new(&new)?;
        // SECURITY: only the names sorted above are added, so a secret that appears meanwhile is not swept in (CWE-367).
        // `--remove`: a file that is gone again by now is no error.
        self.git_idx(&idx, &["update-index", "--add", "--remove", "-z", "--stdin"], Some(&zjoin(&new)))?;
        let tree = self.write_tree(&idx)?;
        Ok(Snapshot { tree, head, skipped, included })
    }

    fn write_tree(&self, idx: &TempIndex) -> Result<String, CheckpointError> {
        let tree = text(self.git_idx(idx, &["write-tree"], None)?);
        if hex_ok(&tree) {
            Ok(tree)
        } else {
            Err(CheckpointError::Git(ScmError::Failed))
        }
    }

    /// The likely secret files a checkpoint taken now would leave out, so the person can be asked. Stores none of them.
    pub fn likely_secrets(&self) -> Result<Names, CheckpointError> {
        let idx = TempIndex::new(&self.data_dir)?;
        let [_, skipped, _] = self.sort_files(&idx, &self.head()?, &[])?;
        Ok(Names::new(&skipped))
    }

    /// Takes a checkpoint of the working tree now.
    ///
    /// * `label` -- free text from the person or the agent loop (cleaned, capped).
    ///
    /// Returns the new checkpoint. Older checkpoints of the same branch beyond `KEEP_PER_BRANCH` are deleted. Untracked
    /// likely secrets are left out and listed in `skipped`.
    pub fn create(&self, label: &str) -> Result<Checkpoint, CheckpointError> {
        self.create_with(label, &[])
    }

    /// Like [`Checkpoints::create`], and also records the untracked likely secrets named in `include`.
    ///
    /// * `include` -- exact paths, as returned by [`Checkpoints::likely_secrets`] and chosen by the person. A path that is
    ///   not such a file now is ignored; a likely secret that is not named is still left out.
    pub fn create_with(&self, label: &str, include: &[String]) -> Result<Checkpoint, CheckpointError> {
        self.record(self.snapshot(include)?, label)
    }

    /// Takes a checkpoint unless the newest one of this branch already records exactly the same files on the same
    /// commit (`Ok(None)`). Also `Ok(None)` when `cancel` was set while the files were being recorded: the caller
    /// stopped waiting, so the state may no longer be the one the label promises.
    ///
    /// Refused with `Busy` during a merge, rebase, cherry-pick or revert.
    pub fn create_if_changed(&self, label: &str, cancel: &AtomicBool) -> Result<Option<Checkpoint>, CheckpointError> {
        Ok(match self.create_or_same(label, cancel)? {
            Held::New(c) => Some(c),
            Held::Same(_) | Held::Cancelled => None,
        })
    }

    /// Like [`Checkpoints::create_if_changed`], and when nothing new was recorded it says why: the newest checkpoint of
    /// this branch already holds exactly these files on this commit ([`Held::Same`], with its id), or the caller stopped
    /// waiting ([`Held::Cancelled`]). SHP-9 uses the id to link an agent turn to the checkpoint of its start.
    pub fn create_or_same(&self, label: &str, cancel: &AtomicBool) -> Result<Held, CheckpointError> {
        if self.in_progress()? {
            return Err(CheckpointError::Busy);
        }
        let snap = self.snapshot(&[])?;
        if let Some(last) = self.list()?.first() {
            let last_tree = text(self.git(&["rev-parse", "--verify", "-q", &format!("{}^{{tree}}", last.commit)])?);
            if last_tree == snap.tree && last.head == snap.head {
                return Ok(Held::Same(last.id.clone()));
            }
        }
        if cancel.load(Ordering::SeqCst) {
            return Ok(Held::Cancelled);
        }
        self.record(snap, label).map(Held::New)
    }

    /// Stores `snap` as a new checkpoint of the current branch and prunes old ones.
    fn record(&self, snap: Snapshot, label: &str) -> Result<Checkpoint, CheckpointError> {
        let Snapshot { tree, head, skipped, included } = snap;
        let (skipped, included) = (Names::new(&skipped), Names::new(&included));
        let branch = self.branch();
        // SECURITY (FQK-13, CWE-532): a label the person types is stored in the repository's own git data.
        let label = clean_label(&crate::secret_redactor::redact(label).text);
        let created_ms = now_ms();
        let mut r = [0u8; 4];
        getrandom::getrandom(&mut r).map_err(|_| CheckpointError::Io)?;
        let id = format!("{created_ms:013}-{}", r.iter().map(|b| format!("{b:02x}")).collect::<String>());
        // The branch name and label go in the message on standard input, never on the command line (CWE-88).
        let msg = format!(
            "{MAGIC}\n\nbranch: {}\nlabel: {label}\ncreated_ms: {created_ms}\nskipped: {}\nincluded: {}\n",
            clean_label(&branch),
            skipped.line(),
            included.line()
        );
        let ident: [(&str, &OsStr); 4] = [
            ("GIT_AUTHOR_NAME", OsStr::new("P2P-AI IDE checkpoint")),
            ("GIT_AUTHOR_EMAIL", OsStr::new("checkpoint@p2p-ide.invalid")),
            ("GIT_COMMITTER_NAME", OsStr::new("P2P-AI IDE checkpoint")),
            ("GIT_COMMITTER_EMAIL", OsStr::new("checkpoint@p2p-ide.invalid")),
        ];
        let commit =
            text(self.repo.run_env(&["commit-tree", &tree, "-p", &head, "-F", "-"], Some(msg.as_bytes()), &ident)?);
        if !hex_ok(&commit) {
            return Err(CheckpointError::Git(ScmError::Failed));
        }
        let refname = format!("{REF_PREFIX}{}/{id}", branch_key(&branch));
        // `update-ref <ref> <new> ""` creates only: it fails if the ref already exists (no silent overwrite).
        self.git(&["update-ref", &refname, &commit, ""])?;
        self.prune(&branch)?;
        Ok(Checkpoint {
            id,
            commit,
            head,
            branch,
            label,
            created_ms,
            skipped,
            included,
            skip_recorded: true,
            by: "ide",
        })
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

    /// The IDE's own checkpoints of one branch; only these are ever removed.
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
            let by = if refname.starts_with(NEXUS_PREFIX) { "nexus" } else { "ide" };
            if !id_ok(id) || !hex_ok(commit) || !hex_ok(parent) || !body.starts_with(MAGIC) {
                continue;
            }
            let field = |name: &str| {
                body.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(str::to_string)).unwrap_or_default()
            };
            let skipped = field("skipped");
            v.push(Checkpoint {
                id: id.to_string(),
                commit: commit.to_string(),
                head: parent.to_string(),
                branch: field("branch"),
                label: field("label"),
                created_ms: field("created_ms").parse().unwrap_or(0),
                skip_recorded: !skipped.is_empty(),
                skipped: Names::parse(&skipped),
                included: Names::parse(&field("included")),
                by,
            });
        }
        v.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(v)
    }

    /// The IDE's checkpoints and those of NEXUS whose refs end in `rest`, newest first.
    fn list_both(&self, rest: &str) -> Result<Vec<Checkpoint>, CheckpointError> {
        let mut v = self.list_prefix(&format!("{REF_PREFIX}{rest}"))?;
        v.extend(self.list_prefix(&format!("{NEXUS_PREFIX}{rest}"))?);
        v.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(v)
    }

    /// Lists the checkpoints of the branch checked out now, newest first.
    pub fn list(&self) -> Result<Vec<Checkpoint>, CheckpointError> {
        self.list_both(&format!("{}/", branch_key(&self.branch())))
    }

    /// Lists the checkpoints of every branch, newest first.
    pub fn list_all(&self) -> Result<Vec<Checkpoint>, CheckpointError> {
        self.list_both("")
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
    /// A file that either side left out as a likely secret is not compared: it would look deleted or new although it was
    /// only not recorded. Looking at a diff never stores such a file.
    ///
    /// Security: external diff drivers and text conversion programs are off (`--no-ext-diff --no-textconv`), so a
    /// repository's attributes cannot make git run a program (CWE-829). Output is capped by `scm`.
    pub fn diff(&self, a: &str, b: Option<&str>) -> Result<String, CheckpointError> {
        let from = self.get(a)?;
        let names = |c: &Checkpoint| c.skipped.names.iter().map(|n| n.clone().into_bytes()).collect::<BTreeSet<_>>();
        let mut hide = names(&from);
        let mut to = match b {
            Some(id) => {
                let b = self.get(id)?;
                hide.append(&mut names(&b));
                b.commit
            }
            None => {
                let mut snap = self.snapshot(&[])?;
                hide.append(&mut snap.skipped);
                snap.tree
            }
        };
        let mut same = Vec::new();
        for c in self.changed(&from.commit, &to)?.iter().filter(|c| hide.contains(&c.path)) {
            same.extend_from_slice(format!("{}\t", c.old).as_bytes());
            same.extend_from_slice(&c.path);
            same.push(0);
        }
        if !same.is_empty() {
            // Give the second side the first side's entry for these paths (or none), so git sees no difference.
            let idx = TempIndex::new(&self.data_dir)?;
            self.git_idx(&idx, &["read-tree", &to], None)?;
            self.git_idx(&idx, &["update-index", "-z", "--index-info"], Some(&same))?;
            to = self.write_tree(&idx)?;
        }
        let out = self.git(&["diff", "--no-color", "--no-ext-diff", "--no-textconv", &from.commit, &to, "--"])?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Paths (relative, `/`-separated) that differ from `from` to `to`.
    fn changed(&self, from: &str, to: &str) -> Result<Vec<Change>, CheckpointError> {
        let out = self.git(&["diff-tree", "-r", "-z", "--no-renames", "--no-abbrev", "--raw", from, to])?;
        let mut parts = zsplit(&out);
        let mut v = Vec::new();
        while let (Some(meta), Some(path)) = (parts.next(), parts.next()) {
            // `:<old mode> <new mode> <old object> <new object> <status>`
            let meta = String::from_utf8_lossy(meta);
            let f: Vec<&str> = meta.trim_start_matches(':').split(' ').collect();
            let [mode, _, object, _, status] = f[..] else { return Err(CheckpointError::Git(ScmError::Failed)) };
            let status = status.bytes().next().unwrap_or(b'?');
            v.push(Change { status, old: format!("{mode} {object}"), path: path.to_vec() });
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

    /// Whether writing the file `p` would destroy something that is not in the safety checkpoint. Called after the files
    /// to remove are gone, for a path the safety checkpoint does (`saved`) or does not hold.
    fn blocked(&self, p: &[u8], saved: bool) -> bool {
        let root = self.ws.root();
        let rel = native(p);
        // A file or link where a folder must be: git would remove it. The ones that are saved were removed above.
        let mut up = rel.parent();
        while let Some(d) = up.filter(|d| !d.as_os_str().is_empty()) {
            match std::fs::symlink_metadata(root.join(d)) {
                Ok(m) if m.is_dir() => break,
                Ok(_) => return true,
                Err(_) => up = d.parent(),
            }
        }
        match std::fs::symlink_metadata(root.join(&rel)) {
            // git removes a folder in the way with everything in it, ignored and left-out files too.
            Ok(m) if m.is_dir() => holds_files(&root.join(&rel), 0),
            _ => !saved && self.on_disk(p),
        }
    }

    /// Restores the working tree to checkpoint `id`.
    ///
    /// Steps: refuse during a merge/rebase/cherry-pick/revert or on another branch; take a `before restore` checkpoint
    /// of the current state (returned, so the restore can be undone); move the branch and the person's index back to the
    /// commit the checkpoint was taken on (`reset --mixed`: files are not touched, restored changes show as unstaged);
    /// then only the files that differ between the two checkpoints: remove those the checkpoint does not have, write
    /// the others through a private index.
    ///
    /// Files that are never touched, and are named in `kept` when the checkpoint would have changed them:
    ///   * a likely secret the checkpoint does not have, tracked or not. It may have been there and been left out (then
    ///     the checkpoint says so), or been ignored, or (an older checkpoint) nobody recorded it;
    ///   * any file on disk that the safety checkpoint does not hold: a likely secret it left out, or an ignored file.
    ///
    /// The safety checkpoint leaves likely secrets out like any other, with one exception: a file the person had included
    /// in checkpoint `id` is recorded again before it is overwritten, so that the overwrite can be undone.
    ///
    /// Precondition: the person confirmed in the UI (this call changes files and moves the branch).
    ///
    /// Security: every path git reports is re-checked with `Workspace::check_rel` and removed through the workspace
    /// handle (CWE-22, CWE-59); `checkout-index` writes only paths inside the repository's own tree (git refuses `..`
    /// and `.git` entries). The safety checkpoint is taken before anything changes (NIST CP-10).
    pub fn restore(&self, id: &str) -> Result<Restored, CheckpointError> {
        let target = self.get(id)?;
        if self.in_progress()? {
            return Err(CheckpointError::Busy);
        }
        if target.branch != clean_label(&self.branch()) {
            return Err(CheckpointError::OtherBranch);
        }
        let saved = self.create_with(&format!("before restore of {id}"), &target.included.names)?;
        let changes = self.changed(&target.commit, &saved.commit)?;
        let left_out: BTreeSet<&[u8]> = target.skipped.names.iter().map(|n| n.as_bytes()).collect();
        self.git(&["reset", "--mixed", "-q", &target.head])?;
        let mut kept = BTreeSet::new();
        for c in changes.iter().filter(|c| c.status == b'A') {
            // SECURITY: never remove a likely secret, whatever git knows about it now (data loss).
            let rel = String::from_utf8_lossy(&c.path);
            // SECURITY: git's path text is untrusted; refuse anything outside the allow-list (CWE-22).
            if likely_secret(&rel)
                || left_out.contains(&c.path[..])
                || self.ws.check_rel(&rel).is_err()
                || self.ws.remove_file(&rel).is_err()
            {
                kept.insert(c.path.clone());
            }
        }
        let mut write = Vec::new();
        for c in changes.iter().filter(|c| c.status != b'A') {
            if self.blocked(&c.path, c.status != b'D') {
                kept.insert(c.path.clone());
            } else {
                write.push(&c.path);
            }
        }
        let idx = TempIndex::new(&self.data_dir)?;
        self.git_idx(&idx, &["read-tree", &target.commit], None)?;
        self.git_idx(&idx, &["checkout-index", "-f", "-z", "--stdin"], Some(&zjoin(write)))?;
        Ok(Restored { saved, kept: Names::new(&kept) })
    }
}

/// Whether a folder holds anything but folders (or cannot be read, or is very deep). Links are not followed.
fn holds_files(dir: &Path, depth: usize) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else { return true };
    depth > 32
        || entries.into_iter().any(|e| {
            e.map_or(true, |e| match e.file_type() {
                Ok(t) if t.is_dir() => holds_files(&e.path(), depth + 1),
                _ => true,
            })
        })
}

fn is_auto(label: &str) -> bool {
    [AUTO_TURN_START, AUTO_TURN_END, AUTO_REVIEWED, AUTO_PROJECT].contains(&label)
}

/// The person's switch for one folder: `<data_dir>/checkpoint-auto/<folder key>` exists when it is on.
fn auto_file(data_dir: &Path, root: &Path) -> PathBuf {
    data_dir.join("checkpoint-auto").join(crate::projects::folder_key(root))
}

/// Whether the person switched automatic checkpoints on for this folder. Off by default and on any doubt.
///
/// Security: opt-in per folder, because a checkpoint copies untracked, not-ignored files into the repository's local
/// object store. Likely secrets are left out, but only by name (CWE-538, NIST CM-7).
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
    Taken(Box<Checkpoint>),
    /// The newest checkpoint already holds these files, or the caller stopped waiting.
    Unchanged,
    /// Not possible now (no git repository, no commit yet, a merge under way, too many files, git failed). Never an
    /// error for the turn.
    Skipped,
}

/// What [`Checkpoints::create_or_same`] found or did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// A new checkpoint was recorded.
    New(Checkpoint),
    /// Nothing new: the checkpoint with this id already holds exactly this state.
    Same(String),
    /// Nothing new: the caller stopped waiting while the files were being recorded.
    Cancelled,
}

/// Takes an automatic checkpoint if the person allowed it for this folder. Never fails. Untracked likely secrets are
/// always left out: nobody is there to ask.
///
/// * `label` -- one of the `AUTO_*` labels; * `cancel` -- set by a caller that stops waiting.
pub fn auto(ws: &Workspace, data_dir: &Path, label: &str, cancel: &AtomicBool) -> AutoOutcome {
    auto_held(ws, data_dir, label, cancel).0
}

/// Like [`auto`], and also gives the id of the checkpoint that holds the files as they are now: the new one, or the
/// newest one when it already records exactly this state. `None` when automatic checkpoints are off, the caller stopped
/// waiting, or no checkpoint could be taken. SHP-9 (`rewind_fork.rs`) links an agent turn to this id.
pub fn auto_held(ws: &Workspace, data_dir: &Path, label: &str, cancel: &AtomicBool) -> (AutoOutcome, Option<String>) {
    if !auto_enabled(data_dir, ws.root()) {
        return (AutoOutcome::Off, None);
    }
    match Checkpoints::open(ws, data_dir).and_then(|c| c.create_or_same(label, cancel)) {
        Ok(Held::New(c)) => {
            let id = c.id.clone();
            (AutoOutcome::Taken(Box::new(c)), Some(id))
        }
        Ok(Held::Same(id)) => (AutoOutcome::Unchanged, Some(id)),
        Ok(Held::Cancelled) => (AutoOutcome::Unchanged, None),
        Err(_) => (AutoOutcome::Skipped, None),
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
        // FQK-13: a secret typed into a label is masked before git stores it.
        let named = open(&d, &data).create(&format!("before {}{}", "ghp", "_0123456789abcdefghijABCDEFghij")).unwrap();
        assert_eq!(named.label, "before [REDACTED:github-token]");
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

    /// PC check SHP-PC-1: with the person's `core.autocrlf=true` (the Git for Windows default) a restore must give
    /// back the exact bytes, for LF and CRLF files, tracked and untracked, and for a path over 260 characters.
    #[test]
    fn restore_is_byte_exact_whatever_autocrlf_says() {
        let (d, data) = repo("crlf");
        git(&d, &["config", "core.autocrlf", "true"]);
        let cp = open(&d, &data);
        let long_dir = d.join("deep").join("a".repeat(120)).join("b".repeat(120));
        std::fs::create_dir_all(&long_dir).unwrap();
        let long = long_dir.join(format!("{}.txt", "c".repeat(100)));
        assert!(long.strip_prefix(&d).unwrap().as_os_str().len() > 340);
        let files: [(std::path::PathBuf, &[u8]); 5] = [
            (d.join("a.txt"), b"two\n"),
            (d.join("crlf tracked.txt"), b"one\r\ntwo\r\n"),
            (d.join("mixed new.txt"), b"lf\ncrlf\r\nlone-cr\rend"),
            (d.join("lf new.txt"), b"only\nlf\n"),
            (long.clone(), b"long path\n"),
        ];
        std::fs::write(&files[1].0, files[1].1).unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-q", "-m", "tracked crlf"]);
        git(&d, &["config", "core.safecrlf", "true"]);
        for (p, bytes) in &files {
            std::fs::write(p, bytes).unwrap();
        }
        let first = cp.create("turn start").unwrap();
        for (p, _) in &files {
            std::fs::write(p, b"changed by the agent\r\n").unwrap();
        }
        std::fs::remove_file(&long).unwrap();
        let done = cp.restore(&first.id).unwrap();
        for (p, bytes) in &files {
            assert_eq!(&std::fs::read(p).unwrap(), bytes, "{}", p.file_name().unwrap().to_string_lossy());
        }
        // And back again from the safety checkpoint, also byte-exact.
        cp.restore(&done.saved.id).unwrap();
        assert_eq!(std::fs::read(&files[0].0).unwrap(), b"changed by the agent\r\n");
        assert!(!long.exists());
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

        let done = cp.restore(&first.id).unwrap();
        assert_eq!(done.kept, Names::default());
        let safety = done.saved;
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

    fn put(d: &Path, rel: &str, body: &str) {
        std::fs::create_dir_all(d.join(rel).parent().unwrap()).unwrap();
        std::fs::write(d.join(rel), body).unwrap();
    }

    fn got(d: &Path, rel: &str) -> Option<String> {
        std::fs::read_to_string(d.join(rel)).ok()
    }

    fn files(d: &Path, c: &Checkpoint) -> Vec<String> {
        git(d, &["ls-tree", "-r", "--name-only", &c.commit]).lines().map(str::to_string).collect()
    }

    /// Whether git's object store holds a file with this content.
    fn stored(d: &Path, body: &str) -> bool {
        put(d, ".git/probe", body);
        let id = git(d, &["hash-object", "--no-filters", ".git/probe"]);
        let all = git(d, &["cat-file", "--batch-all-objects", "--batch-check=%(objectname)"]);
        all.lines().any(|l| l == id.trim())
    }

    /// A checkpoint as the first version wrote it: every file that is not ignored, and no record of skipped files.
    fn old_checkpoint(d: &Path, cp: &Checkpoints) -> Checkpoint {
        git(d, &["add", "-A"]);
        let tree = git(d, &["write-tree"]).trim().to_string();
        git(d, &["reset", "-q"]);
        let id = "1734000000000-0a1b2c3d";
        let msg = format!("{MAGIC}\n\nbranch: main\nlabel: old\ncreated_ms: 1734000000000\n");
        let commit = git(d, &["commit-tree", &tree, "-p", "HEAD", "-m", &msg]).trim().to_string();
        git(d, &["update-ref", &format!("{REF_PREFIX}{}/{id}", branch_key("main")), &commit]);
        let c = cp.get(id).unwrap();
        assert!(!c.skip_recorded && c.skipped.total == 0);
        c
    }

    /// Checkpoints of NEXUS are listed and restored beside the IDE's own, and pruning never takes one away.
    #[test]
    fn checkpoints_of_nexus_are_read_and_never_removed() {
        let (d, data) = repo("nexus");
        let cp = open(&d, &data);
        std::fs::write(d.join("a.txt"), "from nexus\n").unwrap();
        let mine = cp.create("mine").unwrap();
        // The same commit under the other program's ref, as `nexus checkpoint` stores it.
        let id = "1734000000000-0a1b2c3d";
        let theirs = format!("{NEXUS_PREFIX}{}/{id}", branch_key(&mine.branch));
        git(&d, &["update-ref", &theirs, &mine.commit]);
        assert_eq!(cp.list().unwrap().iter().map(|c| c.by).collect::<Vec<_>>(), ["ide", "nexus"]);
        for n in 0..=KEEP_PER_BRANCH {
            std::fs::write(d.join("a.txt"), format!("{n}\n")).unwrap();
            cp.create("more").unwrap();
        }
        assert!(cp.get(&mine.id).is_err(), "the oldest of the IDE's own is gone");
        assert_eq!(cp.get(id).unwrap().by, "nexus");
        cp.restore(id).unwrap();
        assert_eq!(std::fs::read_to_string(d.join("a.txt")).unwrap().trim(), "from nexus");
        assert!(git(&d, &["for-each-ref", NEXUS_PREFIX]).contains(id));
        let _ = (std::fs::remove_dir_all(&d), std::fs::remove_dir_all(&data));
    }

    #[test]
    fn likely_secret_names() {
        for p in [
            ".env",
            "a/b/.ENV.Production",
            "prod.env",
            ".envrc",
            "certs/Server.PEM",
            "x.key",
            "x.p12",
            "x.PFX",
            "x.ppk",
            "id_rsa",
            "k/ID_ED25519",
            "id_ed25519_work",
            "id_rsa.bak",
            "credentials",
            "credentials.json",
            "Credentials.yml",
            "secrets.toml",
            "client_secret_12.json",
            ".netrc",
            ".npmrc",
            ".kube/config",
            ".aws/config",
            "secrets/",
        ] {
            assert!(likely_secret(p), "{p}");
        }
        for p in [
            ".env.example",
            "a/.env.SAMPLE",
            ".env.template",
            "environment.md",
            "credentials.rs",
            "secrets.py",
            "id_rsalike.txt",
            "keyboard.json",
            "monkey",
        ] {
            assert!(!likely_secret(p), "{p}");
        }
    }

    #[test]
    fn untracked_secrets_are_left_out_named_and_never_stored() {
        let (d, data) = repo("secrets");
        let cp = open(&d, &data);
        put(&d, "tracked.pem", "tracked v1\n");
        git(&d, &["add", "tracked.pem"]);
        git(&d, &["commit", "-q", "-m", "tracked key"]);
        put(&d, "tracked.pem", "tracked v2\n");
        put(&d, "staged.key", "staged\n");
        git(&d, &["add", "staged.key"]);
        put(&d, ".env", "PW=root\n");
        git(&d, &["add", "-N", ".env"]); // intent to add: git holds no content yet
        put(&d, "sub/dir/ID_RSA", "private\n");
        put(&d, ".env.example", "PW=\n");
        put(&d, "new.txt", "n\n");
        let ask = cp.likely_secrets().unwrap();
        assert_eq!((ask.names.join(" "), ask.total), (".env sub/dir/ID_RSA".into(), 2));
        assert!(!stored(&d, "n\n"), "asking stores nothing");
        let c = cp.create("x").unwrap();
        let f = files(&d, &c);
        for has in ["tracked.pem", "staged.key", ".env.example", "new.txt"] {
            assert!(f.iter().any(|x| x == has), "{has}");
        }
        assert!(!f.iter().any(|x| x == ".env" || x == "sub/dir/ID_RSA"));
        assert_eq!(git(&d, &["show", &format!("{}:tracked.pem", c.commit)]), "tracked v2\n", "tracked stays captured");
        assert_eq!((&c.skipped, c.included.total, c.skip_recorded), (&ask, 0, true));
        assert_eq!(cp.get(&c.id).unwrap(), c, "the record is read back");
        // SECURITY: not even an unreferenced copy of the content (CWE-538).
        assert!(!stored(&d, "PW=root\n") && !stored(&d, "private\n"));
        cp.diff(&c.id, None).unwrap();
        assert!(!stored(&d, "PW=root\n"), "looking at a diff stores nothing");
        // The person's choice covers exactly the files named.
        let c = cp.create_with("with", &[".env".into(), "not/there.key".into()]).unwrap();
        assert_eq!((c.included.names.join(" "), c.skipped.names.join(" ")), (".env".into(), "sub/dir/ID_RSA".into()));
        assert!(stored(&d, "PW=root\n") && !stored(&d, "private\n"));
    }

    #[test]
    fn restore_never_touches_a_skipped_file() {
        let (d, data) = repo("keep");
        let cp = open(&d, &data);
        put(&d, ".env", "v1\n");
        put(&d, "conf/server.key", "k1\n");
        let c = cp.create(AUTO_TURN_START).unwrap();
        // Later: one changed, one the same, one new, and an ordinary new file.
        put(&d, ".env", "v2 only copy\n");
        put(&d, "later.pem", "new key\n");
        put(&d, "later.txt", "x\n");
        let r = cp.restore(&c.id).unwrap();
        let check = |when: &str| {
            assert_eq!(got(&d, ".env").as_deref(), Some("v2 only copy\n"), "{when}");
            assert_eq!(got(&d, "conf/server.key").as_deref(), Some("k1\n"), "{when}");
            assert_eq!(got(&d, "later.pem").as_deref(), Some("new key\n"), "{when}");
        };
        check("restore");
        assert_eq!(got(&d, "later.txt"), None, "ordinary new files are still removed");
        // The safety checkpoint left them out as well, says so, and restoring it is just as harmless.
        assert_eq!(r.saved.skipped.names, [".env", "conf/server.key", "later.pem"]);
        cp.restore(&r.saved.id).unwrap();
        check("undo");
        assert_eq!(got(&d, "later.txt").as_deref(), Some("x\n"));
        assert!(!stored(&d, "v2 only copy\n"));
    }

    #[test]
    fn restore_keeps_a_skipped_file_that_became_tracked() {
        let (d, data) = repo("became");
        let cp = open(&d, &data);
        put(&d, ".env", "v1\n");
        let c = cp.create("untracked then").unwrap();
        put(&d, ".env", "v2\n");
        git(&d, &["add", ".env"]);
        assert_eq!(cp.restore(&c.id).unwrap().kept.names, [".env"], "staged since");
        assert_eq!(got(&d, ".env").as_deref(), Some("v2\n"));
        git(&d, &["add", ".env"]);
        git(&d, &["commit", "-q", "-m", "env"]);
        // `reset --hard` alone would delete it here: tracked now, not in the older commit.
        assert_eq!(cp.restore(&c.id).unwrap().kept.names, [".env"], "committed since");
        assert_eq!(got(&d, ".env").as_deref(), Some("v2\n"));
    }

    #[test]
    fn restore_keeps_a_tracked_secret_that_was_taken_out_of_git() {
        let (d, data) = repo("untrack");
        let cp = open(&d, &data);
        put(&d, ".env", "old\n");
        git(&d, &["add", ".env"]);
        git(&d, &["commit", "-q", "-m", "env"]);
        let c = cp.create("tracked then").unwrap();
        assert!(files(&d, &c).contains(&".env".to_string()));
        // Still in HEAD, out of the index, on disk with new content: not ignored, then ignored, then committed.
        git(&d, &["rm", "-q", "--cached", ".env"]);
        put(&d, ".env", "new\n");
        for step in ["untracked", "ignored", "committed"] {
            if step != "untracked" {
                put(&d, ".gitignore", "*.log\n.env\n");
                git(&d, &["rm", "-q", "--cached", ".env"]);
            }
            if step == "committed" {
                git(&d, &["commit", "-q", "-am", "ignore env"]);
            }
            let r = cp.restore(&c.id).unwrap();
            assert_eq!(got(&d, ".env").as_deref(), Some("new\n"), "{step}");
            assert_eq!(r.kept.names, [".env"], "{step}");
            assert!(!files(&d, &r.saved).contains(&".env".to_string()), "{step}");
        }
        assert!(!stored(&d, "new\n"));
        // Gone from disk: nothing to lose, so the checkpoint's version comes back.
        std::fs::remove_file(d.join(".env")).unwrap();
        cp.restore(&c.id).unwrap();
        assert_eq!(got(&d, ".env").as_deref(), Some("old\n"));
    }

    #[test]
    fn restore_brings_back_a_tracked_secret_and_can_undo_it() {
        let (d, data) = repo("trk");
        let cp = open(&d, &data);
        put(&d, "t.pem", "one\n");
        git(&d, &["add", "t.pem"]);
        git(&d, &["commit", "-q", "-m", "pem"]);
        put(&d, "t.pem", "two\n");
        let c = cp.create("x").unwrap();
        put(&d, "t.pem", "three\n");
        let r = cp.restore(&c.id).unwrap();
        assert_eq!((got(&d, "t.pem").as_deref(), r.kept.total), (Some("two\n"), 0));
        cp.restore(&r.saved.id).unwrap();
        assert_eq!(got(&d, "t.pem").as_deref(), Some("three\n"));
    }

    #[test]
    fn restoring_a_checkpoint_without_the_record_loses_nothing() {
        // It holds an earlier .env: the present one is nowhere else, so it stays.
        let (d, data) = repo("old1");
        let cp = open(&d, &data);
        put(&d, ".env", "old\n");
        put(&d, "a.txt", "two\n");
        let c = old_checkpoint(&d, &cp);
        put(&d, ".env", "new\n");
        put(&d, "a.txt", "three\n");
        assert_eq!(cp.restore(&c.id).unwrap().kept.names, [".env"]);
        assert_eq!((got(&d, ".env").as_deref(), got(&d, "a.txt").as_deref()), (Some("new\n"), Some("two\n")));
        // It has no .env (there was none, or it was ignored): the one that is there now stays, tracked or not.
        let (d, data) = repo("old2");
        let cp = open(&d, &data);
        let c = old_checkpoint(&d, &cp);
        put(&d, ".env", "new\n");
        cp.restore(&c.id).unwrap();
        assert_eq!(got(&d, ".env").as_deref(), Some("new\n"));
        git(&d, &["add", ".env"]);
        git(&d, &["commit", "-q", "-m", "env"]);
        cp.restore(&c.id).unwrap();
        assert_eq!(got(&d, ".env").as_deref(), Some("new\n"));
    }

    #[test]
    fn an_included_secret_is_restored_and_the_overwrite_can_be_undone() {
        let (d, data) = repo("incl");
        let cp = open(&d, &data);
        put(&d, ".env", "v1\n");
        put(&d, "x.key", "k1\n");
        let c = cp.create_with("mine", &[".env".into()]).unwrap();
        put(&d, ".env", "v2\n");
        put(&d, "x.key", "k2\n");
        let r = cp.restore(&c.id).unwrap();
        assert_eq!((got(&d, ".env").as_deref(), got(&d, "x.key").as_deref()), (Some("v1\n"), Some("k2\n")));
        // The safety checkpoint holds exactly the file the restore overwrote.
        assert_eq!((r.saved.included.names, r.saved.skipped.names), (vec![".env".into()], vec!["x.key".into()]));
        cp.restore(&r.saved.id).unwrap();
        assert_eq!((got(&d, ".env").as_deref(), got(&d, "x.key").as_deref()), (Some("v2\n"), Some("k2\n")));
    }

    #[test]
    fn a_folder_or_file_in_the_way_is_not_removed_with_unsaved_files() {
        let (d, data) = repo("inway");
        let cp = open(&d, &data);
        put(&d, "a", "a file\n");
        put(&d, "b/x.txt", "in a folder\n");
        let c = cp.create("x").unwrap();
        // `a` becomes a folder with a left-out and an ignored file; `b` becomes an ignored file.
        std::fs::remove_file(d.join("a")).unwrap();
        put(&d, "a/.env", "only copy\n");
        put(&d, "a/deep/run.log", "log\n");
        std::fs::remove_dir_all(d.join("b")).unwrap();
        put(&d, "b", "ignored file\n");
        put(&d, ".gitignore", "*.log\n/b\n");
        assert_eq!(cp.restore(&c.id).unwrap().kept.names, ["a", "b/x.txt"]);
        assert_eq!(got(&d, "a/.env").as_deref(), Some("only copy\n"));
        assert_eq!(got(&d, "a/deep/run.log").as_deref(), Some("log\n"));
        assert_eq!(got(&d, "b").as_deref(), Some("ignored file\n"));
        // With only saved files in the way the checkpoint's shape comes back.
        std::fs::remove_dir_all(d.join("a")).unwrap();
        put(&d, "a/saved.txt", "s\n");
        std::fs::remove_file(d.join("b")).unwrap();
        cp.restore(&c.id).unwrap();
        assert_eq!((got(&d, "a").as_deref(), got(&d, "b/x.txt").as_deref()), (Some("a file\n"), Some("in a folder\n")));
    }

    #[test]
    fn a_diff_does_not_call_a_left_out_file_deleted_or_new() {
        let (d, data) = repo("quiet");
        let cp = open(&d, &data);
        put(&d, ".env", "PW=1\n");
        let with = cp.create_with("with", &[".env".into()]).unwrap();
        put(&d, "a.txt", "two\n");
        let without = cp.create("without").unwrap();
        for (a, b) in [(&with, None), (&with, Some(&without)), (&without, Some(&with))] {
            let p = cp.diff(&a.id, b.map(|c| c.id.as_str())).unwrap();
            assert!(!p.contains("PW=1") && !p.contains(".env"), "{p}");
        }
        assert!(cp.diff(&with.id, None).unwrap().contains("+two"));
    }

    #[test]
    fn a_long_list_of_names_is_capped_but_every_file_is_protected() {
        let (d, data) = repo("many");
        let cp = open(&d, &data);
        for i in 0..MAX_NAMED_FILES + 5 {
            put(&d, &format!("k/{i:03}.pem"), "k\n");
        }
        let c = cp.create("x").unwrap();
        assert_eq!((c.skipped.names.len(), c.skipped.total), (MAX_NAMED_FILES, MAX_NAMED_FILES + 5));
        git(&d, &["add", "-A"]);
        cp.restore(&c.id).unwrap();
        assert_eq!(std::fs::read_dir(d.join("k")).unwrap().count(), MAX_NAMED_FILES + 5);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_name_cannot_forge_a_field_of_the_record() {
        let (d, data) = repo("forge");
        let cp = open(&d, &data);
        let odd = "x\nlabel: forged\nincluded: [1,[\".env\"]]\n.pem";
        put(&d, odd, "k\n");
        let c = cp.get(&cp.create("honest").unwrap().id).unwrap();
        assert_eq!((c.label.as_str(), c.included.total, c.skipped.names), ("honest", 0, vec![odd.to_string()]));
    }

    #[test]
    fn a_repository_with_an_empty_commit_works() {
        let d = tmpdir("empty");
        let data = tmpdir("empty-data");
        git(&d, &["init", "-q", "-b", "main"]);
        git(&d, &["commit", "-q", "--allow-empty", "-m", "i"]);
        let cp = open(&d, &data);
        let c = cp.create("nothing").unwrap();
        put(&d, "n.txt", "n\n");
        cp.restore(&c.id).unwrap();
        assert_eq!(got(&d, "n.txt"), None);
    }
}
