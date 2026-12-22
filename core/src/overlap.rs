//! overlap.rs -- announced plans and overlap reports between agents (roadmap SHP-4,
//! docs/roadmap/SHEPRD-CONCEPTS-PLAN.md; docs/features/overlap-reports.md).
//!
//! Purpose: path locks (`agent_locks.rs`) keep two agents in ONE checkout off the same file. Agents in separate worktrees
//! of one repository do not share files, yet their work collides at merge time. So each agent, or the person, announces
//! the paths it plans to touch, optionally with a symbol, and everyone can see who else plans the same path or symbol.
//! Before a commit the staged files are compared too. Idea credited to Sheprd's "pods" (Apache-2.0,
//! <https://github.com/sheprd-labs/sheprd>, docs only, no code copied; CREDITS.md).
//!
//! A hint, never permission: nothing here blocks a write or a commit, and nothing may rely on it for safety.
//!
//! Store: `<data>/overlap-plans/<repository key>/<announcer key>.json`. The repository key comes from the common git
//! folder, so every worktree of a repository shares one store. Each announcer (holder id + worktree) has its own file, so
//! two IDE windows never overwrite each other. A plan ends after [`PLAN_TTL_MS`] without a new announcement.
//!
//! Inputs and trust boundaries: holder ids, paths and symbols come from model output, the webview and other processes
//! through the files; staged paths come from git. All are untrusted: allow-listed on the way in and again on load
//! (CWE-20, CWE-22); a file that does not check out is skipped, so it cannot hide the others (CWE-502). Texts are shown
//! by React as text only (CWE-79).
//!
//! Security controls: caps on files, plans and results (CWE-400), regular files only (CWE-59), no path text in file names
//! (CWE-532), atomic writes (CWE-367).
//!
//! Dependencies: std, serde, serde_json; agent_locks (path rules), scm, store of this crate.

use crate::agent_locks::{conflicts, holder_ok, norm_path};
use crate::scm::{Repo, ScmError};
use crate::store;
use crate::workspace::{version_of, Workspace};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// How long a plan counts after it was last announced (4 hours).
pub const PLAN_TTL_MS: u64 = 4 * 60 * 60 * 1000;
/// Most plans of one announcer.
pub const MAX_PLANS: usize = 256;
/// Most announcers read per repository.
pub const MAX_ANNOUNCERS: usize = 128;
/// Most overlaps returned.
pub const MAX_OVERLAPS: usize = 200;
/// Longest symbol, in characters.
pub const MAX_SYMBOL: usize = 128;
/// Largest plan file (256 plans of the longest path and symbol fit).
const MAX_FILE: u64 = 1 << 20;
const SCHEMA: &str = "p2p-ide-overlap-plans/v1";

/// One read-change-write of a plan file at a time in this process (CWE-362). Other processes write other files.
static IO: Mutex<()> = Mutex::new(());

/// Why a call failed. Messages are fixed text (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlapError {
    Git(ScmError),
    BadHolder,
    BadPath,
    BadSymbol,
    Full,
    Io,
}

impl OverlapError {
    /// A short, path-free message.
    pub fn message(&self) -> &'static str {
        match self {
            OverlapError::Git(e) => e.message(),
            OverlapError::BadHolder => "that agent id is not allowed",
            OverlapError::BadPath => "write a plain path inside this folder",
            OverlapError::BadSymbol => "a symbol is one name of at most 128 characters, without spaces",
            OverlapError::Full => "too many plans; withdraw some first",
            OverlapError::Io => "the plans could not be saved",
        }
    }
}

/// One announced plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Normalised path relative to the checkout; `""` is all of it.
    pub path: String,
    pub symbol: Option<String>,
    pub announced_ms: u64,
}

/// One announcer's file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PlanFile {
    schema: String,
    holder: String,
    /// `Workspace::key` of the checkout it works in.
    tree: String,
    /// That checkout's folder name, for display.
    tree_name: String,
    plans: Vec<Plan>,
}

/// One plan with its announcer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Announced {
    pub holder: String,
    pub tree: String,
    pub tree_name: String,
    #[serde(flatten)]
    pub plan: Plan,
}

/// Why two plans overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The same path, or one is a folder above the other.
    Path,
    /// The same symbol name (also when it is announced in another file, for example after a move).
    Symbol,
}

/// Someone else's plan that overlaps `path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Overlap {
    /// Our path (announced or staged).
    pub path: String,
    pub kind: Kind,
    pub other: Announced,
}

/// Whether a symbol is allowed: 1..=128 letters, digits or the signs that qualified names use; no spaces (CWE-20).
pub fn symbol_ok(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= MAX_SYMBOL
        && s.chars().all(|c| c.is_alphanumeric() || "_:.$#<>~-@*&,[]()/".contains(c))
}

/// How two plans overlap, if they do.
pub fn overlap(a: (&str, Option<&str>), b: (&str, Option<&str>)) -> Option<Kind> {
    if a.1.is_some() && a.1 == b.1 {
        return Some(Kind::Symbol);
    }
    conflicts(a.0, b.0).then_some(Kind::Path)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn io() -> MutexGuard<'static, ()> {
    // The mutex guards no data of its own, so a poisoned one is still good to use.
    IO.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The plan store of one repository, seen by one announcer in one checkout.
#[derive(Debug, Clone)]
pub struct Plans {
    dir: PathBuf,
    holder: String,
    tree: String,
    tree_name: String,
}

impl Plans {
    /// * `ws` -- the checkout the announcer works in; it must be a repository. * `holder` -- its id ([`holder_ok`]).
    pub fn open(ws: &Workspace, data_dir: &Path, holder: &str) -> Result<Plans, OverlapError> {
        if !holder_ok(holder) {
            return Err(OverlapError::BadHolder);
        }
        let repo = Repo::open(ws).map_err(OverlapError::Git)?;
        let tree_name = ws.name().chars().filter(|c| !c.is_control()).take(80).collect();
        let dir = data_dir.join("overlap-plans").join(repo.key());
        Ok(Plans { dir, holder: holder.into(), tree: ws.key(), tree_name })
    }

    fn file(&self, holder: &str, tree: &str) -> PathBuf {
        self.dir.join(format!("{}.json", &version_of(format!("{holder}\0{tree}").as_bytes())[..32]))
    }

    /// Reads one file and drops ended plans; `None` when it is missing or does not check out.
    fn load(&self, file: &Path, now: u64) -> Option<PlanFile> {
        let b = store::read_capped(file, MAX_FILE).ok()?;
        let mut f: PlanFile = serde_json::from_slice(&b).ok()?;
        let plan_ok =
            |p: &Plan| norm_path(&p.path).as_ref() == Ok(&p.path) && p.symbol.as_deref().is_none_or(symbol_ok);
        let ok = f.schema == SCHEMA
            && holder_ok(&f.holder)
            && store::id_ok(&f.tree)
            && f.tree_name.chars().count() <= 80
            && !f.tree_name.chars().any(char::is_control)
            && f.plans.len() <= MAX_PLANS
            && f.plans.iter().all(plan_ok)
            // SECURITY: the name is bound to holder and worktree, so one announcer has one file.
            && self.file(&f.holder, &f.tree) == file;
        if !ok {
            return None;
        }
        // A time in the future (clock change, or written by hand) does not make a plan live longer.
        f.plans.iter_mut().for_each(|p| p.announced_ms = p.announced_ms.min(now));
        f.plans.retain(|p| now - p.announced_ms <= PLAN_TTL_MS);
        Some(f)
    }

    fn save(&self, f: &PlanFile) -> Result<(), OverlapError> {
        let file = self.file(&f.holder, &f.tree);
        if f.plans.is_empty() {
            return store::remove(&file).map_err(|_| OverlapError::Io);
        }
        let b = serde_json::to_vec(f).map_err(|_| OverlapError::Io)?;
        store::write_atomic(&file, &b).map_err(|_| OverlapError::Io)
    }

    fn mine(&self, now: u64) -> PlanFile {
        self.load(&self.file(&self.holder, &self.tree), now).unwrap_or_else(|| PlanFile {
            schema: SCHEMA.into(),
            holder: self.holder.clone(),
            tree: self.tree.clone(),
            tree_name: self.tree_name.clone(),
            plans: vec![],
        })
    }

    fn check(path: &str, symbol: Option<&str>) -> Result<String, OverlapError> {
        if symbol.is_some_and(|s| !symbol_ok(s)) {
            return Err(OverlapError::BadSymbol);
        }
        norm_path(path).map_err(|_| OverlapError::BadPath)
    }

    /// Announces (or renews) that this announcer plans to touch `path`, optionally only `symbol` in it.
    pub fn announce(&self, path: &str, symbol: Option<&str>) -> Result<(), OverlapError> {
        let path = Self::check(path, symbol)?;
        let _io = io();
        let now = now_ms();
        let mut f = self.mine(now);
        f.plans.retain(|p| !(p.path == path && p.symbol.as_deref() == symbol));
        if f.plans.len() >= MAX_PLANS {
            return Err(OverlapError::Full);
        }
        f.plans.push(Plan { path, symbol: symbol.map(str::to_string), announced_ms: now });
        self.save(&f)
    }

    /// Withdraws one of this announcer's plans; nothing happens when there is no such plan.
    pub fn withdraw(&self, path: &str, symbol: Option<&str>) -> Result<(), OverlapError> {
        let path = Self::check(path, symbol)?;
        let _io = io();
        let mut f = self.mine(now_ms());
        let n = f.plans.len();
        f.plans.retain(|p| !(p.path == path && p.symbol.as_deref() == symbol));
        if f.plans.len() == n {
            Ok(())
        } else {
            self.save(&f)
        }
    }

    /// Drops every plan of another announcer, for example of a window that was closed. The person's action.
    pub fn clear(&self, holder: &str, tree: &str) -> Result<(), OverlapError> {
        if !holder_ok(holder) || !store::id_ok(tree) {
            return Err(OverlapError::BadHolder);
        }
        let _io = io();
        store::remove(&self.file(holder, tree)).map_err(|_| OverlapError::Io)
    }

    /// Every live plan in the repository, newest first. Files that do not check out are skipped.
    pub fn all(&self) -> Vec<Announced> {
        let _io = io();
        let now = now_ms();
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return vec![] };
        let mut v = vec![];
        for e in rd.flatten().take(MAX_ANNOUNCERS) {
            let Some(f) = self.load(&e.path(), now) else { continue };
            if f.plans.is_empty() {
                let _ = store::remove(&e.path()); // everything in it ended
            }
            v.extend(f.plans.into_iter().map(|plan| Announced {
                holder: f.holder.clone(),
                tree: f.tree.clone(),
                tree_name: f.tree_name.clone(),
                plan,
            }));
        }
        v.sort_by(|a, b| b.plan.announced_ms.cmp(&a.plan.announced_ms).then_with(|| a.plan.path.cmp(&b.plan.path)));
        v
    }
}

/// Plans in `all` of holders not in `own` that overlap one of `targets` (path, symbol). At most one result per target and
/// plan, [`MAX_OVERLAPS`] in all.
///
/// * `own` -- the caller's holder ids (one window is both the person and its chat agent), in whatever worktree.
pub fn overlaps(all: &[Announced], own: &[String], targets: &[(String, Option<String>)]) -> Vec<Overlap> {
    let others: Vec<&Announced> = all.iter().filter(|a| !own.contains(&a.holder)).collect();
    let hits = targets.iter().flat_map(|(path, symbol)| {
        others.iter().filter_map(move |o| {
            let kind = overlap((path, symbol.as_deref()), (&o.plan.path, o.plan.symbol.as_deref()))?;
            Some(Overlap { path: path.clone(), kind, other: (*o).clone() })
        })
    });
    hits.take(MAX_OVERLAPS).collect()
}

/// The check before a commit: other holders' plans that overlap the files staged in this checkout. A staged path the
/// path rules refuse (odd characters) is left out. Read-only; it never stops the commit.
pub fn staged(ws: &Workspace, all: &[Announced], own: &[String]) -> Result<Vec<Overlap>, OverlapError> {
    let repo = Repo::open(ws).map_err(OverlapError::Git)?;
    let paths = repo.staged_paths().map_err(OverlapError::Git)?;
    let targets: Vec<_> = paths.iter().filter_map(|p| norm_path(p).ok()).map(|p| (p, None)).collect();
    Ok(overlaps(all, own, &targets))
}
