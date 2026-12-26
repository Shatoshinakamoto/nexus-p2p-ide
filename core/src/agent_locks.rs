//! agent_locks.rs -- path-scoped advisory locks between agents working in the same checkout (roadmap SHP-1,
//! docs/roadmap/SHEPRD-CONCEPTS-PLAN.md; docs/features/agent-path-locks.md).
//!
//! Purpose: when several agents (IDE chat agents, missions, NEXUS or TandemForge agents through the same store) edit
//! one checkout, two of them can rewrite the same file and one change is silently lost (CWE-362, CWE-367). Each agent
//! *claims* the files or folders it is about to edit; a second agent that wants an overlapping path is told who holds
//! it and can wait. `workspace_lock.rs` already gives one IDE *window* a lease on a whole folder; this module works one
//! level finer, between agents, per path. Idea credited to Sheprd's `lock` command (Apache-2.0,
//! <https://github.com/sheprd-labs/sheprd>, behaviour read from its docs, no code copied; CREDITS.md).
//!
//! Rules:
//!   * Two paths conflict when they are equal or one is a component-prefix ancestor of the other (`src/foo` conflicts
//!     with `src/foo/bar.rs`, not with `src/foobar`). The empty path `""` is the whole checkout.
//!   * A claim is atomic: every path is granted or none is.
//!   * Leases expire after `idle_ttl_ms` without renewal (claiming again renews), so a crashed agent never blocks the
//!     others for long. Turn-scoped leases are also released by `release_turn` at the end of the agent's turn.
//!   * Waiters queue first-in first-out; a newer claim that overlaps an older waiter waits behind it (a starvation
//!     barrier, so a wide claim is not starved by a stream of narrow ones).
//!   * Before a holder starts waiting, the wait-for graph (waiter -> holders and earlier waiters that block it) is
//!     checked for a cycle through the new waiter; a wait that would deadlock is refused at once with the cycle.
//!   * Only the person (`Actor::Person`) can break another holder's lock (`force_unlock`).
//!
//! Inputs and trust boundaries: holder ids and paths come from agent tool calls (untrusted model output) and the
//! webview. Holder ids are allow-listed (`holder_ok`), paths are normalised and allow-listed (`norm_path`, CWE-22,
//! CWE-20); counts are capped (CWE-400). The persisted table lives in the IDE's data folder under a name derived from
//! the folder hash (`projects::folder_key`), never in the repository and with no path text in the file name.
//!
//! Security controls: CWE-362/CWE-367 (coordinated writes), CWE-833 (deadlock refused, not entered), CWE-400 (caps on
//! holders, paths per claim, waiters, file size), CWE-20/CWE-22 (allow-lists), NIST AC-3 (only the person may break a
//! lock), NIST AU-2 (every grant/release/expiry/force/deadlock is returned as an event for the audit log). These are
//! advisory locks for cooperating agents, NOT a security boundary: writes still go through `Workspace` confinement and
//! the person's approvals.
//!
//! Dependencies: std, serde/serde_json (persisted table) -- already in this crate.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

/// Default idle time before a lease expires (15 minutes).
pub const DEFAULT_IDLE_TTL_MS: u64 = 15 * 60 * 1000;
/// Most paths in one claim.
pub const MAX_PATHS_PER_CLAIM: usize = 64;
/// Most leases in one table.
pub const MAX_LEASES: usize = 4096;
/// Most parked waiters in one table.
pub const MAX_WAITERS: usize = 256;
/// Longest normalised path, in bytes.
pub const MAX_PATH_BYTES: usize = 1024;
/// Largest persisted table file, in bytes (CWE-400).
pub const MAX_TABLE_BYTES: u64 = 4 << 20;
/// Schema tag of the persisted table.
pub const TABLE_SCHEMA: &str = "p2p-ide-agent-locks/v1";

/// Who is asking. Only the person may break someone else's lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Person,
    Agent,
}

/// Why a lock call was refused. Messages are fixed text (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// Holder id not in the allowed format.
    BadHolder,
    /// A path is absolute, has `..`, a drive prefix, a control character or is too long.
    BadPath,
    /// No paths, or more than `MAX_PATHS_PER_CLAIM`.
    BadCount,
    /// Table limits reached.
    Full,
    /// Waiting would close a cycle in the wait-for graph; the holders in the cycle, starting with the caller.
    Deadlock(Vec<String>),
    /// The path is held by another holder (for `release` of someone else's lock without `Actor::Person`).
    NotOwner,
}

impl LockError {
    /// A short message for the person or the agent.
    pub fn message(&self) -> &'static str {
        match self {
            LockError::BadHolder => "That agent id is not allowed.",
            LockError::BadPath => "That path is not a plain path inside the checkout.",
            LockError::BadCount => "A claim needs between 1 and 64 paths.",
            LockError::Full => "Too many locks or waiters right now.",
            LockError::Deadlock(_) => "Waiting would deadlock with another agent; release your locks first.",
            LockError::NotOwner => "Only the person can break another agent's lock.",
        }
    }
}

/// Whether a holder id is allowed: 1..=64 of `A-Z a-z 0-9 . _ : -` (CWE-20).
pub fn holder_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 64
        && h.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// Normalises a path relative to the checkout: `\` and repeated `/` become one `/`, leading `./` and trailing `/`
/// are dropped, `.` components dropped; `""` or `.` mean the whole checkout.
///
/// Security: refuses absolute paths, `..`, drive or UNC prefixes, `:` and control characters (CWE-22, CWE-20).
pub fn norm_path(p: &str) -> Result<String, LockError> {
    if p.len() > MAX_PATH_BYTES || p.chars().any(|c| c.is_control() || c == ':') {
        return Err(LockError::BadPath);
    }
    let p = p.replace('\\', "/");
    if p.starts_with('/') {
        return Err(LockError::BadPath);
    }
    let mut parts = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(LockError::BadPath),
            c => parts.push(c),
        }
    }
    Ok(parts.join("/"))
}

/// Whether two normalised paths conflict: equal, or one is a component-prefix ancestor of the other.
pub fn conflicts(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() || a == b {
        return true;
    }
    let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
    long.starts_with(short) && long.as_bytes()[short.len()] == b'/'
}

/// One granted lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub path: String,
    pub holder: String,
    /// Released by `release_turn` at the end of the holder's turn.
    pub turn_scoped: bool,
    /// Free-text reason (cleaned, at most 120 characters).
    pub reason: String,
    pub granted_ms: u64,
    pub renewed_ms: u64,
}

/// One parked waiter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiter {
    pub holder: String,
    pub paths: Vec<String>,
    pub turn_scoped: bool,
    pub reason: String,
    pub since_ms: u64,
}

/// What happened, for the audit log and the UI (NIST AU-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockEvent {
    Granted { holder: String, paths: Vec<String> },
    Released { holder: String, paths: Vec<String> },
    Expired { holder: String, paths: Vec<String> },
    ForceUnlocked { holder: String, paths: Vec<String> },
    Deadlock { cycle: Vec<String> },
}

/// Result of a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// Every path is now held by the caller.
    Granted,
    /// Blocked by these holders (and/or earlier waiters); the caller was parked as a waiter when `wait` was true.
    Blocked { by: Vec<String>, parked: bool },
}

/// The lock table of one checkout.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockTable {
    pub schema: String,
    pub idle_ttl_ms: u64,
    pub leases: Vec<Lease>,
    pub waiters: VecDeque<Waiter>,
}

fn clean_reason(r: &str) -> String {
    let s: String = r.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    s.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(120).collect()
}

impl LockTable {
    /// An empty table with the given idle TTL (0 means the default).
    pub fn new(idle_ttl_ms: u64) -> LockTable {
        LockTable {
            schema: TABLE_SCHEMA.into(),
            idle_ttl_ms: if idle_ttl_ms == 0 { DEFAULT_IDLE_TTL_MS } else { idle_ttl_ms },
            leases: Vec::new(),
            waiters: VecDeque::new(),
        }
    }

    fn norm_all(paths: &[&str]) -> Result<Vec<String>, LockError> {
        if paths.is_empty() || paths.len() > MAX_PATHS_PER_CLAIM {
            return Err(LockError::BadCount);
        }
        let mut v: Vec<String> = paths.iter().map(|p| norm_path(p)).collect::<Result<_, _>>()?;
        v.sort();
        v.dedup();
        Ok(v)
    }

    /// Holders (other than `holder`) whose leases conflict with `paths`.
    fn blocking_holders(&self, holder: &str, paths: &[String]) -> BTreeSet<String> {
        self.leases
            .iter()
            .filter(|l| l.holder != holder && paths.iter().any(|p| conflicts(p, &l.path)))
            .map(|l| l.holder.clone())
            .collect()
    }

    /// Waiters queued before position `upto` (other than `holder`) whose paths conflict with `paths`.
    fn blocking_waiters(&self, holder: &str, paths: &[String], upto: usize) -> BTreeSet<String> {
        self.waiters
            .iter()
            .take(upto)
            .filter(|w| w.holder != holder && w.paths.iter().any(|a| paths.iter().any(|b| conflicts(a, b))))
            .map(|w| w.holder.clone())
            .collect()
    }

    /// Wait-for edges: waiter -> every holder or earlier waiter that blocks it.
    fn edges(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut g: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (i, w) in self.waiters.iter().enumerate() {
            let mut b = self.blocking_holders(&w.holder, &w.paths);
            b.extend(self.blocking_waiters(&w.holder, &w.paths, i));
            g.entry(w.holder.clone()).or_default().extend(b);
        }
        g
    }

    /// A path from any of `from` back to `target` in the wait-for graph, if one exists (the deadlock cycle).
    fn cycle(&self, target: &str, from: &BTreeSet<String>) -> Option<Vec<String>> {
        let g = self.edges();
        for start in from {
            // Depth-first search with an explicit stack and visited set (bounded by the number of holders).
            let mut stack = vec![(start.clone(), vec![target.to_string(), start.clone()])];
            let mut seen = BTreeSet::new();
            while let Some((node, path)) = stack.pop() {
                if node == target {
                    let mut p = path;
                    p.pop();
                    return Some(p);
                }
                if !seen.insert(node.clone()) {
                    continue;
                }
                for next in g.get(&node).into_iter().flatten() {
                    let mut p = path.clone();
                    p.push(next.clone());
                    stack.push((next.clone(), p));
                }
            }
        }
        None
    }

    /// Drops leases idle for longer than the TTL, then grants waiters that can now proceed.
    pub fn expire(&mut self, now_ms: u64) -> Vec<LockEvent> {
        let ttl = self.idle_ttl_ms;
        let mut gone: BTreeMap<String, Vec<String>> = BTreeMap::new();
        self.leases.retain(|l| {
            let live = now_ms.saturating_sub(l.renewed_ms) <= ttl;
            if !live {
                gone.entry(l.holder.clone()).or_default().push(l.path.clone());
            }
            live
        });
        let mut ev: Vec<LockEvent> =
            gone.into_iter().map(|(holder, paths)| LockEvent::Expired { holder, paths }).collect();
        ev.extend(self.grant_waiters(now_ms));
        ev
    }

    fn grant(&mut self, holder: &str, paths: &[String], turn_scoped: bool, reason: &str, now_ms: u64) {
        for p in paths {
            if let Some(l) = self.leases.iter_mut().find(|l| l.holder == holder && l.path == *p) {
                l.renewed_ms = now_ms;
                l.turn_scoped = l.turn_scoped && turn_scoped; // a manual claim makes the lease outlive the turn
                continue;
            }
            self.leases.push(Lease {
                path: p.clone(),
                holder: holder.into(),
                turn_scoped,
                reason: clean_reason(reason),
                granted_ms: now_ms,
                renewed_ms: now_ms,
            });
        }
    }

    /// Grants parked waiters in FIFO order where nothing (no lease, no earlier waiter) blocks them.
    fn grant_waiters(&mut self, now_ms: u64) -> Vec<LockEvent> {
        let mut ev = Vec::new();
        let mut i = 0;
        while i < self.waiters.len() {
            let w = self.waiters[i].clone();
            if self.blocking_holders(&w.holder, &w.paths).is_empty()
                && self.blocking_waiters(&w.holder, &w.paths, i).is_empty()
                && self.leases.len() + w.paths.len() <= MAX_LEASES
            {
                self.waiters.remove(i);
                self.grant(&w.holder, &w.paths, w.turn_scoped, &w.reason, now_ms);
                ev.push(LockEvent::Granted { holder: w.holder, paths: w.paths });
            } else {
                i += 1;
            }
        }
        ev
    }

    /// Claims `paths` for `holder`, atomically.
    ///
    /// * `turn_scoped` -- released by `release_turn` at the end of the holder's turn.
    /// * `wait` -- when blocked, park the caller as a FIFO waiter (it is granted later by `release`/`expire`);
    ///   refused with `Deadlock` if waiting would close a cycle.
    ///
    /// Claiming paths the caller already holds renews them. Returns the outcome and the events it caused.
    pub fn claim(
        &mut self,
        holder: &str,
        paths: &[&str],
        turn_scoped: bool,
        reason: &str,
        wait: bool,
        now_ms: u64,
    ) -> Result<(Claim, Vec<LockEvent>), LockError> {
        if !holder_ok(holder) {
            return Err(LockError::BadHolder);
        }
        let paths = Self::norm_all(paths)?;
        let mut ev = self.expire(now_ms);
        // A holder has at most one parked request; a new claim replaces it.
        let mut parked_at = self.waiters.len();
        if let Some(i) = self.waiters.iter().position(|w| w.holder == holder) {
            self.waiters.remove(i);
            parked_at = i.min(self.waiters.len());
        }
        let mut by = self.blocking_holders(holder, &paths);
        by.extend(self.blocking_waiters(holder, &paths, parked_at));
        if by.is_empty() {
            if self.leases.len() + paths.len() > MAX_LEASES {
                return Err(LockError::Full);
            }
            self.grant(holder, &paths, turn_scoped, reason, now_ms);
            ev.push(LockEvent::Granted { holder: holder.into(), paths });
            return Ok((Claim::Granted, ev));
        }
        if !wait {
            return Ok((Claim::Blocked { by: by.into_iter().collect(), parked: false }, ev));
        }
        // SECURITY: refuse a wait that closes a cycle (CWE-833) instead of letting two agents hang forever.
        if let Some(cycle) = self.cycle(holder, &by) {
            ev.push(LockEvent::Deadlock { cycle: cycle.clone() });
            return Err(LockError::Deadlock(cycle));
        }
        if self.waiters.len() >= MAX_WAITERS {
            return Err(LockError::Full);
        }
        let w = Waiter { holder: holder.into(), paths, turn_scoped, reason: clean_reason(reason), since_ms: now_ms };
        self.waiters.insert(parked_at, w);
        Ok((Claim::Blocked { by: by.into_iter().collect(), parked: true }, ev))
    }

    /// Releases `paths` (or everything when `paths` is empty) held by `holder`, and drops its parked request.
    pub fn release(&mut self, holder: &str, paths: &[&str], now_ms: u64) -> Result<Vec<LockEvent>, LockError> {
        if !holder_ok(holder) {
            return Err(LockError::BadHolder);
        }
        let want: Option<Vec<String>> =
            if paths.is_empty() { None } else { Some(paths.iter().map(|p| norm_path(p)).collect::<Result<_, _>>()?) };
        let mut freed = Vec::new();
        self.leases.retain(|l| {
            let hit = l.holder == holder && want.as_ref().is_none_or(|w| w.contains(&l.path));
            if hit {
                freed.push(l.path.clone());
            }
            !hit
        });
        if want.is_none() {
            self.waiters.retain(|w| w.holder != holder);
        }
        let mut ev = Vec::new();
        if !freed.is_empty() {
            ev.push(LockEvent::Released { holder: holder.into(), paths: freed });
        }
        ev.extend(self.expire(now_ms));
        Ok(ev)
    }

    /// Releases the turn-scoped leases of `holder` (call at the end of its turn); manual claims stay.
    pub fn release_turn(&mut self, holder: &str, now_ms: u64) -> Result<Vec<LockEvent>, LockError> {
        if !holder_ok(holder) {
            return Err(LockError::BadHolder);
        }
        let mut freed = Vec::new();
        self.leases.retain(|l| {
            let hit = l.holder == holder && l.turn_scoped;
            if hit {
                freed.push(l.path.clone());
            }
            !hit
        });
        self.waiters.retain(|w| !(w.holder == holder && w.turn_scoped));
        let mut ev = Vec::new();
        if !freed.is_empty() {
            ev.push(LockEvent::Released { holder: holder.into(), paths: freed });
        }
        ev.extend(self.expire(now_ms));
        Ok(ev)
    }

    /// Breaks every lease (of any holder) that conflicts with `paths`. Person only (NIST AC-3).
    pub fn force_unlock(&mut self, actor: Actor, paths: &[&str], now_ms: u64) -> Result<Vec<LockEvent>, LockError> {
        if actor != Actor::Person {
            return Err(LockError::NotOwner);
        }
        let paths = Self::norm_all(paths)?;
        let mut broken: BTreeMap<String, Vec<String>> = BTreeMap::new();
        self.leases.retain(|l| {
            let hit = paths.iter().any(|p| conflicts(p, &l.path));
            if hit {
                broken.entry(l.holder.clone()).or_default().push(l.path.clone());
            }
            !hit
        });
        let mut ev: Vec<LockEvent> =
            broken.into_iter().map(|(holder, paths)| LockEvent::ForceUnlocked { holder, paths }).collect();
        ev.extend(self.expire(now_ms));
        Ok(ev)
    }

    /// Who else holds a lease conflicting with `path` (empty: free or held by `holder` itself). Changes nothing.
    pub fn check(&self, holder: &str, path: &str, now_ms: u64) -> Result<Vec<String>, LockError> {
        let p = norm_path(path)?;
        let ttl = self.idle_ttl_ms;
        let set: BTreeSet<String> = self
            .leases
            .iter()
            .filter(|l| l.holder != holder && now_ms.saturating_sub(l.renewed_ms) <= ttl && conflicts(&p, &l.path))
            .map(|l| l.holder.clone())
            .collect();
        Ok(set.into_iter().collect())
    }

    /// Whether `holder` may write `path` now: true when it holds a covering lease itself, or nobody holds a
    /// conflicting one. Agent write tools call this before each write.
    pub fn may_write(&self, holder: &str, path: &str, now_ms: u64) -> Result<bool, LockError> {
        Ok(self.check(holder, path, now_ms)?.is_empty())
    }
}

/// Where the persisted table of one checkout lives: `<data_dir>/agent-locks/<folder key>.json`.
pub fn table_path(data_dir: &Path, root: &Path) -> PathBuf {
    data_dir.join("agent-locks").join(format!("{}.json", crate::projects::folder_key(root)))
}

/// Loads a persisted table; a missing file is an empty table. A file that is too large, not a regular file, or not
/// this schema is refused rather than trusted (fail closed; CWE-400, CWE-59, CWE-502).
pub fn load(file: &Path) -> Result<LockTable, LockError> {
    match std::fs::symlink_metadata(file) {
        Err(_) => return Ok(LockTable::new(0)),
        Ok(m) if !m.is_file() || m.len() > MAX_TABLE_BYTES => return Err(LockError::Full),
        Ok(_) => {}
    }
    let bytes = std::fs::read(file).map_err(|_| LockError::Full)?;
    let t: LockTable = serde_json::from_slice(&bytes).map_err(|_| LockError::Full)?;
    let bad_path = |p: &String| norm_path(p).ok().as_ref() != Some(p);
    if t.schema != TABLE_SCHEMA
        || t.leases.len() > MAX_LEASES
        || t.waiters.len() > MAX_WAITERS
        || t.leases.iter().any(|l| !holder_ok(&l.holder) || bad_path(&l.path))
        || t.waiters.iter().any(|w| !holder_ok(&w.holder) || w.paths.iter().any(bad_path))
    {
        return Err(LockError::Full);
    }
    Ok(t)
}

/// Saves a table: written to a temporary sibling file with a name no other writer uses (process id, a per-process
/// counter and random bytes), then renamed over the old one, so a crash never leaves half a table and two IDE
/// processes never write the same temporary file (CWE-367, CWE-377; found by PC check SHP-PC-2, where a shared
/// `.json.tmp` name let two windows corrupt the table). Callers hold [`guard`] around load-modify-save.
pub fn save(file: &Path, t: &LockTable) -> Result<(), LockError> {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = file.parent().ok_or(LockError::Full)?;
    std::fs::create_dir_all(dir).map_err(|_| LockError::Full)?;
    let mut rnd = [0u8; 8];
    // SECURITY: CSPRNG suffix; with pid + counter the name is unique even if the random source failed (CWE-377).
    let _ = getrandom::getrandom(&mut rnd);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = file.file_name().and_then(|x| x.to_str()).ok_or(LockError::Full)?;
    let tmp = dir.join(format!(".{name}.{}-{n}-{:016x}.tmp", std::process::id(), u64::from_le_bytes(rnd)));
    let bytes = serde_json::to_vec(t).map_err(|_| LockError::Full)?;
    let written = (|| {
        use std::io::Write;
        // SECURITY: create_new never follows or reuses an existing file or link at the temporary name (CWE-59).
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        // SECURITY: owner-only from the start; the table names files of the project (CWE-276, CWE-732).
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()
    })();
    if written.is_err() || std::fs::rename(&tmp, file).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(LockError::Full);
    }
    Ok(())
}

/// How long [`guard`] waits for another process before giving up.
const GUARD_WAIT_MS: u64 = 15_000;

/// Holds the cross-process lock of one table file until dropped (the operating system also releases it if the
/// process dies, so a crash never leaves the table locked).
pub struct TableGuard {
    _file: std::fs::File,
}

/// Takes the cross-process lock for `file` (an OS file lock on the sibling `<file>.lock`), waiting up to three
/// seconds. Every load-modify-save of the table, in every IDE window, runs under it, so two windows cannot interleave
/// their reads and writes (CWE-362, CWE-367; PC check SHP-PC-2).
///
/// Errors: `LockError::Full` when the lock cannot be opened or stays busy; callers treat that as "locks unavailable"
/// (they are advisory hints) rather than waiting forever (CWE-833).
pub fn guard(file: &Path) -> Result<TableGuard, LockError> {
    let dir = file.parent().ok_or(LockError::Full)?;
    std::fs::create_dir_all(dir).map_err(|_| LockError::Full)?;
    let mut name = file.as_os_str().to_owned();
    name.push(".lock");
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(PathBuf::from(name))
        .map_err(|_| LockError::Full)?;
    let start = std::time::Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(TableGuard { _file: f }),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed().as_millis() < u128::from(GUARD_WAIT_MS) => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(_) => return Err(LockError::Full),
        }
    }
}

/// Loads the table like [`load`], but a regular file that cannot be read as a table (cut short, not JSON, wrong
/// schema, bad ids) is moved aside to `<file>.bad` (replacing an older one) and an empty table is returned with
/// `true`, so one damaged file never disables locks until someone deletes it by hand (PC check SHP-PC-2).
/// Call under [`guard`].
///
/// Security: leases are advisory hints between cooperating agents, so starting empty loses no protection that
/// approvals and workspace confinement do not still give; nothing from the damaged file is trusted (CWE-502). A path
/// that is not a regular file, or is over the size cap, is still refused (CWE-59, CWE-400).
pub fn load_or_reset(file: &Path) -> Result<(LockTable, bool), LockError> {
    match load(file) {
        Ok(t) => Ok((t, false)),
        Err(e) => match std::fs::symlink_metadata(file) {
            Ok(m) if m.is_file() && m.len() <= MAX_TABLE_BYTES => {
                let mut bad = file.as_os_str().to_owned();
                bad.push(".bad");
                std::fs::rename(file, PathBuf::from(bad)).map_err(|_| e)?;
                Ok((LockTable::new(0), true))
            }
            _ => Err(e),
        },
    }
}

/// Milliseconds since the Unix epoch (0 if the clock is before it).
fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// What a write claim through [`TurnLocks`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteClaim {
    /// The caller holds the path until [`TurnLocks::release`].
    Granted,
    /// These other agents hold the path (or wait for it in front of us); do not write.
    Held(Vec<String>),
    /// The lock table could not be used (damaged, full, disk error). The locks are advisory, so the caller goes on
    /// without one; the version check on write still catches a lost update (CWE-367).
    Unavailable,
}

/// One agent's turn-scoped locks in the persisted table of one checkout. Each call loads, changes and saves the table
/// under the process-wide `io` mutex and lets go of it before returning, so it is never held while a model answers or a
/// person decides. Never waits for another agent (no parking), so it cannot deadlock (CWE-833).
///
/// Dropping it releases every lease it took: success, error, Stop and a panic that unwinds all end the same way. A
/// killed process leaves its leases to the idle expiry.
#[derive(Debug)]
pub struct TurnLocks {
    file: PathBuf,
    holder: String,
    io: std::sync::Arc<std::sync::Mutex<()>>,
    /// True once a claim was granted, so a turn that wrote nothing never touches the table file.
    claimed: std::sync::atomic::AtomicBool,
}

impl TurnLocks {
    /// * `file` -- from [`table_path`]; * `holder` -- this agent's id ([`holder_ok`]); * `io` -- the process-wide mutex
    ///   that every reader and writer of the table shares (CWE-362).
    pub fn new(file: PathBuf, holder: String, io: std::sync::Arc<std::sync::Mutex<()>>) -> TurnLocks {
        TurnLocks { file, holder, io, claimed: std::sync::atomic::AtomicBool::new(false) }
    }

    fn io(&self) -> std::sync::MutexGuard<'_, ()> {
        // The mutex guards no data of its own, so a poisoned one is still good to use.
        self.io.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Claims `rel` for this turn (or renews it) without waiting.
    pub fn claim(&self, rel: &str) -> WriteClaim {
        let _io = self.io();
        // SECURITY: the OS file lock keeps other IDE windows out of this load-modify-save (CWE-362).
        let Ok(_g) = guard(&self.file) else { return WriteClaim::Unavailable };
        let Ok((mut t, _)) = load_or_reset(&self.file) else { return WriteClaim::Unavailable };
        match t.claim(&self.holder, &[rel], true, "chat assistant is changing this file", false, now_ms()) {
            Ok((Claim::Granted, _)) => {
                if save(&self.file, &t).is_err() {
                    return WriteClaim::Unavailable;
                }
                self.claimed.store(true, std::sync::atomic::Ordering::SeqCst);
                WriteClaim::Granted
            }
            Ok((Claim::Blocked { by, .. }, _)) => WriteClaim::Held(by),
            Err(_) => WriteClaim::Unavailable,
        }
    }

    /// Releases this holder's turn-scoped leases (also called on drop). Safe to call again.
    pub fn release(&self) {
        if !self.claimed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let _io = self.io();
        let Ok(_g) = guard(&self.file) else { return };
        if let Ok((mut t, _)) = load_or_reset(&self.file) {
            if t.release_turn(&self.holder, now_ms()).is_ok() {
                let _ = save(&self.file, &t);
            }
        }
    }
}

impl Drop for TurnLocks {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted(r: Result<(Claim, Vec<LockEvent>), LockError>) -> bool {
        matches!(r, Ok((Claim::Granted, _)))
    }

    #[test]
    fn path_rules() {
        assert_eq!(norm_path("./src//foo/").unwrap(), "src/foo");
        assert_eq!(norm_path("src\\foo.rs").unwrap(), "src/foo.rs");
        assert_eq!(norm_path(".").unwrap(), "");
        for bad in ["/etc/passwd", "../x", "a/../../b", "C:\\x", "a\u{0}b", "a\nb"] {
            assert_eq!(norm_path(bad), Err(LockError::BadPath), "{bad:?}");
        }
        assert!(conflicts("src/foo", "src/foo/bar.rs"));
        assert!(conflicts("src/foo/bar.rs", "src/foo"));
        assert!(!conflicts("src/foo", "src/foobar"));
        assert!(conflicts("", "anything"));
        assert!(holder_ok("agent:chat-1") && !holder_ok("") && !holder_ok("a b") && !holder_ok(&"x".repeat(65)));
    }

    #[test]
    fn atomic_claims_and_renewal() {
        let mut t = LockTable::new(0);
        assert!(granted(t.claim("a", &["src/x.rs", "README.md"], false, "edit", false, 0)));
        // b wants one free and one held path: nothing is granted (atomic).
        let (c, _) = t.claim("b", &["docs/y.md", "src"], false, "", false, 1).unwrap();
        assert_eq!(c, Claim::Blocked { by: vec!["a".into()], parked: false });
        assert!(t.leases.iter().all(|l| l.holder == "a"));
        assert!(granted(t.claim("b", &["src/xy.rs"], false, "", false, 2)), "sibling name does not conflict");
        assert!(granted(t.claim("a", &["src/x.rs"], false, "", false, 5)), "re-claim renews");
        assert_eq!(t.leases.iter().find(|l| l.path == "src/x.rs").unwrap().renewed_ms, 5);
        assert!(t.may_write("a", "src/x.rs", 6).unwrap());
        assert!(!t.may_write("b", "src/x.rs", 6).unwrap());
        assert_eq!(t.check("b", "src", 6).unwrap(), vec!["a".to_string()]);
    }

    #[test]
    fn waiters_are_granted_fifo_on_release() {
        let mut t = LockTable::new(0);
        assert!(granted(t.claim("a", &["src"], false, "", false, 0)));
        let (c, _) = t.claim("b", &["src/one.rs"], false, "", true, 1).unwrap();
        assert!(matches!(c, Claim::Blocked { parked: true, .. }));
        let (c, _) = t.claim("c", &["src/one.rs"], false, "", true, 2).unwrap();
        assert!(matches!(c, Claim::Blocked { parked: true, .. }));
        let ev = t.release("a", &[], 3).unwrap();
        assert!(ev.contains(&LockEvent::Granted { holder: "b".into(), paths: vec!["src/one.rs".into()] }));
        assert_eq!(t.waiters.len(), 1, "c still waits behind b");
        t.release("b", &[], 4).unwrap();
        assert!(t.waiters.is_empty() && t.leases.iter().any(|l| l.holder == "c"));
    }

    #[test]
    fn starvation_barrier_blocks_newcomers_behind_an_older_waiter() {
        let mut t = LockTable::new(0);
        assert!(granted(t.claim("a", &["src/a.rs"], false, "", false, 0)));
        // w wants the whole checkout and waits.
        t.claim("w", &[""], false, "", true, 1).unwrap();
        // n wants a free file, but it overlaps w's earlier request: n must wait behind w.
        let (c, _) = t.claim("n", &["docs/x.md"], false, "", false, 2).unwrap();
        assert_eq!(c, Claim::Blocked { by: vec!["w".into()], parked: false });
    }

    #[test]
    fn deadlock_is_refused_with_the_cycle() {
        let mut t = LockTable::new(0);
        assert!(granted(t.claim("a", &["x"], false, "", false, 0)));
        assert!(granted(t.claim("b", &["y"], false, "", false, 0)));
        t.claim("a", &["y"], false, "", true, 1).unwrap(); // a waits for b
        let r = t.claim("b", &["x"], false, "", true, 2); // b would wait for a: cycle
        assert_eq!(r, Err(LockError::Deadlock(vec!["b".into(), "a".into()])));
        assert!(!t.waiters.iter().any(|w| w.holder == "b"), "the refused waiter is not parked");
        // Three-way cycle.
        let mut t = LockTable::new(0);
        for (h, p) in [("a", "1"), ("b", "2"), ("c", "3")] {
            assert!(granted(t.claim(h, &[p], false, "", false, 0)));
        }
        t.claim("a", &["2"], false, "", true, 1).unwrap();
        t.claim("b", &["3"], false, "", true, 1).unwrap();
        match t.claim("c", &["1"], false, "", true, 1) {
            Err(LockError::Deadlock(c)) => assert_eq!(c, vec!["c", "a", "b"]),
            other => panic!("expected deadlock, got {other:?}"),
        }
    }

    #[test]
    fn idle_expiry_and_turn_scope() {
        let mut t = LockTable::new(1000);
        assert!(granted(t.claim("a", &["x"], true, "", false, 0)));
        assert!(granted(t.claim("a", &["y"], false, "", false, 0)));
        let ev = t.release_turn("a", 10).unwrap();
        assert_eq!(ev, vec![LockEvent::Released { holder: "a".into(), paths: vec!["x".into()] }]);
        assert!(t.leases.iter().any(|l| l.path == "y"), "manual claim survives the turn");
        let ev = t.expire(2000);
        assert_eq!(ev, vec![LockEvent::Expired { holder: "a".into(), paths: vec!["y".into()] }]);
        assert!(t.leases.is_empty());
    }

    #[test]
    fn only_the_person_can_force_unlock() {
        let mut t = LockTable::new(0);
        assert!(granted(t.claim("a", &["src/x.rs"], false, "", false, 0)));
        assert_eq!(t.force_unlock(Actor::Agent, &["src"], 1), Err(LockError::NotOwner));
        let ev = t.force_unlock(Actor::Person, &["src"], 1).unwrap();
        assert_eq!(ev, vec![LockEvent::ForceUnlocked { holder: "a".into(), paths: vec!["src/x.rs".into()] }]);
    }

    #[test]
    fn hostile_inputs_are_refused() {
        let mut t = LockTable::new(0);
        assert_eq!(t.claim("a b", &["x"], false, "", false, 0), Err(LockError::BadHolder));
        assert_eq!(t.claim("a", &[], false, "", false, 0), Err(LockError::BadCount));
        let many: Vec<String> = (0..65).map(|i| format!("f{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(t.claim("a", &many, false, "", false, 0), Err(LockError::BadCount));
        assert_eq!(t.claim("a", &["../outside"], false, "", false, 0), Err(LockError::BadPath));
        assert!(granted(t.claim("a", &["x"], false, "line1\nFAKE AUDIT LINE", false, 0)));
        assert_eq!(t.leases[0].reason, "line1 FAKE AUDIT LINE", "log injection flattened (CWE-117)");
    }

    #[test]
    fn persist_round_trip_and_refuse_tampered_tables() {
        let dir = std::env::temp_dir().join(format!("p2pide-locks-{}-{}", std::process::id(), line!()));
        let f = table_path(&dir, Path::new("/tmp/some/checkout"));
        assert!(f.starts_with(dir.join("agent-locks")));
        assert!(!f.to_string_lossy().contains("checkout"), "no path text in the file name (CWE-532)");
        let mut t = load(&f).unwrap();
        assert!(granted(t.claim("a", &["x"], false, "", false, 0)));
        save(&f, &t).unwrap();
        assert_eq!(load(&f).unwrap(), t);
        let mut bad = t.clone();
        bad.leases[0].path = "../escape".into();
        std::fs::write(&f, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert_eq!(load(&f), Err(LockError::Full));
        std::fs::write(&f, b"{not json").unwrap();
        assert_eq!(load(&f), Err(LockError::Full));
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// PC check SHP-PC-2: several writers (each with its own lock-file handle, as separate IDE windows have) hammer
    /// one table; no claim is lost, no load ever fails, and no temporary file is left behind.
    #[test]
    fn many_writers_share_one_table_file() {
        let dir = std::env::temp_dir().join(format!("p2pide-locks-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("t.json");
        let rounds = 150;
        let workers: Vec<_> = (0..4)
            .map(|w| {
                let file = file.clone();
                std::thread::spawn(move || {
                    let mut failures = 0;
                    for r in 0..rounds {
                        let g = guard(&file).expect("guard");
                        let (mut t, reset) = load_or_reset(&file).expect("load");
                        failures += usize::from(reset);
                        let holder = format!("w{w}");
                        let path = format!("src/w{w}/f{r}.rs");
                        assert!(matches!(
                            t.claim(&holder, &[&path], false, "race", false, 1).unwrap().0,
                            Claim::Granted
                        ));
                        save(&file, &t).expect("save");
                        drop(g);
                    }
                    failures
                })
            })
            .collect();
        let resets: usize = workers.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(resets, 0, "the table was never found damaged");
        assert_eq!(load(&file).unwrap().leases.len(), 4 * rounds, "no writer's claim was lost");
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(left.iter().all(|n| !n.to_string_lossy().ends_with(".tmp")), "{left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A damaged table is moved aside and replaced by an empty one instead of failing every load until someone
    /// deletes it by hand; a path that is not a regular file is still refused.
    #[test]
    fn damaged_table_is_set_aside_not_trusted() {
        let dir = std::env::temp_dir().join(format!("p2pide-locks-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("t.json");
        for junk in
            [&b"{\"schema\":\"p2p-ide-agent-locks/v1\",\"leases\":[{"[..], b"", b"not json", b"{\"schema\":\"other\"}"]
        {
            std::fs::write(&file, junk).unwrap();
            assert!(load(&file).is_err());
            let _g = guard(&file).unwrap();
            let (t, reset) = load_or_reset(&file).unwrap();
            assert!(reset && t.leases.is_empty());
            assert_eq!(std::fs::read(dir.join("t.json.bad")).unwrap(), junk);
            assert!(!file.exists());
            assert!(!load_or_reset(&file).unwrap().1, "a missing file is just an empty table");
        }
        std::fs::create_dir_all(&file).unwrap();
        assert!(load_or_reset(&file).is_err(), "a folder at the table path is refused, not moved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The guard really excludes: a second taker waits until the first lets go.
    #[test]
    fn guard_excludes_a_second_holder() {
        let dir = std::env::temp_dir().join(format!("p2pide-locks-guard-{}", std::process::id()));
        let file = dir.join("t.json");
        let first = guard(&file).unwrap();
        let f2 = file.clone();
        let waiter = std::thread::spawn(move || {
            let t = std::time::Instant::now();
            let _g = guard(&f2).unwrap();
            t.elapsed()
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(first);
        assert!(waiter.join().unwrap() >= std::time::Duration::from_millis(150));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
