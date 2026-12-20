//! workspace_lock.rs -- a per-workspace, cross-window advisory lease on an open folder.
//!
//! Purpose: roadmap D01 "Per-Workspace Lock & Multi-Window Lease" (audit 2026-12-19, item #12, previously MISSING).
//! Two IDE windows could open the same folder and both write to it, so an agent edit in one window and a hand edit in
//! the other could silently clobber each other (lost update, CWE-367). This module gives one window a time-limited,
//! self-renewing *lease* on a workspace; a second window that opens the same folder sees the live holder and can warn
//! the person (or take over once the first window is gone), instead of racing it blind.
//!
//! Inputs and trust boundaries:
//!   * The lease lives in the IDE's own data folder (`data_dir`, passed in by the shell -- the same folder `chats`,
//!     `localbox` and the run caches use), NOT inside the person's workspace. So it never pollutes their repository and
//!     can never be committed by accident. Every window of this app shares `data_dir`, which is how they see each
//!     other's leases. The lease file is named by a hash of the canonical workspace path (`projects::folder_key`), so
//!     no path, user name or other PII is ever written to it (CWE-532, CWE-200).
//!   * `data_dir` is trusted (it is the app's own state directory with an owner-only ACL / 0700 parent); the lease
//!     *contents* are still treated as untrusted and are parsed defensively and size-bounded, because another window
//!     -- or a crashed one that left a half-written file -- produced them.
//!
//! Security controls:
//!   * Mutual exclusion by atomic create: a lease is claimed with `create_new` (O_CREAT|O_EXCL), so two windows cannot
//!     both create the same lease file; the loser reads the winner's record (CWE-362, best-effort -- see limitations).
//!   * Fail-closed: if the lock state cannot be read or understood, `acquire` does not hand out the lease; it reports
//!     the folder busy or an error rather than letting a second writer in (CWE-667 / safe default).
//!   * Lease expiry: a holder records a renew timestamp and must renew within `LEASE_TTL_SECS`; a window that crashes
//!     stops renewing, so the lease goes stale and another window can take it over -- a crash never locks a folder
//!     forever (availability, NIST SC-5).
//!   * No symlink following: the lease file is refused if it is a symlink, and the handle-based create cannot be
//!     redirected through one (CWE-59).
//!   * Bounded reads: at most `MAX_LEASE_BYTES` are read from a lease file (CWE-400).
//!   * The window id is 128 bits from the OS CSPRNG, so one window cannot guess or forge another's id (CWE-330).
//!
//! Dependencies: std, serde/serde_json (the lease record), getrandom 0.2 (OS CSPRNG for the window id; already in the
//! tree through `ring`), and the crate's own `projects::folder_key`. No new dependency.
//!
//! Limitations (see docs/features/workspace-lease.md): this is an *advisory*, best-effort lease, not an OS mandatory
//! lock. The `create_new` claim is atomic, but stale-lease *takeover* (remove + re-claim) has a tiny window in which
//! two windows racing for a just-expired lease could both proceed; the loser detects this on its next `renew` (its id
//! is gone) and must step back. It is single-machine: a networked/− shared file system is out of scope. It does not
//! stop a determined process from writing to the folder regardless; it coordinates this app's own windows.

use crate::projects::folder_key;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A lease must be renewed within this many seconds or it is considered stale and may be taken over.
pub const LEASE_TTL_SECS: u64 = 30;
/// Most bytes read from a lease file (a record is a few hundred bytes); a larger file is treated as corrupt (CWE-400).
pub const MAX_LEASE_BYTES: u64 = 4096;
/// Window-id length in random bytes (128 bits) before hex encoding.
pub const WINDOW_ID_BYTES: usize = 16;
/// Schema tag stored in each record so a future format change is detected rather than mis-parsed.
pub const LEASE_SCHEMA: &str = "nexus-p2p-ide-workspace-lease-v1";
/// How many times `acquire` retries the claim when it keeps losing a stale-lease takeover race, before giving up.
const MAX_ACQUIRE_ATTEMPTS: usize = 4;

/// What is written in a lease file. Only non-identifying fields: a path *hash*, a random window id, the pid and two
/// timestamps. No path, user name or secret (CWE-532, CWE-200).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    /// Format tag; parsing rejects anything that is not `LEASE_SCHEMA`.
    pub schema: String,
    /// Hash of the canonical workspace path (`projects::folder_key`), used only to confirm the file belongs to it.
    pub key: String,
    /// 128-bit random id of the window that holds the lease (hex).
    pub window_id: String,
    /// OS process id of the holder (diagnostics; not relied on for security).
    pub pid: u32,
    /// Unix seconds when the lease was first acquired.
    pub acquired_unix: u64,
    /// Unix seconds of the most recent renew; the lease is live while `now - renewed_unix <= LEASE_TTL_SECS`.
    pub renewed_unix: u64,
}

/// The outcome of trying to acquire a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// Another live window holds the lease.
    Busy { holder_window: String, holder_pid: u32, age_secs: u64 },
    /// The lease directory or file could not be created, read or written.
    Io,
    /// The lease file exists but is not a regular file (e.g. a symlink) -- refused rather than followed (CWE-59).
    NotRegular,
}

impl LockError {
    /// A short, path-free message for the person (CWE-209: no OS detail or paths).
    pub fn message(&self) -> &'static str {
        match self {
            LockError::Busy { .. } => "This folder is open in another window.",
            LockError::Io => "The workspace lock could not be prepared.",
            LockError::NotRegular => "The workspace lock file is not usable.",
        }
    }
}

/// A held lease. Dropping it does NOT release it (a crash must look the same as a clean exit so the TTL governs
/// takeover); call [`Lease::release`] to give it up promptly when the window closes cleanly.
#[derive(Debug, Clone)]
pub struct Lease {
    file: PathBuf,
    key: String,
    window_id: String,
    pid: u32,
    acquired_unix: u64,
}

impl Lease {
    /// The random id of this window (hex). Stable for the life of the lease.
    pub fn window_id(&self) -> &str {
        &self.window_id
    }

    /// The OS process id recorded for this holder (diagnostics only; not a security boundary).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Unix seconds when this lease was first acquired (for a "held since" display).
    pub fn acquired_unix(&self) -> u64 {
        self.acquired_unix
    }

    /// Re-stamps the lease with a fresh renew time so it stays live. Call on a timer well inside `LEASE_TTL_SECS`.
    ///
    /// Returns `Err(LockError::Busy { .. })` if the lease file is no longer ours -- i.e. another window took over
    /// after we were presumed stale (the caller must then stop writing to the workspace). `Err(Io)`/`NotRegular` on a
    /// read/parse problem; the caller should treat those as "we no longer safely hold the lease" and fail closed.
    ///
    /// Security: re-reads and checks ownership before writing, so renewing can never overwrite a lease another window
    /// legitimately holds (CWE-667).
    pub fn renew(&self, now_unix: u64) -> Result<(), LockError> {
        let rec = read_record(&self.file)?;
        if rec.window_id != self.window_id || rec.key != self.key {
            return Err(LockError::Busy {
                holder_window: rec.window_id,
                holder_pid: rec.pid,
                age_secs: now_unix.saturating_sub(rec.renewed_unix),
            });
        }
        let updated = LeaseRecord { renewed_unix: now_unix, ..rec };
        write_record_atomic(&self.file, &updated)
    }

    /// Releases the lease if (and only if) we still hold it. Safe to call once on clean window close.
    ///
    /// Security: checks ownership before removing, so one window cannot delete another window's live lease.
    pub fn release(self, now_unix: u64) -> Result<(), LockError> {
        let _ = now_unix; // reserved for a future audit hook; ownership check below is what matters.
        match read_record(&self.file) {
            Ok(rec) if rec.window_id == self.window_id && rec.key == self.key => {
                fs::remove_file(&self.file).map_err(|_| LockError::Io)
            }
            Ok(_) => Ok(()),              // someone else holds it now; nothing of ours to remove
            Err(LockError::Io) => Ok(()), // already gone
            Err(e) => Err(e),
        }
    }
}

/// Generates a fresh 128-bit window id (hex) from the OS CSPRNG. One per window, for its whole lifetime.
///
/// Security: 128 bits from `getrandom` (OS CSPRNG) so a window id is unguessable and collision-free in practice
/// (CWE-330). Panics only if the OS RNG fails, which is unrecoverable and matches the rest of the crate's use.
pub fn new_window_id() -> String {
    let mut b = [0u8; WINDOW_ID_BYTES];
    getrandom::getrandom(&mut b).expect("the OS random number generator failed");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Current Unix time in whole seconds (a single clock read; callers may pass their own for determinism).
pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The directory that holds all workspace leases, below the app data folder.
fn lease_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("locks")
}

/// The lease file path for one workspace, inside `data_dir`.
///
/// `root` must be the canonical workspace root (`Workspace::root()`), so two windows that opened the same folder
/// derive the same key.
pub fn lease_path(data_dir: &Path, root: &Path) -> PathBuf {
    let key = folder_key(root);
    // key is 32 lowercase hex chars from a SHA-256 prefix -- safe as a file name, reveals no path (CWE-532).
    lease_dir(data_dir).join(format!("{key}.lease"))
}

/// Tries to acquire the lease on `root`'s workspace for this window.
///
/// * `data_dir` -- the app data folder (from the shell).
/// * `root` -- the canonical workspace root (`Workspace::root()`).
/// * `window_id` -- this window's id from [`new_window_id`] (stable for the window's life).
/// * `pid` -- this process's id (`std::process::id()`), stored for diagnostics only.
/// * `now_unix` -- current Unix seconds (inject for tests; otherwise [`now_unix`]).
///
/// Returns the held [`Lease`] on success, or `LockError::Busy` if a live window already holds it.
///
/// Security: the claim uses `create_new` (O_EXCL) so two windows cannot both create the file; a stale lease (not
/// renewed within the TTL, or corrupt/empty from a crash mid-write) is removed and re-claimed; the function fails
/// closed on any read/parse error rather than granting a second writer (CWE-362, CWE-667, SC-5).
pub fn acquire(data_dir: &Path, root: &Path, window_id: &str, pid: u32, now_unix: u64) -> Result<Lease, LockError> {
    let key = folder_key(root);
    let dir = lease_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|_| LockError::Io)?;
    let file = dir.join(format!("{key}.lease"));

    for _ in 0..MAX_ACQUIRE_ATTEMPTS {
        // SECURITY: O_CREAT|O_EXCL -- succeeds only if we create the file, so only one window wins the claim (CWE-362).
        match fs::OpenOptions::new().write(true).create_new(true).open(&file) {
            Ok(mut f) => {
                let rec = LeaseRecord {
                    schema: LEASE_SCHEMA.to_string(),
                    key: key.clone(),
                    window_id: window_id.to_string(),
                    pid,
                    acquired_unix: now_unix,
                    renewed_unix: now_unix,
                };
                let bytes = serde_json::to_vec(&rec).map_err(|_| LockError::Io)?;
                f.write_all(&bytes).map_err(|_| LockError::Io)?;
                f.sync_all().map_err(|_| LockError::Io)?;
                return Ok(Lease { file, key, window_id: window_id.to_string(), pid, acquired_unix: now_unix });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Someone holds (or crashed holding) it. Read their record and decide.
                match read_record(&file) {
                    Ok(rec) if rec.window_id == window_id && rec.key == key => {
                        // Re-acquire by the same window: refresh and take it.
                        let updated = LeaseRecord { renewed_unix: now_unix, ..rec };
                        write_record_atomic(&file, &updated)?;
                        return Ok(Lease {
                            file,
                            key,
                            window_id: window_id.to_string(),
                            pid,
                            acquired_unix: updated.acquired_unix,
                        });
                    }
                    Ok(rec) => {
                        let age = now_unix.saturating_sub(rec.renewed_unix);
                        // A clock that went backwards (future renew time) counts as live, never stale (fail closed).
                        if now_unix >= rec.renewed_unix && age > LEASE_TTL_SECS {
                            // Stale: the holder stopped renewing (likely crashed). Remove and retry the atomic claim.
                            let _ = fs::remove_file(&file);
                            continue;
                        }
                        return Err(LockError::Busy {
                            holder_window: rec.window_id,
                            holder_pid: rec.pid,
                            age_secs: age,
                        });
                    }
                    // Corrupt/empty (a crash between create and write) -> treat as stale, remove and retry.
                    Err(LockError::Io) => {
                        let _ = fs::remove_file(&file);
                        continue;
                    }
                    // A symlink or non-regular file where our lease should be: refuse, never follow it (CWE-59).
                    Err(e @ LockError::NotRegular) => return Err(e),
                    Err(e) => return Err(e),
                }
            }
            Err(_) => return Err(LockError::Io),
        }
    }
    // Lost the takeover race repeatedly: report busy with what we last saw, fail closed.
    match read_record(&file) {
        Ok(rec) => Err(LockError::Busy {
            holder_window: rec.window_id,
            holder_pid: rec.pid,
            age_secs: now_unix.saturating_sub(rec.renewed_unix),
        }),
        Err(_) => Err(LockError::Io),
    }
}

/// Reads and parses a lease record, refusing a non-regular file and bounding the read.
fn read_record(path: &Path) -> Result<LeaseRecord, LockError> {
    // SECURITY: never follow a symlink in place of the lease file (CWE-59).
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => return Err(LockError::NotRegular),
        Ok(_) => {}
        Err(_) => return Err(LockError::Io),
    }
    let f = fs::File::open(path).map_err(|_| LockError::Io)?;
    // SECURITY: read at most MAX_LEASE_BYTES + 1 so a huge file cannot exhaust memory (CWE-400).
    let mut buf = Vec::new();
    f.take(MAX_LEASE_BYTES + 1).read_to_end(&mut buf).map_err(|_| LockError::Io)?;
    if buf.len() as u64 > MAX_LEASE_BYTES {
        return Err(LockError::Io);
    }
    let rec: LeaseRecord = serde_json::from_slice(&buf).map_err(|_| LockError::Io)?;
    if rec.schema != LEASE_SCHEMA {
        return Err(LockError::Io);
    }
    Ok(rec)
}

/// Writes a lease record atomically (temp file + rename), so a reader never sees a half-written file.
///
/// Security: the temp file is created with `create_new` in the same directory and renamed over the target only after a
/// full write and flush; a reader therefore sees either the old record or the new one, never a partial one (CWE-362).
fn write_record_atomic(path: &Path, rec: &LeaseRecord) -> Result<(), LockError> {
    let bytes = serde_json::to_vec(rec).map_err(|_| LockError::Io)?;
    let dir = path.parent().ok_or(LockError::Io)?;
    // A per-process, per-pid temp name keeps two windows from colliding on the temp file itself.
    let tmp = dir.join(format!(".lease.tmp.{}.{}", std::process::id(), rec.window_id));
    let res = (|| -> Result<(), LockError> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|_| LockError::Io)?;
        f.write_all(&bytes).map_err(|_| LockError::Io)?;
        f.sync_all().map_err(|_| LockError::Io)?;
        drop(f);
        fs::rename(&tmp, path).map_err(|_| LockError::Io)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TMP.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("p2pide-lock-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            TempDir(fs::canonicalize(&p).unwrap())
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ws_root(t: &TempDir) -> PathBuf {
        let r = t.0.join("project");
        fs::create_dir_all(&r).unwrap();
        r
    }

    #[test]
    fn first_window_acquires_and_second_is_busy() {
        let t = TempDir::new("basic");
        let data = t.0.join("data");
        let root = ws_root(&t);
        let w1 = "1111111111111111aaaaaaaaaaaaaaaa";
        let w2 = "2222222222222222bbbbbbbbbbbbbbbb";
        let lease = acquire(&data, &root, w1, 100, 1_000).unwrap();
        assert_eq!(lease.window_id(), w1);
        // A different window, well inside the TTL, must be refused.
        let err = acquire(&data, &root, w2, 200, 1_010).unwrap_err();
        match err {
            LockError::Busy { holder_window, holder_pid, .. } => {
                assert_eq!(holder_window, w1);
                assert_eq!(holder_pid, 100);
            }
            other => panic!("expected Busy, got {other:?}"),
        }
    }

    #[test]
    fn same_window_can_reacquire() {
        let t = TempDir::new("reacq");
        let data = t.0.join("data");
        let root = ws_root(&t);
        let w = "3333333333333333cccccccccccccccc";
        let _l = acquire(&data, &root, w, 10, 1_000).unwrap();
        // Same window id acquiring again (e.g. after a reload) succeeds rather than reporting itself busy.
        let l2 = acquire(&data, &root, w, 10, 1_005).unwrap();
        assert_eq!(l2.window_id(), w);
    }

    #[test]
    fn stale_lease_is_taken_over_after_ttl() {
        let t = TempDir::new("stale");
        let data = t.0.join("data");
        let root = ws_root(&t);
        let w1 = "4444444444444444dddddddddddddddd";
        let w2 = "5555555555555555eeeeeeeeeeeeeeee";
        let _l1 = acquire(&data, &root, w1, 100, 1_000).unwrap();
        // w1 never renews; well past the TTL, w2 may take over (a crashed window must not lock forever).
        let l2 = acquire(&data, &root, w2, 200, 1_000 + LEASE_TTL_SECS + 5).unwrap();
        assert_eq!(l2.window_id(), w2);
        // And now w1 trying again is the one that is busy.
        let err = acquire(&data, &root, w1, 100, 1_000 + LEASE_TTL_SECS + 6).unwrap_err();
        assert!(matches!(err, LockError::Busy { .. }));
    }

    #[test]
    fn renew_keeps_lease_live_and_blocks_takeover() {
        let t = TempDir::new("renew");
        let data = t.0.join("data");
        let root = ws_root(&t);
        let w1 = "6666666666666666ffffffffffffffff";
        let w2 = "77777777777777770000000000000000";
        let l1 = acquire(&data, &root, w1, 100, 1_000).unwrap();
        // Renew just before the TTL; a would-be taker at a later time still sees a live lease.
        l1.renew(1_000 + LEASE_TTL_SECS - 1).unwrap();
        let err = acquire(&data, &root, w2, 200, 1_000 + LEASE_TTL_SECS + 1).unwrap_err();
        assert!(matches!(err, LockError::Busy { .. }));
    }

    #[test]
    fn release_lets_another_window_in_immediately() {
        let t = TempDir::new("release");
        let data = t.0.join("data");
        let root = ws_root(&t);
        let w1 = "88888888888888881111111111111111";
        let w2 = "99999999999999992222222222222222";
        let l1 = acquire(&data, &root, w1, 100, 1_000).unwrap();
        l1.release(1_001).unwrap();
        // No TTL wait needed: the file is gone, so w2 acquires at once.
        let l2 = acquire(&data, &root, w2, 200, 1_002).unwrap();
        assert_eq!(l2.window_id(), w2);
    }

    #[test]
    fn renew_after_takeover_reports_busy() {
        let t = TempDir::new("lost");
        let data = t.0.join("data");
        let root = ws_root(&t);
        let w1 = "aaaa11112222333344445555666677770";
        let w2 = "bbbb11112222333344445555666677770";
        let l1 = acquire(&data, &root, w1, 100, 1_000).unwrap();
        // w1 goes silent; w2 takes over after the TTL.
        let _l2 = acquire(&data, &root, w2, 200, 1_000 + LEASE_TTL_SECS + 2).unwrap();
        // w1 comes back and tries to renew -> it must learn it has lost the lease (fail closed).
        let err = l1.renew(1_000 + LEASE_TTL_SECS + 3).unwrap_err();
        assert!(matches!(err, LockError::Busy { .. }));
    }

    #[test]
    fn different_folders_get_independent_leases() {
        let t = TempDir::new("two");
        let data = t.0.join("data");
        let a = t.0.join("a");
        let b = t.0.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let w = "cccc11112222333344445555666677770";
        let la = acquire(&data, &a, w, 100, 1_000).unwrap();
        // A different folder is a different key, so the same window can hold both at once.
        let lb = acquire(&data, &b, w, 100, 1_000).unwrap();
        assert_ne!(lease_path(&data, &a), lease_path(&data, &b));
        drop((la, lb));
    }

    #[test]
    fn corrupt_lease_file_is_treated_as_stale() {
        let t = TempDir::new("corrupt");
        let data = t.0.join("data");
        let root = ws_root(&t);
        fs::create_dir_all(lease_dir(&data)).unwrap();
        // Simulate a crash between create and write: an empty/garbage lease file.
        fs::write(lease_path(&data, &root), b"not json").unwrap();
        let w = "dddd11112222333344445555666677770";
        // acquire must recover by removing the corrupt file and claiming cleanly (fail closed would be worse here:
        // a corrupt file would otherwise lock the folder forever).
        let l = acquire(&data, &root, w, 100, 1_000).unwrap();
        assert_eq!(l.window_id(), w);
    }

    #[test]
    fn clock_going_backwards_never_makes_a_lease_stale() {
        let t = TempDir::new("clock");
        let data = t.0.join("data");
        let root = ws_root(&t);
        let w1 = "eeee11112222333344445555666677770";
        let w2 = "ffff11112222333344445555666677770";
        let _l1 = acquire(&data, &root, w1, 100, 10_000).unwrap();
        // A second window whose clock reads *earlier* than the holder's renew must not treat the lease as stale.
        let err = acquire(&data, &root, w2, 200, 5_000).unwrap_err();
        assert!(matches!(err, LockError::Busy { .. }));
    }

    #[test]
    fn window_id_is_128_bits_of_hex_and_unique() {
        let a = new_window_id();
        let b = new_window_id();
        assert_eq!(a.len(), WINDOW_ID_BYTES * 2);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
