//! lease.rs -- notices when the open folder is also open in another window of the IDE (p2p_ide_core::workspace_lock).
//!
//! Purpose: two windows on one folder can overwrite each other's work. When a folder opens, this window takes its lease
//! and renews it every [`EVERY`]. If another window has it, the person is told; nothing is blocked. When the other window
//! closes, this one takes the lease by itself.
//! Security: advice, not a lock (docs/features/workspace-lease.md). The lease file holds a hash of the path, a random
//! window id, the process id and times (CWE-532). Every save still checks the version on disk (CWE-367).

use p2p_ide_core::workspace_lock::{acquire, now_unix, Lease, LockError};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Well inside the 30 seconds after which a lease counts as left behind.
const EVERY: Duration = Duration::from_secs(10);

struct Held {
    data: PathBuf,
    root: PathBuf,
    window: String,
    lease: Option<Lease>,
    /// Another window has the lease.
    elsewhere: bool,
}

static HELD: Mutex<Option<Held>> = Mutex::new(None);

impl Held {
    /// Renews the lease, or tries to take it.
    fn tick(&mut self) {
        if self.lease.as_ref().is_some_and(|l| l.renew(now_unix()).is_err()) {
            self.lease = None;
        }
        if self.lease.is_none() {
            match acquire(&self.data, &self.root, &self.window, std::process::id(), now_unix()) {
                Ok(l) => (self.lease, self.elsewhere) = (Some(l), false),
                Err(LockError::Busy { .. }) => self.elsewhere = true,
                // The file cannot be read or written: say nothing rather than warn about a window that may not exist.
                Err(_) => self.elsewhere = false,
            }
        }
    }
}

/// Gives up the lease of the folder before and takes the one of `root`. True when another window has `root` open.
pub fn take(data: &Path, root: &Path, window: &str) -> bool {
    release();
    let mut h = Held {
        data: data.to_path_buf(),
        root: root.to_path_buf(),
        window: window.to_string(),
        lease: None,
        elsewhere: false,
    };
    h.tick();
    let elsewhere = h.elsewhere;
    if let Ok(mut held) = HELD.lock() {
        *held = Some(h);
    }
    elsewhere
}

/// Gives up the lease, when another folder opens or the program ends.
pub fn release() {
    if let Some(l) = HELD.lock().ok().and_then(|mut h| h.take()).and_then(|h| h.lease) {
        let _ = l.release(now_unix());
    }
}

/// Renews in the background until the program ends.
pub fn keep_renewing() {
    std::thread::spawn(|| loop {
        std::thread::sleep(EVERY);
        if let Some(h) = HELD.lock().ok().as_mut().and_then(|h| h.as_mut()) {
            h.tick();
        }
    });
}

/// Whether another window has the open folder now.
#[tauri::command]
pub fn folder_elsewhere() -> bool {
    HELD.lock().ok().and_then(|h| h.as_ref().map(|h| h.elsewhere)).unwrap_or(false)
}
