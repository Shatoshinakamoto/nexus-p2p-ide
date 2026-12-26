//! instance -- one window per start, a running marker, and the version flag (FQK-41; docs/features/single-instance.md).
//!
//! Purpose: starting the IDE a second time brings the first window to the front instead of opening another one, and
//! another program of the same person (NEXUS Desktop) can see whether the IDE runs and in which version by reading
//! files, without the IDE opening a port. The shell (`app/src-tauri/src/instance.rs`) does the window work.
//!
//! Three files in the app's own data folder:
//!   * `ide.lock` -- empty. The first instance holds an operating system lock on it for as long as it lives. The
//!     system frees the lock when the process ends in any way, so nothing is ever guessed from a process id.
//!   * `ide.running.json` -- schema, version and start time. Written at the start, removed at a normal end.
//!   * `ide.show` -- written by a second start; the first instance removes it and shows its window.
//!
//! [`status`] is the rule for any reader: lock held and marker there = running; marker without lock = the last run was
//! cut off, so its state is unknown; neither = not running.
//!
//! Inputs: the app data folder and version from the shell; command line arguments (anyone who can start programs as
//! this person). Outputs: the files above and a [`Launch`] decision.
//!
//! Security controls:
//!   * Arguments are constants from a closed list; anything else is refused, so a link, a path or a prompt can never
//!     come in through the command line (CWE-88, CWE-20).
//!   * No listener and no message content: `ide.show` only says "show the window", whatever is in it (CWE-306).
//!   * The files are owner-only (0600 in a 0700 folder; on Windows the per-user profile) and links are refused
//!     (CWE-276, CWE-59). The marker holds no path, user name, project or process id (CWE-200).
//!   * This is a convenience, not a protection: another program of the same person can hold the lock or delete the
//!     files. Folders stay protected by `workspace_lock` and the other file locks.
//!
//! Dependencies: std file locks, serde_json, `store`.

use crate::store::{self, StoreError};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MARKER_SCHEMA: &str = "p2p-ide-running/v1";
pub const LOCK_FILE: &str = "ide.lock";
pub const MARKER_FILE: &str = "ide.running.json";
pub const SHOW_FILE: &str = "ide.show";

/// How long a start waits for the lock. A reader of [`status`] holds it for an instant, which must not look like a
/// running IDE.
const LOCK_WAIT: Duration = Duration::from_millis(300);

/// What the command line asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launch {
    /// No argument: the one window.
    Window,
    /// `--new-window`: the person wants another window beside the first (two agents, two folders).
    NewWindow,
    /// `--version`: print the version and end.
    Version,
}

/// Reads the arguments after the program name. `None` when there is anything but one known constant.
///
/// Security: exact match against a closed list; nothing from an argument is kept or shown (CWE-88).
pub fn launch(args: impl IntoIterator<Item = OsString>) -> Option<Launch> {
    let args: Vec<OsString> = args.into_iter().take(2).collect();
    match args.as_slice() {
        [] => Some(Launch::Window),
        [a] if a == "--new-window" => Some(Launch::NewWindow),
        [a] if a == "--version" => Some(Launch::Version),
        _ => None,
    }
}

/// The marker's content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Marker {
    pub schema: String,
    pub version: String,
    /// Seconds since 1970.
    pub started_at: i64,
}

/// The first instance. Keep it for the whole life of the app: dropping it ends the marker and frees the lock.
#[derive(Debug)]
pub struct First {
    dir: PathBuf,
    // Dropped after `drop` removed the marker, so a reader never sees a marker that outlives a normal end.
    _lock: File,
}

fn open_lock(dir: &Path) -> Result<File, StoreError> {
    let path = dir.join(LOCK_FILE);
    // SECURITY: a planted link is refused, not followed (CWE-59).
    if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
        return Err(StoreError::Bad);
    }
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).map_err(|_| StoreError::Io)
}

/// Becomes the first instance, or returns `None` when another one runs.
///
/// `version` is the shell's own build version. Errors only when the data folder cannot be used.
pub fn claim(dir: &Path, version: &str) -> Result<Option<First>, StoreError> {
    store::ensure_dir(dir)?;
    let lock = open_lock(dir)?;
    let start = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(_)) => return Err(StoreError::Io),
        }
    }
    let first = First { dir: dir.to_path_buf(), _lock: lock };
    // A request left over from an earlier run is not for this window.
    store::remove(&dir.join(SHOW_FILE))?;
    let marker = Marker { schema: MARKER_SCHEMA.into(), version: version.into(), started_at: store::now_s() };
    store::write_atomic(&dir.join(MARKER_FILE), &serde_json::to_vec(&marker).map_err(|_| StoreError::Bad)?)?;
    Ok(Some(first))
}

/// Asks the first instance to show its window.
pub fn ask_to_show(dir: &Path) -> Result<(), StoreError> {
    store::write_atomic(&dir.join(SHOW_FILE), b"show")
}

impl First {
    /// Whether a second start asked for the window since the last call. Cheap enough to call twice a second.
    pub fn show_requested(&self) -> bool {
        let f = self.dir.join(SHOW_FILE);
        // Only the file's existence counts; its content is never read.
        std::fs::symlink_metadata(&f).is_ok() && std::fs::remove_file(&f).is_ok()
    }
}

impl Drop for First {
    fn drop(&mut self) {
        let _ = store::remove(&self.dir.join(MARKER_FILE));
    }
}

/// What a reader of the files can say.
#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    NotRunning,
    Running(Marker),
    /// The marker is there but nobody holds the lock (the IDE was killed or the computer stopped), or it cannot be
    /// read.
    Unknown,
}

/// The state of the IDE as its files tell it. This is the rule NEXUS Desktop has to follow as well.
///
/// Security: the lock decides, never the marker alone, so a marker left by a killed IDE is not taken for a running
/// one (CWE-345). A reader treats the version as untrusted text.
pub fn status(dir: &Path) -> Status {
    let marker = store::read_capped(&dir.join(MARKER_FILE), 4096);
    let marker = match &marker {
        Ok(b) => serde_json::from_slice::<Marker>(b).ok().filter(|m| m.schema == MARKER_SCHEMA),
        Err(StoreError::Missing) if !held(dir) => return Status::NotRunning,
        Err(_) => None,
    };
    marker.filter(|_| held(dir)).map_or(Status::Unknown, Status::Running)
}

/// Whether some process holds the lock. Looks with a shared lock that is given back at once.
fn held(dir: &Path) -> bool {
    let Ok(f) = File::open(dir.join(LOCK_FILE)) else { return false };
    matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder below the system's temp folder that is removed when the test ends, also when it fails.
    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Tmp {
            Tmp(std::env::temp_dir().join(format!("p2pide-instance-{}", store::new_id())))
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn args(a: &[&str]) -> Option<Launch> {
        launch(a.iter().map(OsString::from))
    }

    #[test]
    fn only_the_constants_are_accepted() {
        assert_eq!(args(&[]), Some(Launch::Window));
        assert_eq!(args(&["--version"]), Some(Launch::Version));
        assert_eq!(args(&["--new-window"]), Some(Launch::NewWindow));
        for bad in [
            &["--Version"][..],
            &["-V"],
            &["--version", "--new-window"],
            &["--version", "x"],
            &["--version=1"],
            &["/tmp/project"],
            &["p2p-ide://open?x"],
            &[""],
            &[" --version"],
        ] {
            assert_eq!(args(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn one_first_instance_and_an_honest_status() {
        let d = Tmp::new();
        assert_eq!(status(&d.0), Status::NotRunning);
        let first = claim(&d.0, "1.2.3").unwrap().expect("nobody else runs");
        let Status::Running(m) = status(&d.0) else { panic!("{:?}", status(&d.0)) };
        assert_eq!(m.version, "1.2.3");
        for _ in 0..3 {
            assert!(claim(&d.0, "1.2.3").unwrap().is_none(), "a second start must not become first");
        }
        assert!(!first.show_requested());
        ask_to_show(&d.0).unwrap();
        ask_to_show(&d.0).unwrap();
        assert!(first.show_requested());
        assert!(!first.show_requested(), "one request shows the window once");
        drop(first);
        assert_eq!(status(&d.0), Status::NotRunning);
        assert!(claim(&d.0, "1.2.3").unwrap().is_some());
    }

    #[test]
    fn a_marker_without_the_lock_is_unknown_and_a_new_start_takes_over() {
        let d = Tmp::new();
        store::write_atomic(&d.0.join(MARKER_FILE), br#"{"schema":"p2p-ide-running/v1","version":"1","startedAt":1}"#)
            .unwrap();
        ask_to_show(&d.0).unwrap();
        assert_eq!(status(&d.0), Status::Unknown);
        let first = claim(&d.0, "2").unwrap().unwrap();
        assert!(!first.show_requested(), "an old request is dropped");
        assert!(matches!(status(&d.0), Status::Running(m) if m.version == "2"));
        // A damaged marker is not taken for a running IDE, although the lock is held.
        store::write_atomic(&d.0.join(MARKER_FILE), b"{").unwrap();
        assert_eq!(status(&d.0), Status::Unknown);
    }

    #[test]
    fn readers_never_make_a_start_look_second() {
        let d = Tmp::new();
        store::ensure_dir(&d.0).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = status(&d.0);
                    std::thread::yield_now();
                }
            });
            for _ in 0..50 {
                let first = claim(&d.0, "1").unwrap();
                if first.is_none() {
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                assert!(first.is_some());
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    #[cfg(unix)]
    #[test]
    fn files_are_owner_only_and_a_link_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = Tmp::new();
        let first = claim(&d.0, "1").unwrap().unwrap();
        for f in [LOCK_FILE, MARKER_FILE] {
            let m = std::fs::metadata(d.0.join(f)).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600, "{f}");
        }
        drop(first);
        std::fs::remove_file(d.0.join(LOCK_FILE)).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", d.0.join(LOCK_FILE)).unwrap();
        assert_eq!(claim(&d.0, "1").err(), Some(StoreError::Bad));
    }

    /// What `--version` prints (the shell's crate version), what the installer shows and what the page is built as is
    /// one version (FQK-41). Read from the files, so it also fails when only one of them is raised.
    #[test]
    fn one_version_everywhere() {
        let app = concat!(env!("CARGO_MANIFEST_DIR"), "/../app/");
        let read = |f: &str| std::fs::read_to_string(format!("{app}{f}")).unwrap().replace('\r', "");
        let ours = env!("CARGO_PKG_VERSION");
        assert!(read("src-tauri/Cargo.toml").contains(&format!("\nname = \"p2p-ide\"\nversion = \"{ours}\"\n")));
        for f in ["src-tauri/tauri.conf.json", "package.json"] {
            let v: serde_json::Value = serde_json::from_str(&read(f)).unwrap();
            assert_eq!(v["version"], ours, "{f}");
        }
    }
}
