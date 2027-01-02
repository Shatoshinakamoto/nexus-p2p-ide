//! instance.rs -- the shell's side of "one window per start" (plan row FQK-41, docs/features/single-instance.md).
//!
//! Purpose: decides what a start of the program does. `--version` prints the version and ends; a plain start becomes
//! the first instance or, when one runs, asks it to show its window and ends; `--new-window` opens a second window on
//! purpose. The rules, the lock and the marker file are in `p2p_ide_core::instance`; this file adds the command line,
//! the thread that listens for "show your window", and the window calls.
//!
//! Inputs and trust boundary: command line arguments (any program of this person can pass them) and the file
//! `ide.show` in the app's data folder. Outputs: one line of text, the window, fixed audit words.
//!
//! Security controls:
//!   * Only two constants are accepted; anything else ends the program with exit code 2 before a window, the network or
//!     the data folder is touched, and the argument is not repeated in the message (CWE-88, CWE-117).
//!   * The first instance opens no port and takes no content from a second start: the worst another program of this
//!     person can do is to bring the window to the front (CWE-306).
//!   * A data folder that cannot be used does not keep the person out of the IDE; the start is audited (NIST AU-3).
//!
//! Dependencies: std, tauri, p2p-ide-core.

use crate::audit;
use p2p_ide_core::instance::{self, First, Launch};
use std::io::Write;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;
use tauri::{AppHandle, Manager};

/// The version of this build. `core/src/instance.rs` has the test that every version file says the same.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How often the first instance looks for a second start.
const LOOK: Duration = Duration::from_millis(400);

/// Reads the command line. `Ok(true)` asks for an extra window; `Err(code)` ends the program with that exit code.
pub fn command_line() -> Result<bool, i32> {
    match instance::launch(std::env::args_os().skip(1)) {
        Some(Launch::Window) => Ok(false),
        Some(Launch::NewWindow) => Ok(true),
        Some(Launch::Version) => {
            // Written without `println!`, which would panic when the reader is gone.
            let _ = writeln!(std::io::stdout(), "p2p-ide {VERSION}");
            Err(0)
        }
        None => {
            let _ = writeln!(std::io::stderr(), "p2p-ide: the only options are --version and --new-window");
            Err(2)
        }
    }
}

/// The first instance's lock, held by the thread that listens for second starts. [`Watch::end`] gives it back.
pub struct Watch {
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl Watch {
    /// Ends the thread, removes the running marker and frees the lock.
    pub fn end(self) {
        drop(self.stop);
        let _ = self.thread.join();
    }
}

/// Claims the first place. `Err(())` means that another instance runs and was asked to show its window: end now.
/// `Ok(None)` means: open a window without the lock.
pub fn first(app: &AppHandle, new_window: bool) -> Result<Option<Watch>, ()> {
    let Ok(dir) = crate::net::data_dir(app) else {
        audit("instance", "no_data_folder");
        return Ok(None);
    };
    match instance::claim(&dir, VERSION) {
        Ok(Some(first)) => Ok(watch(first, app.clone())),
        Ok(None) if new_window => {
            audit("instance", "extra_window");
            Ok(None)
        }
        Ok(None) => {
            let asked = instance::ask_to_show(&dir).is_ok();
            audit("instance", if asked { "shown_first_window" } else { "first_window_not_reached" });
            Err(())
        }
        Err(_) => {
            audit("instance", "lock_not_available");
            Ok(None)
        }
    }
}

fn watch(first: First, app: AppHandle) -> Option<Watch> {
    let (stop, stopped) = channel::<()>();
    let look = move || {
        while stopped.recv_timeout(LOOK) == Err(RecvTimeoutError::Timeout) {
            if first.show_requested() {
                show(&app);
            }
        }
        drop(first); // marker first, then the lock
    };
    let thread = std::thread::Builder::new().name("instance".into()).spawn(look).ok()?;
    Some(Watch { stop, thread })
}

/// Brings the main window to the front. The system may only let it blink in the task bar (Windows, some Linux
/// desktops); that is its rule against programs that steal the keyboard.
fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        audit("instance", "window_shown");
    }
}
