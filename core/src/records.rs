//! records.rs -- the IDE's own records on this computer: what it did (activity) and which runs ended how (receipts).
//!
//! Purpose: connects two finished parts to the program. Every audit word of the shell (`folder opened`, `run started`)
//! goes into a hash chain ([`crate::audit_chain`]); every run gets a signed receipt ([`crate::exec_receipt`]). The
//! window shows both with the result of checking them (docs/features/activity-audit-chain.md,
//! docs/features/signed-execution-receipts.md).
//!
//! Files, below the app's data folder:
//!   * `activity/<unix seconds>-<random>.jsonl`: one chain per start of the program, so two open windows never write to
//!     the same chain. The newest [`KEEP`] files stay.
//!   * `run-receipts.jsonl`: one chain for all runs; `run-receipts.lock` keeps two windows from adding at the same time.
//!
//! Trust boundaries: the folder belongs to the person; anybody with their rights can change it. The chain and the
//! signature show a change inside a record or between records. They do not show that the newest records were cut off,
//! or that a whole file was removed.
//!
//! Security controls: fixed words, times, exit codes and masked commands only, never paths of files, contents or output
//! (CWE-532, CWE-200); owner-only files (CWE-276, CWE-732); a chain that does not check is left as it is and reported,
//! nothing is added to it (NIST AU-9, AU-10); bounded reads (CWE-400).
//!
//! Dependencies: serde and the modules named above. No new crate.

use crate::audit_chain::{self, AuditChain};
use crate::exec_receipt::{verify_file, ExecOutcome, ReceiptArchive, ReceiptError, ReceiptSigner};
use crate::runner::{RunRequest, RunResult};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Activity files that stay; one per start of the program.
pub const KEEP: usize = 50;
/// Newest lines shown in the window.
pub const SHOWN: usize = 50;
const ACTIVITY: &str = "activity";
const RECEIPTS: &str = "run-receipts.jsonl";
const RECEIPTS_LOCK: &str = "run-receipts.lock";
/// A run without an exit code (stopped at the time limit, or never started).
const NO_EXIT_CODE: i32 = -1;

/// This program start's activity chain.
pub struct Activity {
    chain: AuditChain,
    /// Records that could not be written, for example on a full disk. Shown, so that a gap is not silent (NIST AU-5).
    pub lost: u64,
}

impl Activity {
    /// Starts a new chain file and removes the oldest ones beyond [`KEEP`].
    pub fn start(data_dir: &Path) -> Result<Activity, String> {
        const FAILED: &str = "the activity record could not be started";
        let dir = data_dir.join(ACTIVITY);
        crate::store::ensure_dir(&dir).map_err(|_| FAILED)?;
        let files = activity_files(&dir);
        for old in files.iter().take((files.len() + 1).saturating_sub(KEEP)) {
            let _ = std::fs::remove_file(old);
        }
        let path = dir.join(format!("{:011}-{}.jsonl", crate::store::now_s().max(0), crate::store::random_id()));
        // SECURITY: made here first, owner-only and not through a link, because the chain only appends (CWE-276, CWE-59).
        crate::store::write_atomic(&path, b"").map_err(|_| FAILED)?;
        Ok(Activity { chain: AuditChain::open(&path).map_err(|_| FAILED)?, lost: 0 })
    }

    /// Adds one event; a failure is counted in `lost`.
    pub fn add(&mut self, event: &str, kind: &str, now_unix: u64) {
        if self.chain.append(event, kind, now_unix).is_err() {
            self.lost += 1;
        }
    }
}

/// The activity files, oldest first (the name starts with the time, padded).
fn activity_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file())) // SECURITY: no links (CWE-59)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
                .take(10_000)
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Adds a signed receipt for one finished run.
///
/// Security: the command is masked and cleaned before it is stored; of the output only a SHA-256 is kept (CWE-532).
pub fn add_receipt(data_dir: &Path, req: &RunRequest, r: &RunResult) -> Result<(), ReceiptError> {
    crate::store::ensure_dir(data_dir).map_err(|_| ReceiptError::Io)?;
    // SECURITY: one writer at a time over all windows, or two receipts would follow the same one (CWE-362). The lock ends
    // with the file handle, also when the program ends.
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    let path = data_dir.join(RECEIPTS);
    let mut make = std::fs::OpenOptions::new();
    make.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        make.mode(0o600);
    }
    let lock = opts.open(data_dir.join(RECEIPTS_LOCK)).map_err(|_| ReceiptError::Io)?;
    lock.lock().map_err(|_| ReceiptError::Io)?;
    let _ = make.open(&path); // owner-only from the start; fails when it exists, which is fine
    let signer = ReceiptSigner::load_or_create(data_dir)?;
    let argv = if req.tool == "run_tests" {
        vec![req.tool.to_string(), req.framework.clone()]
    } else {
        std::iter::once(req.tool.to_string()).chain(req.argv.iter().cloned()).collect()
    };
    let code = r.exit_code.map_or(NO_EXIT_CODE, |c| c as i32);
    let out = ExecOutcome::from_parts(
        &argv,
        &req.cwd,
        code,
        r.duration_ms.max(0) as u64,
        r.stdout.as_bytes(),
        r.stderr.as_bytes(),
    );
    ReceiptArchive::open(&path)?.append(&signer, &out, crate::store::now_s().max(0) as u64)?;
    Ok(())
}

/// One activity line for the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActivityLine {
    pub time: u64,
    pub event: String,
    pub kind: String,
}

/// One run for the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReceiptLine {
    pub time: u64,
    pub command: String,
    pub cwd: String,
    /// None when the run had no exit code.
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
}

/// Both records and the result of checking them, newest line first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Overview {
    /// Activity files read, and how many of them do not check.
    pub files: usize,
    pub damaged: usize,
    pub events: usize,
    pub activity: Vec<ActivityLine>,
    pub runs: usize,
    /// False when the run receipts do not check (changed record, wrong signature) or cannot be read.
    pub runs_ok: bool,
    pub receipts: Vec<ReceiptLine>,
}

/// Reads and checks everything.
pub fn overview(data_dir: &Path) -> Overview {
    let mut o = Overview { runs_ok: true, ..Default::default() };
    for f in activity_files(&data_dir.join(ACTIVITY)).iter().rev().take(KEEP) {
        o.files += 1;
        let Ok(records) = audit_chain::read_records(f) else {
            o.damaged += 1;
            continue;
        };
        if audit_chain::verify_records(&records).map_or(true, |r| r.verified != records.len()) {
            o.damaged += 1;
        }
        o.events += records.len();
        let room = SHOWN - o.activity.len();
        o.activity.extend(records.into_iter().rev().take(room).map(|r| ActivityLine {
            time: r.time,
            event: clean(&r.event),
            kind: clean(&r.kind),
        }));
    }
    match verify_file(&data_dir.join(RECEIPTS)) {
        Ok(list) => {
            o.runs = list.len();
            o.receipts = list
                .into_iter()
                .rev()
                .take(SHOWN)
                .map(|r| ReceiptLine {
                    time: r.time_unix,
                    command: r.outcome.command,
                    cwd: r.outcome.cwd,
                    exit_code: Some(r.outcome.exit_code).filter(|c| *c != NO_EXIT_CODE),
                    duration_ms: r.outcome.duration_ms,
                })
                .collect();
        }
        Err(_) => o.runs_ok = !data_dir.join(RECEIPTS).exists(),
    }
    o
}

/// A label from a file that someone may have changed: no control characters, at most 64 characters (CWE-150).
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p2pide-rec-{tag}-{}", crate::store::random_id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn run(argv: &[&str]) -> (RunRequest, RunResult) {
        let req = RunRequest {
            tool: "run_command",
            framework: String::new(),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: String::new(),
            timeout_s: 10,
        };
        (req, RunResult { exit_code: Some(3), stdout: "SECRET-OUTPUT".into(), ..Default::default() })
    }

    #[test]
    fn activity_is_kept_checked_and_a_change_is_seen() {
        let d = dir("act");
        let (mut a, mut b) = (Activity::start(&d).unwrap(), Activity::start(&d).unwrap());
        a.add("workspace", "opened", 5);
        b.add("run", "started", 6); // a second window writes its own chain
        a.add("scm", "committed", 7);
        let o = overview(&d);
        assert_eq!((o.files, o.damaged, o.events, a.lost + b.lost), (2, 0, 3, 0));
        let f = activity_files(&d.join(ACTIVITY))
            .into_iter()
            .find(|f| std::fs::read_to_string(f).unwrap().contains("committed"))
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let changed = std::fs::read_to_string(&f).unwrap().replace("opened", "closed");
        std::fs::write(&f, changed).unwrap();
        assert_eq!(overview(&d).damaged, 1);
    }

    #[test]
    fn only_the_newest_activity_files_stay() {
        let d = dir("keep");
        std::fs::create_dir_all(d.join(ACTIVITY)).unwrap();
        for i in 0..KEEP + 5 {
            std::fs::write(d.join(ACTIVITY).join(format!("{i:011}-x.jsonl")), "").unwrap();
        }
        let _a = Activity::start(&d).unwrap();
        let left = activity_files(&d.join(ACTIVITY));
        assert_eq!(left.len(), KEEP);
        assert!(left[0].ends_with(format!("{:011}-x.jsonl", 6)), "{:?}", left[0]);
    }

    #[test]
    fn runs_get_receipts_without_secrets_or_output_and_a_change_is_seen() {
        let d = dir("run");
        assert!(overview(&d).runs_ok, "no runs yet is fine");
        let (req, res) = run(&["tool", "--password", "hunter2222"]);
        add_receipt(&d, &req, &res).unwrap();
        // Many windows at once: every receipt follows the one before.
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| add_receipt(&d, &req, &res).unwrap());
            }
        });
        let raw = std::fs::read_to_string(d.join(RECEIPTS)).unwrap();
        assert!(!raw.contains("hunter2222") && !raw.contains("SECRET-OUTPUT"));
        let o = overview(&d);
        assert_eq!((o.runs, o.runs_ok, o.receipts[0].exit_code), (9, true, Some(3)));
        std::fs::write(d.join(RECEIPTS), raw.replacen("\"exit_code\":3", "\"exit_code\":0", 1)).unwrap();
        assert!(!overview(&d).runs_ok);
        assert!(add_receipt(&d, &req, &res).is_err(), "nothing is added to a changed record");
    }
}
