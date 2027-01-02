//! codexbox -- "Codex sandbox on this computer": the IDE's runner for the P2P-AI Codex sandbox helpers, and the macOS
//! Seatbelt sandbox (roadmap PRC-F-25: M8 macOS own sandbox in the IDE, M12 IDE Codex runner;
//! docs/features/codex-local-sandbox.md). Opt-in, off by default.
//!
//! Purpose: the local OS sandbox ([`crate::localbox`]) covers Linux (Landlock/seccomp) and Windows (AppContainer) but
//! not macOS. ADR-039 M8/M11/M12 add: (1) on Linux, the pinned `p2p-codexbox-linux` helper (bubblewrap + seccomp from
//! OpenAI Codex's Linux sandbox) as a second host-OS runner; (2) on macOS, Apple's Seatbelt through
//! `/usr/bin/sandbox-exec`, with a profile generated at run time (the mechanism Codex uses; there is no standalone
//! Codex macOS program); (3) the remote half of M12: choose a Codex backend on the gateway's nodes through the flow
//! settings (`linux_backends`, `windows_backends`).
//!
//! Inputs and trust boundaries: the run request was checked by `runner::check` (webview or model: untrusted); the
//! project's code is untrusted and runs only inside the sandbox; the helper file is chosen by the person (settings)
//! and re-hashed before every run; the output is untrusted text (cleaned, capped).
//!
//! Security controls:
//!   * Off unless the person turns it on and, on Linux, names a helper by absolute path and SHA-256 (CWE-494, NIST CM-14).
//!   * The helper is never found on PATH, must be a regular file (not a link), not group/other-writable, not inside
//!     the open folder, and match the pinned hash at the moment of the run (CWE-426, CWE-59, CWE-367 residual: see
//!     the feature page).
//!   * The Seatbelt profile is constant text with `(param ...)` names; every path goes in as a `-D` argument, never
//!     into the profile text, so a path cannot add rules (CWE-74, CWE-94). It starts with `(deny default)`, allows
//!     writes only to the job folder, denies the network entirely and keeps `.git` read-only (NIST AC-6, SC-7, SC-39).
//!   * No shell: argument arrays only (CWE-78); cleared environment (CWE-526); fixed PATH from system folders.
//!   * Fail closed: when the sandbox cannot start the run is refused, never run unconfined (NIST SI-6, CWE-693).
//!   * Output capped and cleaned (CWE-400, CWE-150); the run is killed at its time limit, with its process group.
//!
//! Accepted risks: `sandbox-exec` is deprecated by Apple (still used by Codex and others); host-OS sandboxes are
//! weaker than a container or VM; a swapped helper between the hash check and the exec (same-user attacker) is not
//! excluded -- the file must not be writable by others, and the hash check narrows the window (see the feature page).
//!
//! Dependencies: serde/serde_json, sha2 (already in the crate); libc on Unix (already in the crate).

use crate::runner::{RunRequest, RunResult};
use crate::store::{self, StoreError};
#[cfg(unix)]
use crate::test_rail::read_with;
use crate::test_rail::Rail;
use crate::workspace::Workspace;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The runner's name in requests and results.
pub const RUNNER: &str = "codex-local";
/// Apple's tool. Fixed path: never looked up on PATH (CWE-426).
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
/// Most extra read-only roots in one profile or helper call (the helper takes 32; we stay below).
pub const MAX_READ_ROOTS: usize = 16;
/// Largest helper file we hash, and largest settings file.
const MAX_HELPER_BYTES: u64 = 256 << 20;
const MAX_SETTINGS: u64 = 8 << 10;
const FILE: &str = "codexbox.json";

/// Backends the gateway accepts in the flow settings, per OS (P2P-AI `flow` package; docs/features/codex-*-sandbox.md).
pub const LINUX_BACKENDS: [&str; 3] = ["container", "linux-native", "codex-linux"];
pub const WINDOWS_BACKENDS: [&str; 5] = ["vm", "appcontainer", "codex-elevated", "codex-restricted", "container"];

/// Fixed errors, safe to show (no paths, no input text: CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CbError {
    Off,
    NoHelper,
    BadHelperPath,
    HelperChanged,
    HelperUnsafe,
    BadPath,
    TooManyRoots,
    NotHere,
    BadBackend,
    Store(StoreError),
}

impl CbError {
    pub fn message(&self) -> &'static str {
        match self {
            CbError::Off => {
                "the Codex sandbox on this computer is off; turn it on in the view \"Codex sandbox (opt-in)\" first"
            }
            CbError::NoHelper => "choose the Codex sandbox helper file and its SHA-256 first",
            CbError::BadHelperPath => "the helper must be a full path to a file, with a 64-digit SHA-256",
            CbError::HelperChanged => "the helper file does not match its SHA-256; it was not started",
            CbError::HelperUnsafe => {
                "the helper file must be a plain file that only you can change, outside the open folder"
            }
            CbError::BadPath => "a folder given to the sandbox is not a clean full path",
            CbError::TooManyRoots => "too many read-only folders for the sandbox",
            CbError::NotHere => "the Codex sandbox is not available on this system",
            CbError::BadBackend => "that sandbox backend is not one the gateway accepts",
            CbError::Store(e) => e.message(),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Settings (opt-in)
// ---------------------------------------------------------------------------------------------------------------

/// The person's choice. Default: off, nothing configured.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    /// Linux only: absolute path of the pinned `p2p-codexbox-linux` file (macOS needs none: it uses `sandbox-exec`).
    #[serde(default)]
    pub helper_path: String,
    /// Lower-case hex SHA-256 of that file, checked before every run.
    #[serde(default)]
    pub helper_sha256: String,
}

/// 64 lower-case hex digits.
pub fn sha256_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A clean absolute path (POSIX): no NUL or control characters, no `.`/`..`/empty segments, not the root, at most 4096 bytes.
/// Security: keeps odd paths out of argv and profile parameters (CWE-22, CWE-88, CWE-158).
pub fn clean_abs(p: &Path) -> bool {
    let Some(s) = p.to_str() else { return false };
    if !p.is_absolute() || s.len() > 4096 || s == "/" || s.chars().any(char::is_control) {
        return false;
    }
    // Segments after the root (Windows prefixes are not used by the Unix runner).
    s.trim_start_matches('/').split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// A clean absolute path for host executables and sidecar data folders (`/` on Unix; local drive paths on Windows).
/// Rejects UNC shares (`\\server\share`), verbatim/device prefixes (`\\?\`, `\\.\`), doubled separators, `.`/`..`,
/// control characters, and bare drive roots (`C:\`).
pub fn clean_program_abs(p: &Path) -> bool {
    #[cfg(not(windows))]
    {
        clean_abs(p)
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let Some(s) = p.to_str() else { return false };
        if !p.is_absolute() || s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return false;
        }
        if s.contains("\\\\") || s.contains("//") {
            return false;
        }
        let mut comps = p.components();
        let Some(Component::Prefix(pre)) = comps.next() else { return false };
        if !matches!(pre.kind(), Prefix::Disk(_)) {
            return false;
        }
        if !matches!(comps.next(), Some(Component::RootDir)) {
            return false;
        }
        let mut has_normal = false;
        for c in comps {
            match c {
                Component::Normal(_) => has_normal = true,
                _ => return false,
            }
        }
        has_normal
    }
}

/// Checks and normalises settings before they are stored.
pub fn check_settings(s: &Settings) -> Result<Settings, CbError> {
    let mut out = s.clone();
    out.helper_sha256 = out.helper_sha256.trim().to_ascii_lowercase();
    // `enabled` without a helper is allowed here (macOS needs none); the Linux runner reports `NoHelper` when it is asked to run.
    if !out.helper_path.is_empty() || !out.helper_sha256.is_empty() {
        let name_ok = Path::new(&out.helper_path).file_name().is_some();
        if !clean_abs(Path::new(&out.helper_path)) || !name_ok || !sha256_ok(&out.helper_sha256) {
            return Err(CbError::BadHelperPath);
        }
    }
    Ok(out)
}

pub fn load(dir: &Path) -> Settings {
    // Fail closed: a missing, oversized or damaged file means "off".
    let Ok(bytes) = store::read_capped(&dir.join(FILE), MAX_SETTINGS) else { return Settings::default() };
    serde_json::from_slice::<Settings>(&bytes).ok().and_then(|s| check_settings(&s).ok()).unwrap_or_default()
}

pub fn save(dir: &Path, s: &Settings) -> Result<Settings, CbError> {
    let s = check_settings(s)?;
    let bytes = serde_json::to_vec_pretty(&s).map_err(|_| CbError::Store(StoreError::Io))?;
    store::write_atomic(&dir.join(FILE), &bytes).map_err(CbError::Store)?;
    Ok(s)
}

// ---------------------------------------------------------------------------------------------------------------
// The helper file (Linux)
// ---------------------------------------------------------------------------------------------------------------

/// SHA-256 of a file, streamed, at most [`MAX_HELPER_BYTES`].
fn hash_file(p: &Path) -> Result<String, CbError> {
    use std::io::Read;
    let f = std::fs::File::open(p).map_err(|_| CbError::HelperUnsafe)?;
    let mut h = Sha256::new();
    let mut r = f.take(MAX_HELPER_BYTES + 1);
    let mut buf = [0u8; 64 << 10];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).map_err(|_| CbError::HelperUnsafe)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
    }
    if total > MAX_HELPER_BYTES {
        return Err(CbError::HelperUnsafe);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Checks the helper file right before a run: absolute clean path, a regular file (a link is refused), not writable
/// by group or others, not inside the open folder, and its SHA-256 equals the pinned one.
///
/// Security: the person's pin is the trust anchor (CWE-494); links and writable files are refused (CWE-59, CWE-732);
/// the folder being tested can never supply its own sandbox (CWE-426).
pub fn verify_helper(s: &Settings, ws_root: &Path) -> Result<PathBuf, CbError> {
    verify_pinned(&s.helper_path, &s.helper_sha256, ws_root)
}

/// The same check for any program the person pins by path and SHA-256 (the sandbox helper here, the Dev-Orchestrator
/// gateway program in [`crate::dev_orch`]).
pub fn verify_pinned(path: &str, sha256: &str, ws_root: &Path) -> Result<PathBuf, CbError> {
    if path.is_empty() {
        return Err(CbError::NoHelper);
    }
    if !sha256_ok(sha256) {
        return Err(CbError::BadHelperPath);
    }
    let p = plain_program(Path::new(path), Some(ws_root))?;
    if hash_file(&p)? != sha256 {
        return Err(CbError::HelperChanged);
    }
    Ok(p)
}

/// Path and SHA-256 of a program the person just picked, for the two fields of a pin (UIX-31). Starts and saves nothing.
///
/// Security: only files that could pass [`verify_pinned`] get a digest (CWE-59, CWE-732, CWE-426), and the digest is of the
/// file as it is now; the run compares it again (CWE-494).
pub fn pin_of(path: &Path, ws_root: Option<&Path>) -> Result<(String, String), CbError> {
    let p = plain_program(path, ws_root)?;
    let digest = hash_file(&p)?;
    Ok((p.to_str().ok_or(CbError::BadHelperPath)?.to_string(), digest))
}

/// The rules of a program file apart from its digest: clean absolute path, `.exe` on Windows, regular file (a link is
/// refused), not writable by group or others, not inside the open folder.
fn plain_program(p: &Path, ws_root: Option<&Path>) -> Result<PathBuf, CbError> {
    if !clean_program_abs(p) {
        return Err(CbError::BadHelperPath);
    }
    #[cfg(windows)]
    if !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        // SECURITY: refuse batch/script extensions on Windows to avoid cmd.exe argument parsing bugs (CWE-78).
        return Err(CbError::BadHelperPath);
    }
    let meta = std::fs::symlink_metadata(p).map_err(|_| CbError::HelperUnsafe)?;
    if !meta.is_file() {
        return Err(CbError::HelperUnsafe);
    }
    if let Some(root) = ws_root {
        if p.starts_with(root) {
            return Err(CbError::HelperUnsafe);
        }
        if let (Ok(pc), Ok(wc)) = (std::fs::canonicalize(p), std::fs::canonicalize(root)) {
            if pc.starts_with(&wc) {
                return Err(CbError::HelperUnsafe);
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(CbError::HelperUnsafe);
        }
    }
    Ok(p.to_path_buf())
}

/// Limits passed to the helper (`--mem-mb` and friends); `None` leaves the helper's default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub mem_mb: u64,
    pub cpu_s: u64,
    pub nproc: u64,
    pub nofile: u64,
    pub fsize_mb: u64,
}

impl Limits {
    /// Defaults for a test run: 4 GiB of address space is too small for some toolchains, so 16 GiB; CPU 8x the wall
    /// limit (as the Linux local sandbox does); modest process, file and size limits (CWE-400, CWE-770).
    pub fn for_run(timeout_s: u32) -> Limits {
        Limits { mem_mb: 16 << 10, cpu_s: u64::from(timeout_s) * 8, nproc: 512, nofile: 4096, fsize_mb: 1024 }
    }
}

/// The helper's command line: `exec --workspace DIR [--read PATH]... --mem-mb N ... -- PROGRAM ARGV0 [ARGS...]`
/// (docs/commands/p2p-codexbox-linux.md in P2P-AI). The program is an absolute path; the helper replaces argv[0].
pub fn helper_args(
    workspace: &Path,
    reads: &[PathBuf],
    limits: Limits,
    program: &Path,
    argv: &[String],
) -> Result<Vec<String>, CbError> {
    if !clean_abs(workspace) || !clean_abs(program) || reads.iter().any(|r| !clean_abs(r)) {
        return Err(CbError::BadPath);
    }
    if reads.len() > MAX_READ_ROOTS {
        return Err(CbError::TooManyRoots);
    }
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let mut a: Vec<String> = vec!["exec".into(), "--workspace".into(), s(workspace)];
    for r in reads {
        a.push("--read".into());
        a.push(s(r));
    }
    for (flag, v) in [
        ("--mem-mb", limits.mem_mb),
        ("--cpu-s", limits.cpu_s),
        ("--nproc", limits.nproc),
        ("--nofile", limits.nofile),
        ("--fsize-mb", limits.fsize_mb),
    ] {
        a.push(flag.into());
        a.push(v.to_string());
    }
    a.push("--".into());
    a.push(s(program));
    // The step's own argv[0] is replaced by the program path; pass the name as ARGV0 as the helper expects.
    a.push(argv.first().cloned().unwrap_or_default());
    a.extend(argv.iter().skip(1).cloned());
    Ok(a)
}

// ---------------------------------------------------------------------------------------------------------------
// macOS Seatbelt (M8)
// ---------------------------------------------------------------------------------------------------------------

/// Read-and-execute system folders on macOS (the "toolchain mode" of the other local runners: the job may run the
/// system's programs). The user's home folder is never in this list.
pub const MAC_SYSTEM_DIRS: [&str; 8] =
    ["/usr", "/bin", "/sbin", "/System", "/Library", "/opt/homebrew", "/private/etc", "/private/var/db"];

/// The constant Seatbelt profile (SBPL). Paths come in as parameters:
/// `JOB` (writable folder), `HOME_TMP` is inside it, and `READ_0`..`READ_n` (read and execute).
/// Rule order matters in SBPL (the last matching rule wins), so the `.git` deny comes after the write allow.
fn profile_text(n_reads: usize) -> String {
    let mut p = String::new();
    p.push_str(";; P2P-AI IDE Seatbelt profile (constant text; every path is a -D parameter). Do not edit paths in.\n");
    p.push_str("(version 1)\n");
    // SECURITY: deny by default (NIST AC-3, CWE-1188); everything below is a narrow allow.
    p.push_str("(deny default)\n");
    // The job may start programs and threads of its own, and signal itself.
    p.push_str("(allow process-exec)\n(allow process-fork)\n(allow signal (target self))\n");
    // Read-only system information a normal toolchain needs (no network, no files).
    p.push_str("(allow sysctl-read)\n(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n");
    // Device files programs use; /dev/null is writable, random numbers are readable.
    p.push_str("(allow file-read* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") ");
    p.push_str("(literal \"/dev/urandom\") (literal \"/\"))\n");
    p.push_str("(allow file-write-data (literal \"/dev/null\"))\n");
    // Fixed system folders (read and execute).
    p.push_str("(allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/System\") ");
    p.push_str("(subpath \"/Library\") (subpath \"/private/etc\") (subpath \"/private/var/db\"))\n");
    // The job's own folder: read, write, execute (its copy of the project and scratch space).
    p.push_str("(allow file-read* file-write* (subpath (param \"JOB\")))\n");
    // Extra read-only roots (toolchain folders, the program's folder).
    for i in 0..n_reads {
        p.push_str(&format!("(allow file-read* (subpath (param \"READ_{i}\")))\n"));
    }
    // SECURITY: .git stays read-only even inside the job (Codex keeps it so); last match wins.
    p.push_str("(deny file-write* (subpath (string-append (param \"JOB\") \"/.git\")))\n");
    // SECURITY: no network of any kind (NIST SC-7, CWE-923): deny default already covers it; stated for reviewers.
    p.push_str("(deny network*)\n");
    p
}

/// What the macOS runner passes to `sandbox-exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltCall {
    /// Arguments after the program name: `-p PROFILE -D JOB=... -D READ_0=... -- PROGRAM ARGS...`.
    pub args: Vec<String>,
    /// The profile text alone (for the tests and the "what is allowed" panel).
    pub profile: String,
}

/// Builds the `sandbox-exec` call. `job` is the only writable folder; `reads` are extra read-only roots.
///
/// Security: a path is rejected unless [`clean_abs`]; it travels as `-D NAME=VALUE`, so no quote, parenthesis or
/// newline in it can become profile syntax (CWE-74). Parameter names are fixed (`JOB`, `READ_<n>`).
pub fn seatbelt_call(job: &Path, reads: &[PathBuf], program: &Path, argv: &[String]) -> Result<SeatbeltCall, CbError> {
    if !clean_abs(job) || !clean_abs(program) || reads.iter().any(|r| !clean_abs(r)) {
        return Err(CbError::BadPath);
    }
    if reads.len() > MAX_READ_ROOTS {
        return Err(CbError::TooManyRoots);
    }
    // The profile syntax is not the place for a path, but a double quote or backslash in a *parameter value* is
    // harmless to it. Refuse them anyway so logs and the panel stay readable.
    let odd = |p: &Path| p.to_string_lossy().contains(['"', '\\']);
    if odd(job) || odd(program) || reads.iter().any(|r| odd(r)) {
        return Err(CbError::BadPath);
    }
    let profile = profile_text(reads.len());
    let mut args: Vec<String> = vec!["-p".into(), profile.clone()];
    args.push("-D".into());
    args.push(format!("JOB={}", job.to_string_lossy()));
    for (i, r) in reads.iter().enumerate() {
        args.push("-D".into());
        args.push(format!("READ_{i}={}", r.to_string_lossy()));
    }
    args.push("--".into());
    args.push(program.to_string_lossy().into_owned());
    args.extend(argv.iter().skip(1).cloned());
    Ok(SeatbeltCall { args, profile })
}

// ---------------------------------------------------------------------------------------------------------------
// Which runner, here
// ---------------------------------------------------------------------------------------------------------------

/// Which Codex-style backend this computer would use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    CodexLinux,
    Seatbelt,
    None,
}

/// The backend for an OS name (`std::env::consts::OS` values).
pub fn backend_for(os: &str) -> Backend {
    match os {
        "linux" => Backend::CodexLinux,
        "macos" => Backend::Seatbelt,
        // Windows already has the AppContainer runner (localbox); Codex's Windows helper runs on nodes (remote half).
        _ => Backend::None,
    }
}

/// What the Run view shows: available or why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Availability {
    pub available: bool,
    pub backend: Backend,
    pub reason: String,
}

/// Availability on this computer, from the settings and the OS. Fail closed.
pub fn availability(dir: &Path, os: &str, ws_root: Option<&Path>) -> Availability {
    let backend = backend_for(os);
    let no = |reason: &str| Availability { available: false, backend, reason: reason.into() };
    let s = load(dir);
    if backend == Backend::None {
        return no(if os == "windows" {
            "on Windows use This computer (AppContainer); Codex's Windows helper runs on nodes"
        } else {
            CbError::NotHere.message()
        });
    }
    if !s.enabled {
        return no(CbError::Off.message());
    }
    match backend {
        Backend::CodexLinux => match verify_helper(&s, ws_root.unwrap_or(Path::new("/nonexistent-root"))) {
            Ok(_) => Availability { available: true, backend, reason: String::new() },
            Err(e) => no(e.message()),
        },
        Backend::Seatbelt => {
            if Path::new(SANDBOX_EXEC).is_file() {
                Availability { available: true, backend, reason: String::new() }
            } else {
                no("sandbox-exec was not found on this Mac")
            }
        }
        Backend::None => no(CbError::NotHere.message()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Remote half of M12: choose a Codex backend on the gateway's nodes
// ---------------------------------------------------------------------------------------------------------------

/// Body for `PUT /v1/projects/{id}/flow/settings`'s sandbox fields: which backends the owner allows per OS. Only
/// names the gateway accepts are passed; the list may be empty (= the gateway's default). Narrowing only: the
/// gateway still applies its own allow-list and the flow file (the IDE never widens what a node may do).
pub fn flow_backends_body(linux: &[String], windows: &[String]) -> Result<Value, CbError> {
    let pick = |names: &[String], allowed: &[&str]| -> Result<Vec<String>, CbError> {
        let mut out: Vec<String> = vec![];
        for n in names {
            if !allowed.contains(&n.as_str()) {
                return Err(CbError::BadBackend);
            }
            if !out.contains(n) {
                out.push(n.clone());
            }
        }
        Ok(out)
    };
    let l = pick(linux, &LINUX_BACKENDS)?;
    let w = pick(windows, &WINDOWS_BACKENDS)?;
    Ok(json!({"linux_backends": l.join(","), "windows_backends": w.join(",")}))
}

/// The backend names a node's advert offers (`offers.sandbox.backends`), filtered to the known names and capped, so a
/// hostile advert cannot flood the pickers (CWE-20, CWE-400).
pub fn offered_backends(advert_sandbox: &Value) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    if let Some(list) = advert_sandbox.get("backends").and_then(Value::as_array) {
        for b in list.iter().take(16).filter_map(Value::as_str) {
            let known = LINUX_BACKENDS.contains(&b) || WINDOWS_BACKENDS.contains(&b) || b == "codex-macos";
            if known && !out.iter().any(|o| o == b) {
                out.push(b.to_string());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// The run (Unix: helper on Linux, sandbox-exec on macOS)
// ---------------------------------------------------------------------------------------------------------------

/// The sandbox program and the arguments before the job's own, for a [`Backend`], plus the extra read roots.
#[cfg(unix)]
struct Launch {
    exe: PathBuf,
    args: Vec<String>,
}

/// [`run_rail`] without a test rail.
pub fn run(
    ws: &Workspace,
    req: &RunRequest,
    data_dir: &Path,
    os: &str,
    sandbox_exec: &Path,
    stage: &mut dyn FnMut(&'static str),
) -> Result<RunResult, String> {
    run_rail(ws, req, data_dir, os, sandbox_exec, stage, None)
}

/// Runs a checked request in the Codex-style sandbox. `sandbox_exec` is [`SANDBOX_EXEC`] in the product (a parameter
/// so the tests can drive the same code with a stand-in on any OS).
///
/// * `os` -- `std::env::consts::OS`; * `data_dir` -- the IDE's data folder; * `stage` -- `copying`, `running`.
/// * `rail` -- gets the output while the program runs (SHP-8).
///
/// Errors are fixed messages. The result's `place` is `this computer`.
#[cfg(unix)]
pub fn run_rail(
    ws: &Workspace,
    req: &RunRequest,
    data_dir: &Path,
    os: &str,
    sandbox_exec: &Path,
    stage: &mut dyn FnMut(&'static str),
    rail: Option<Rail>,
) -> Result<RunResult, String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let backend = backend_for(os);
    let a = availability_with(data_dir, backend, ws.root(), sandbox_exec);
    if !a.available {
        return Err(a.reason);
    }
    let settings = load(data_dir);
    stage("copying");
    let jobs = data_dir.join("run-jobs");
    std::fs::create_dir_all(&jobs).map_err(|_| "could not prepare the run folder")?;
    crate::localbox::restrict(&jobs);
    let job = crate::localbox::JobDir { path: jobs.join(store::new_id()) };
    // SECURITY: a new folder (create_dir fails if it exists), owner-only (CWE-377, CWE-732).
    std::fs::create_dir(&job.path).map_err(|_| "could not prepare the run folder")?;
    crate::localbox::restrict(&job.path);
    // Dependencies are copied (not linked): a link would point outside the one writable/readable job folder.
    let left_out = crate::localbox::snapshot(ws, &job.path, false)?.left_out();
    let home = job.path.join(".p2pide-home");
    let tmp = job.path.join(".p2pide-tmp");
    let cache = job.path.join(".p2pide-cache");
    for d in [&home, &tmp, &cache] {
        std::fs::create_dir(d).map_err(|_| "could not prepare the run folder")?;
    }

    let (argv, extra_env): (Vec<String>, Vec<(&str, &str)>) = if req.tool == "run_tests" {
        let (a, e) = crate::runner::test_command(req, rail.is_some())?;
        (a.iter().map(|s| s.to_string()).collect(), e)
    } else {
        (req.argv.clone(), vec![])
    };

    // PATH for the job: system folders only (the person's own PATH entries are not trusted into the sandbox).
    let sys: Vec<PathBuf> = if backend == Backend::Seatbelt {
        ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .iter()
            .map(PathBuf::from)
            .collect()
    } else {
        ["/usr/local/bin", "/usr/bin", "/bin"].iter().map(PathBuf::from).collect()
    };
    let job_path = std::env::join_paths(&sys).map_err(|_| "a PATH folder is not usable")?;
    if argv[0].contains('/') {
        return Err("give the program by name (it is looked up on the system folders), not by path".into());
    }
    let program = crate::localbox::find_program(&argv[0], &job_path.to_string_lossy(), &[ws.root()])
        .ok_or("the program was not found in the system folders")?;
    let program = program.canonicalize().map_err(|_| "the program was not found in the system folders")?;
    // The program's own folder, when it is outside the folders the sandbox reads anyway.
    let mut reads: Vec<PathBuf> = vec![];
    if let Some(dir) = program.parent() {
        let known: &[&str] = if backend == Backend::Seatbelt {
            &MAC_SYSTEM_DIRS
        } else {
            &["/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/nix/store"]
        };
        if !known.iter().any(|k| dir.starts_with(k)) {
            reads.push(dir.to_path_buf());
        }
    }

    let cwd = if req.cwd.is_empty() { job.path.clone() } else { job.path.join(&req.cwd) };
    if !cwd.is_dir() {
        return Err("the folder to run in is not in the copy".into());
    }
    let job_canon = job.path.canonicalize().map_err(|_| "could not prepare the run folder")?;
    let launch = match backend {
        Backend::CodexLinux => {
            let helper = verify_helper(&settings, ws.root()).map_err(|e| e.message().to_string())?;
            let args = helper_args(&job_canon, &reads, Limits::for_run(req.timeout_s), &program, &argv)
                .map_err(|e| e.message().to_string())?;
            Launch { exe: helper, args }
        }
        Backend::Seatbelt => {
            let call = seatbelt_call(&job_canon, &reads, &program, &argv).map_err(|e| e.message().to_string())?;
            Launch { exe: sandbox_exec.to_path_buf(), args: call.args }
        }
        Backend::None => return Err(CbError::NotHere.message().into()),
    };

    let mut cmd = Command::new(&launch.exe);
    cmd.args(&launch.args).current_dir(&cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // SECURITY: a cleared environment (CWE-526, CWE-426); everything points into the job folder.
    cmd.env_clear()
        .env("PATH", &job_path)
        .env("HOME", &home)
        .env("TMPDIR", &tmp)
        .env("LANG", "C.UTF-8")
        .env("CARGO_HOME", cache.join("cargo-home"))
        .env("CARGO_TARGET_DIR", cache.join("target"))
        .env("GOCACHE", cache.join("go-build"))
        .env("GOPATH", cache.join("gopath"))
        .env("GOFLAGS", "-mod=mod")
        .env("npm_config_cache", cache.join("npm"))
        .env("XDG_CACHE_HOME", cache.join("xdg"))
        .env("CI", "true");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    // Own process group, so the time limit kills the sandbox and everything it started (CWE-400).
    cmd.process_group(0);
    stage("running");
    let t = Instant::now();
    let mut child = cmd.spawn().map_err(|_| "the program could not be started in the sandbox")?;
    let taps = (rail.clone().map(|r| (r, 0)), rail.map(|r| (r, 1)));
    let out = child.stdout.take().map(|o| std::thread::spawn(move || read_with(o, taps.0)));
    let err = child.stderr.take().map(|e| std::thread::spawn(move || read_with(e, taps.1)));
    let limit = Duration::from_secs(u64::from(req.timeout_s));
    let mut timed_out = false;
    let pid = child.id() as i32;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if t.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                timed_out = true;
                // SAFETY: plain kill(2) on the process group we created (pid > 0 checked by construction).
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                let _ = child.kill();
                break child.wait().ok();
            }
            Err(_) => break None,
        }
    };
    let (so, c1) = out.and_then(|h| h.join().ok()).unwrap_or_default();
    let (se, c2) = err.and_then(|h| h.join().ok()).unwrap_or_default();
    let exit_code = status.and_then(|s| s.code()).map(i64::from);
    let stdout = crate::localbox::clean(&so);
    let stderr = crate::localbox::clean(&se);
    let tests = if req.tool == "run_tests" { crate::testparse::parse(&req.framework, &stdout, &stderr) } else { None };
    Ok(RunResult {
        left_out,
        runner: RUNNER.into(),
        place: "this computer".into(),
        summary: req.summary(),
        exit_code,
        timed_out,
        duration_ms: t.elapsed().as_millis() as i64,
        stdout,
        stderr,
        truncated: c1 || c2,
        tests,
        // 126 is the helper's and sandbox-exec's "could not set up" code: the program did not run.
        error: if exit_code == Some(126) && !timed_out {
            "the sandbox could not be set up".into()
        } else {
            String::new()
        },
    })
}

/// Not built for this system (Windows: use the AppContainer runner).
#[cfg(not(unix))]
pub fn run_rail(
    _ws: &Workspace,
    _req: &RunRequest,
    _data_dir: &Path,
    _os: &str,
    _sandbox_exec: &Path,
    _stage: &mut dyn FnMut(&'static str),
    _rail: Option<Rail>,
) -> Result<RunResult, String> {
    Err(CbError::NotHere.message().into())
}

/// [`availability`] with the backend and the `sandbox-exec` path given (the tests use stand-ins).
#[cfg(unix)]
fn availability_with(dir: &Path, backend: Backend, ws_root: &Path, sandbox_exec: &Path) -> Availability {
    let no = |reason: &str| Availability { available: false, backend, reason: reason.into() };
    let s = load(dir);
    if !s.enabled {
        return no(CbError::Off.message());
    }
    match backend {
        Backend::CodexLinux => match verify_helper(&s, ws_root) {
            Ok(_) => Availability { available: true, backend, reason: String::new() },
            Err(e) => no(e.message()),
        },
        Backend::Seatbelt if sandbox_exec.is_file() => Availability { available: true, backend, reason: String::new() },
        Backend::Seatbelt => no("sandbox-exec was not found on this Mac"),
        Backend::None => no(CbError::NotHere.message()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::runner::{check, RunInput};
    use std::os::unix::fs::PermissionsExt;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p2pide-cb-{tag}-{}", store::new_id()));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    fn sha(p: &Path) -> String {
        hash_file(p).unwrap()
    }

    /// A stand-in helper: records its arguments, then runs the program after `--` (what the real one does inside its
    /// sandbox). It lets the Linux code path run on any machine.
    fn fake_helper(dir: &Path, log: &Path) -> PathBuf {
        let p = dir.join("p2p-codexbox-linux");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift\nprog=\"$1\"\nshift 2\nexec \"$prog\" \"$@\"\n",
            log.display()
        );
        std::fs::write(&p, script).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn project() -> Workspace {
        let d = tmp("ws");
        std::fs::write(d.join("hello.txt"), "hi\n").unwrap();
        std::fs::write(d.join(".env"), "SECRET=1\n").unwrap();
        Workspace::open(&d).unwrap()
    }

    fn cmd(argv: &[&str]) -> RunInput {
        RunInput {
            kind: "command".into(),
            framework: String::new(),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: String::new(),
            timeout_s: Some(10),
        }
    }

    #[test]
    fn profile_is_constant_deny_default_and_has_no_network() {
        let c = seatbelt_call(
            Path::new("/Users/x/job1"),
            &[PathBuf::from("/opt/tool/bin")],
            Path::new("/usr/bin/python3"),
            &["python3".into(), "-V".into()],
        )
        .unwrap();
        let p = &c.profile;
        assert!(p.lines().find(|l| !l.starts_with(";;")).unwrap() == "(version 1)");
        assert!(p.contains("(deny default)"));
        assert!(!p.contains("allow network"), "no network rule may be allowed");
        assert!(p.contains("(deny network*)"));
        // The only write allowance is the job folder (and /dev/null data).
        let writes: Vec<&str> = p.lines().filter(|l| l.contains("file-write")).collect();
        assert_eq!(writes.len(), 3, "{writes:?}");
        assert!(p.contains("(allow file-read* file-write* (subpath (param \"JOB\")))"));
        // .git deny comes after the job allow (last match wins).
        assert!(p.find("(param \"JOB\")))").unwrap() < p.find("/.git").unwrap());
        // No path text is in the profile; paths are only -D values.
        assert!(!p.contains("/Users/x") && !p.contains("/opt/tool"));
        assert!(c.args.contains(&"JOB=/Users/x/job1".to_string()));
        assert!(c.args.contains(&"READ_0=/opt/tool/bin".to_string()));
        assert!(p.contains("(param \"READ_0\")"));
        // argv: -p PROFILE -D ... -- program args (argv[0] dropped).
        let dash = c.args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&c.args[dash + 1..], &["/usr/bin/python3".to_string(), "-V".to_string()]);
    }

    #[test]
    fn hostile_paths_cannot_become_profile_syntax() {
        let evil =
            ["/tmp/a\")(allow network*)(\"", "/tmp/a\nb", "/tmp/../etc", "relative/p", "/tmp//x", "/", "/tmp/a\\b"];
        for e in evil {
            let r = seatbelt_call(Path::new(e), &[], Path::new("/usr/bin/true"), &["true".into()]);
            assert_eq!(r, Err(CbError::BadPath), "{e}");
            let r =
                seatbelt_call(Path::new("/tmp/j"), &[PathBuf::from(e)], Path::new("/usr/bin/true"), &["true".into()]);
            assert_eq!(r, Err(CbError::BadPath), "{e}");
        }
        let many: Vec<PathBuf> = (0..=MAX_READ_ROOTS).map(|i| PathBuf::from(format!("/opt/r{i}"))).collect();
        assert_eq!(
            seatbelt_call(Path::new("/tmp/j"), &many, Path::new("/usr/bin/true"), &["true".into()]),
            Err(CbError::TooManyRoots)
        );
        // Every profile line is fixed text: the profile for 0 reads is identical whatever the job path is.
        let a = seatbelt_call(Path::new("/tmp/a"), &[], Path::new("/usr/bin/true"), &["true".into()]).unwrap();
        let b = seatbelt_call(Path::new("/tmp/b"), &[], Path::new("/usr/bin/true"), &["true".into()]).unwrap();
        assert_eq!(a.profile, b.profile);
    }

    #[test]
    fn helper_command_line_matches_the_documented_one() {
        let a = helper_args(
            Path::new("/data/job"),
            &[PathBuf::from("/opt/tc")],
            Limits::for_run(30),
            Path::new("/usr/bin/python3"),
            &["python3".into(), "-c".into(), "print(1)".into()],
        )
        .unwrap();
        assert_eq!(&a[..5], &["exec", "--workspace", "/data/job", "--read", "/opt/tc"]);
        assert!(a.windows(2).any(|w| w == ["--cpu-s", "240"]));
        let dash = a.iter().position(|x| x == "--").unwrap();
        assert_eq!(&a[dash + 1..], &["/usr/bin/python3", "python3", "-c", "print(1)"]);
        assert_eq!(
            helper_args(Path::new("rel"), &[], Limits::for_run(10), Path::new("/usr/bin/x"), &["x".into()]),
            Err(CbError::BadPath)
        );
    }

    #[test]
    fn settings_default_off_and_are_checked() {
        let d = tmp("set");
        assert_eq!(load(&d), Settings::default());
        assert!(!load(&d).enabled);
        let bad = Settings { enabled: true, helper_path: "relative".into(), helper_sha256: "00".into() };
        assert_eq!(save(&d, &bad), Err(CbError::BadHelperPath));
        let ok =
            Settings { enabled: false, helper_path: "/opt/h/p2p-codexbox-linux".into(), helper_sha256: "A".repeat(64) };
        let saved = save(&d, &ok).unwrap();
        assert_eq!(saved.helper_sha256, "a".repeat(64));
        assert_eq!(load(&d), saved);
        // A damaged file fails closed to "off".
        std::fs::write(d.join(FILE), "{ not json").unwrap();
        assert_eq!(load(&d), Settings::default());
        std::fs::write(d.join(FILE), r#"{"enabled":true,"surprise":1}"#).unwrap();
        assert!(!load(&d).enabled);
    }

    #[test]
    fn helper_is_pinned_and_refused_when_changed_writable_or_inside_the_folder() {
        let d = tmp("hv");
        let log = d.join("log");
        let h = fake_helper(&d, &log);
        let ws_root = tmp("root");
        let mut s = Settings { enabled: true, helper_path: h.to_string_lossy().into(), helper_sha256: sha(&h) };
        assert_eq!(verify_helper(&s, &ws_root).unwrap(), h);
        // Changed content.
        std::fs::write(&h, "#!/bin/sh\nexit 0\n").unwrap();
        assert_eq!(verify_helper(&s, &ws_root), Err(CbError::HelperChanged));
        s.helper_sha256 = sha(&h);
        // Group/other-writable.
        std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(verify_helper(&s, &ws_root), Err(CbError::HelperUnsafe));
        std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A link is refused.
        let link = d.join("link");
        std::os::unix::fs::symlink(&h, &link).unwrap();
        let sl = Settings { helper_path: link.to_string_lossy().into(), ..s.clone() };
        assert_eq!(verify_helper(&sl, &ws_root), Err(CbError::HelperUnsafe));
        // Inside the open folder.
        assert_eq!(verify_helper(&s, &d), Err(CbError::HelperUnsafe));
        // UIX-31: what the file window offers to pin is exactly what a run accepts, and nothing a run would refuse.
        let (path, digest) = pin_of(&h, Some(&ws_root)).unwrap();
        assert!(verify_pinned(&path, &digest, &ws_root).is_ok());
        assert_eq!(pin_of(&h, Some(&d)), Err(CbError::HelperUnsafe));
        assert_eq!(pin_of(&link, None), Err(CbError::HelperUnsafe));
        assert_eq!(pin_of(&d, None), Err(CbError::HelperUnsafe));
        assert_eq!(pin_of(Path::new("rel/helper"), None), Err(CbError::BadHelperPath));
        // Missing / empty.
        assert_eq!(verify_helper(&Settings::default(), &ws_root), Err(CbError::NoHelper));
    }

    #[test]
    fn off_by_default_nothing_runs() {
        let data = tmp("data");
        let ws = project();
        let req = check(&ws, &cmd(&["true"])).unwrap();
        let mut st = |_: &'static str| {};
        let e = run(&ws, &req, &data, "linux", Path::new("/nonexistent"), &mut st).unwrap_err();
        assert_eq!(e, CbError::Off.message());
        let a = availability(&data, "linux", Some(ws.root()));
        assert!(!a.available);
        assert_eq!(backend_for("windows"), Backend::None);
        assert!(!availability(&data, "windows", None).available);
    }

    #[test]
    fn linux_path_runs_through_the_pinned_helper_and_keeps_secrets_out() {
        let data = tmp("data");
        let hd = tmp("helper");
        let log = hd.join("args.txt");
        let h = fake_helper(&hd, &log);
        let ws = project();
        save(&data, &Settings { enabled: true, helper_path: h.to_string_lossy().into(), helper_sha256: sha(&h) })
            .unwrap();
        let req = check(&ws, &cmd(&["ls", "-a"])).unwrap();
        let mut stages = vec![];
        let r = run(&ws, &req, &data, "linux", Path::new("/nonexistent"), &mut |s| stages.push(s)).unwrap();
        assert_eq!(stages, vec!["copying", "running"]);
        assert_eq!(r.runner, RUNNER);
        assert!(r.ok(), "{r:?}");
        assert!(r.stdout.contains("hello.txt"));
        assert!(!r.stdout.contains(".env"), "secrets are not copied into the job folder");
        let args = std::fs::read_to_string(&log).unwrap();
        assert!(args.starts_with("exec\n--workspace\n"));
        assert!(args.contains("--cpu-s\n80\n"));
        // The job folder is gone afterwards.
        assert_eq!(std::fs::read_dir(data.join("run-jobs")).unwrap().count(), 0);
        // A swapped helper is refused at the next run.
        std::fs::write(&h, "#!/bin/sh\necho owned\n").unwrap();
        let e = run(&ws, &req, &data, "linux", Path::new("/nonexistent"), &mut |_| {}).unwrap_err();
        assert_eq!(e, CbError::HelperChanged.message());
    }

    #[test]
    fn macos_path_calls_sandbox_exec_with_the_generated_profile() {
        let data = tmp("data");
        let sd = tmp("sx");
        let log = sd.join("sx.txt");
        // Stand-in for /usr/bin/sandbox-exec: records args, then runs what follows `--`.
        let sx = sd.join("sandbox-exec");
        std::fs::write(
            &sx,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift\nexec \"$@\"\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&sx, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ws = project();
        save(&data, &Settings { enabled: true, ..Settings::default() }).unwrap();
        let req = check(&ws, &cmd(&["cat", "hello.txt"])).unwrap();
        let r = run(&ws, &req, &data, "macos", &sx, &mut |_| {}).unwrap();
        assert!(r.ok(), "{r:?}");
        assert_eq!(r.stdout.trim(), "hi");
        let args = std::fs::read_to_string(&log).unwrap();
        assert!(args.starts_with("-p\n;; P2P-AI IDE Seatbelt profile"));
        assert!(args.contains("(deny default)") && args.contains("\n-D\nJOB="));
        // sandbox-exec missing: refused, never run unconfined.
        let e = run(&ws, &req, &data, "macos", Path::new("/nonexistent/sandbox-exec"), &mut |_| {}).unwrap_err();
        assert!(e.contains("sandbox-exec"));
    }

    #[test]
    fn time_limit_kills_the_group() {
        let data = tmp("data");
        let hd = tmp("helper");
        let h = fake_helper(&hd, &hd.join("a.txt"));
        let ws = project();
        save(&data, &Settings { enabled: true, helper_path: h.to_string_lossy().into(), helper_sha256: sha(&h) })
            .unwrap();
        let req = check(&ws, &RunInput { timeout_s: Some(10), ..cmd(&["sleep", "30"]) }).unwrap();
        let t = std::time::Instant::now();
        let r = run(&ws, &req, &data, "linux", Path::new("/x"), &mut |_| {}).unwrap();
        assert!(r.timed_out && t.elapsed().as_secs() < 20, "{r:?}");
    }

    #[test]
    fn remote_backend_choice_is_an_allow_list() {
        let b = flow_backends_body(
            &["codex-linux".into(), "container".into(), "codex-linux".into()],
            &["codex-elevated".into()],
        )
        .unwrap();
        assert_eq!(b["linux_backends"], "codex-linux,container");
        assert_eq!(b["windows_backends"], "codex-elevated");
        assert_eq!(flow_backends_body(&["rm -rf".into()], &[]), Err(CbError::BadBackend));
        assert_eq!(flow_backends_body(&["codex-macos".into()], &[]), Err(CbError::BadBackend));
        let adv = json!({"backends": ["codex-linux", "evil\u{0}", "vm", "codex-macos", "codex-linux"]});
        assert_eq!(offered_backends(&adv), vec!["codex-linux", "vm", "codex-macos"]);
    }
}

#[cfg(test)]
mod program_path_tests {
    use super::clean_program_abs;
    use std::path::Path;

    #[test]
    fn clean_program_abs_enforces_host_rules() {
        #[cfg(unix)]
        {
            assert!(clean_program_abs(Path::new("/usr/local/bin/p2p-gateway")));
            for bad in ["", "/", "rel/gw", "/a/../gw", "/a//gw"] {
                assert!(!clean_program_abs(Path::new(bad)), "{bad}");
            }
        }
        #[cfg(windows)]
        {
            assert!(clean_program_abs(Path::new(r"C:\Program Files\P2P-AI\p2p-gateway.exe")));
            for bad in [
                "",
                r"C:\",
                r"\\server\share\p2p-gateway.exe",
                r"\\?\C:\p2p-gateway.exe",
                r"\\.\pipe\gw",
                r"C:\a\..\p2p-gateway.exe",
                r"C:\a\\p2p-gateway.exe",
                r"rel\p2p-gateway.exe",
            ] {
                assert!(!clean_program_abs(Path::new(bad)), "{bad}");
            }
        }
    }
}
