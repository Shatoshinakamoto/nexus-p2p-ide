//! community_publish -- publishing from the open workspace to the community sharing hub (row CSH-23 of nexus-engine
//! `docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`; docs/features/community-panel.md here).
//!
//! Security references: CWE-20, CWE-22, CWE-59, CWE-78, CWE-88, CWE-200, CWE-209, CWE-345, CWE-347, CWE-367, CWE-377,
//! CWE-400, CWE-426, CWE-427, CWE-532, CWE-732; NIST SP 800-53 AC-6, AU-9, SI-7, SI-10; NIST SSDF PW.5.
//!
//! Purpose: takes a folder or a set of files of the open workspace, has nexus-engine's `nexus-share` program clean,
//! check, sign and pack a private copy of it, and gives the person a review (what was removed: rule, file and line,
//! never the text itself) before the signed package is moved to its final folder. Packing, redaction, licence gates,
//! signing and the CAR format stay in `nexus-share`; this file only prepares its input, runs it and checks its output.
//!
//! Flow: [`review`] (copy, `pack` into a private draft folder, `verify`, checks here) -> person confirms ->
//! [`confirm`] (checks again, moves the package) -> optional, separate click -> [`list_on_hub`].
//!
//! Inputs and trust boundaries:
//!   * The form (sources, name, texts) comes from the webview: every field is allow-listed before anything runs.
//!   * Workspace files are untrusted content; they are read through the workspace handle and only copied.
//!   * The program is chosen by the person in the OS dialog, else found on PATH; never inside the open folder.
//!   * What the program writes and prints is checked, not trusted: sizes capped, manifest CID and signature verified
//!     with [`crate::community::verify_manifest`], every content file hashed against the signed manifest.
//!
//! Security controls:
//!   * CWE-22 / CWE-59: sources are plain relative paths, canonicalised and confirmed beneath the workspace root; a
//!     link anywhere in them is refused; bytes are read through cap-std handles.
//!   * CWE-78 / CWE-88: an argument vector without a shell; no value may start with `-`; the source argument is an
//!     absolute path made here, so a file called `--key` can never become an option.
//!   * CWE-426 / CWE-427: relative PATH entries and programs inside the open folder are skipped; on Unix a program
//!     that group or others may write is refused; on Windows only `.exe` (never `.bat`/`.cmd`).
//!   * CWE-400: run time, stdout, stderr, file count, file size and total size are capped; the whole process group is
//!     ended on a limit.
//!   * CWE-532 / CWE-200: nothing the program prints is passed on; its error code selects a fixed sentence. Findings
//!     carry a rule name, a file and a line number, never text. What `nexus-share` misses is looked for again with
//!     [`crate::secret_redactor`], and a known secret shape that is left stops the publish.
//!   * CWE-377 / CWE-732: drafts live in the app's own data folder (0700 on Unix) under a random name, and the
//!     program's temporary folder is inside the draft, not the shared one.
//!   * Listing on the hub is a separate call with the exact signed text; nothing is sent before that.
//!
//! Dependencies: std, serde, serde_json, sha2, libc (Unix process groups), this crate's workspace, store, client,
//! community and secret_redactor modules (no new crates).

use crate::agent::denied;
use crate::client::{Client, NetError};
use crate::community::{self, cid_of, verify_manifest, CommunityError, VerifiedManifest, WORKSPACE_KINDS};
use crate::secret_redactor;
use crate::store;
use crate::workspace::{EntryKind, Workspace, WsError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest time one `nexus-share` call may take.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(120);
/// Most bytes read from the program's standard output and standard error.
pub const MAX_STDOUT: usize = 1 << 20;
pub const MAX_STDERR: usize = 64 << 10;
/// Most sources named in one form.
pub const MAX_SOURCES: usize = 200;
/// Most findings sent to the panel (the count is always complete).
pub const MAX_FINDINGS: usize = 500;
/// Largest `content.car` accepted for hashing (content cap plus room for block headers).
const MAX_CAR: u64 = community::MAX_INSTALL_TOTAL + (8 << 20);
/// Drafts older than this are left-overs of a closed window and are removed.
const DRAFT_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// Name of the saved setting in the app's data folder (docs/configuration/community-publish.md).
const SETTINGS_FILE: &str = "community-publish.json";

/// Top-level categories of nexus-share `manifest.rs` (docs/files/share-package-format.md there).
const TOP_CATEGORIES: [&str; 13] = [
    "models",
    "adapters",
    "quorums",
    "routing",
    "skills",
    "tools",
    "prompts",
    "runtime",
    "embodied",
    "databases",
    "workflows",
    "setups",
    "datasets",
];

/// File types nexus-share cleans (its `publish.rs` `TEXT_EXT`). Used only to TELL the person which files were not
/// cleaned; a type missing here causes an extra "read it yourself" line, never a missed one.
const CLEANED_EXT: [&str; 26] = [
    "md", "txt", "json", "jsonl", "yaml", "yml", "toml", "ini", "cfg", "conf", "csv", "tsv", "py", "sh", "bash", "ps1",
    "bat", "cmd", "js", "mjs", "cjs", "ts", "rb", "pl", "lua", "html",
];

/// Markers nexus-redact writes, with the rule shown to the person.
const MARKERS: [(&str, &str); 6] = [
    ("[REDACTED_PRIVATE_KEY]", "private key"),
    ("[REDACTED_TOKEN]", "access token"),
    ("[REDACTED_EMAIL]", "e-mail address"),
    ("[REDACTED]", "password, key or secret value"),
    ("[USER]", "user name in a home folder path"),
    ("[PRIVATE_IP]", "private network address"),
];

/// Why publishing stopped. Messages are fixed text plus, where it helps, a workspace file name (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishError {
    /// The program is not installed or not usable.
    Tool(&'static str),
    /// A form field is not allowed.
    Field(&'static str),
    /// A source file is the problem: fixed text and its workspace path.
    File(&'static str, String),
    /// Anything else, fixed text.
    Failed(&'static str),
    /// The checks of `community` refused what the program made.
    Package(CommunityError),
    Net(NetError),
}

impl PublishError {
    /// Text for the panel.
    pub fn message(&self) -> String {
        match self {
            Self::Tool(m) | Self::Field(m) | Self::Failed(m) => (*m).to_string(),
            Self::File(m, p) => format!("{m}: {p}"),
            Self::Package(e) => format!("the finished package did not pass the IDE's own check: {}", e.message()),
            Self::Net(e) => match e {
                NetError::Status(409) => "the hub refused it: you already listed a different package under this name \
                    and version (raise the version), or your key holds the most listings allowed"
                    .into(),
                NetError::Status(400) => "the hub did not accept the manifest".into(),
                NetError::Status(507) => "the hub on this gateway is full".into(),
                NetError::NotOffered => "this gateway has no community hub switched on".into(),
                e => e.message(),
            },
        }
    }
}

impl From<CommunityError> for PublishError {
    fn from(e: CommunityError) -> Self {
        Self::Package(e)
    }
}

const IO: PublishError = PublishError::Failed("could not write to the app's data folder");
/// Shown when the program is missing; the panel adds how to get it.
pub const NOT_INSTALLED: &str = "nexus-share was not found on this computer";

// ---- the program ------------------------------------------------------------------------------------------------

/// The saved setting: an absolute path to `nexus-share`, or empty to look on PATH.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishSettings {
    #[serde(default)]
    pub tool_path: String,
}

/// Reads the setting. A missing file means "look on PATH"; a damaged one is an error, not a silent fallback, so an
/// explicit choice is never replaced by whatever is on PATH.
pub fn load_settings(data: &Path) -> Result<PublishSettings, PublishError> {
    match store::read_capped(&data.join(SETTINGS_FILE), 16 << 10) {
        Err(store::StoreError::Missing) => Ok(PublishSettings::default()),
        Err(_) => Err(PublishError::Tool("the saved nexus-share setting is damaged; choose the program again")),
        Ok(b) => serde_json::from_slice(&b)
            .map_err(|_| PublishError::Tool("the saved nexus-share setting is damaged; choose the program again")),
    }
}

/// Saves the setting; `None` clears it (look on PATH again).
pub fn save_settings(data: &Path, tool: Option<&Path>) -> Result<(), PublishError> {
    let tool_path = match tool {
        None => String::new(),
        Some(p) => p.to_str().ok_or(PublishError::Tool("that path has characters the IDE cannot store"))?.to_string(),
    };
    let b = serde_json::to_vec_pretty(&PublishSettings { tool_path }).map_err(|_| IO)?;
    store::write_atomic(&data.join(SETTINGS_FILE), &b).map_err(|_| IO)
}

/// A usable program and where it came from (`setting` or `path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub path: PathBuf,
    pub origin: &'static str,
}

/// Checks one program file: absolute, a regular file after links are resolved, outside `avoid`, runnable, and not
/// writable by others.
///
/// Security: the resolved path is returned and started, so a link swapped afterwards changes nothing (CWE-59,
/// CWE-367); a program inside the open folder is refused, because a repository could bring its own (CWE-426).
pub fn check_tool(p: &Path, avoid: Option<&Path>) -> Result<PathBuf, PublishError> {
    if !p.is_absolute() {
        return Err(PublishError::Tool("nexus-share must be given by its full path"));
    }
    let real = std::fs::canonicalize(p).map_err(|_| PublishError::Tool(NOT_INSTALLED))?;
    let meta = std::fs::metadata(&real).map_err(|_| PublishError::Tool(NOT_INSTALLED))?;
    if !meta.is_file() {
        return Err(PublishError::Tool("the chosen nexus-share is not a program file"));
    }
    if avoid.is_some_and(|a| real.starts_with(a) || p.starts_with(a)) {
        return Err(PublishError::Tool("nexus-share inside the open folder is not used; install it elsewhere"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            return Err(PublishError::Tool("the chosen nexus-share is not marked as a program"));
        }
        // SECURITY: a program another account can rewrite is not run (CWE-732).
        if mode & 0o022 != 0 {
            return Err(PublishError::Tool("nexus-share can be changed by other accounts; fix its permissions first"));
        }
    }
    // SECURITY: batch files go through cmd.exe, whose quoting rules an argument vector cannot satisfy (CWE-78).
    #[cfg(windows)]
    if !real.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err(PublishError::Tool("nexus-share must be an .exe file"));
    }
    Ok(real)
}

/// Finds `nexus-share`: the saved setting when there is one (its errors are reported, never skipped), else the first
/// usable one on PATH.
pub fn find_tool(data: &Path, avoid: Option<&Path>) -> Result<Tool, PublishError> {
    let s = load_settings(data)?;
    if !s.tool_path.is_empty() {
        return check_tool(Path::new(&s.tool_path), avoid).map(|path| Tool { path, origin: "setting" });
    }
    find_on_path(std::env::var_os("PATH").unwrap_or_default(), avoid)
}

fn find_on_path(path: OsString, avoid: Option<&Path>) -> Result<Tool, PublishError> {
    let name = if cfg!(windows) { "nexus-share.exe" } else { "nexus-share" };
    let mut first_problem = None;
    for dir in std::env::split_paths(&path) {
        // SECURITY: empty and relative entries mean "the current folder" (CWE-427).
        if !dir.is_absolute() || !dir.join(name).exists() {
            continue;
        }
        match check_tool(&dir.join(name), avoid) {
            Ok(path) => return Ok(Tool { path, origin: "path" }),
            Err(e) => first_problem = first_problem.or(Some(e)),
        }
    }
    Err(first_problem.unwrap_or(PublishError::Tool(NOT_INSTALLED)))
}

/// What one run of the program gave.
#[derive(Debug)]
pub struct ToolOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Limits of one run.
#[derive(Debug, Clone, Copy)]
pub struct ToolLimits {
    pub timeout: Duration,
    pub max_stdout: usize,
    pub max_stderr: usize,
}

impl Default for ToolLimits {
    fn default() -> Self {
        Self { timeout: TOOL_TIMEOUT, max_stdout: MAX_STDOUT, max_stderr: MAX_STDERR }
    }
}

/// Runs the program with an argument vector and hard limits.
///
/// * `tool` -- a path from [`check_tool`]. * `args` -- passed as they are, no shell. * `tmp` -- private folder used
///   as working and temporary folder.
///
/// Errors: could not start, ran too long, printed too much. In the last two cases the program is ended.
///
/// Security: cleared environment (CWE-526), no standard input, own process group so everything it started ends with
/// it, bounded output and time (CWE-400).
pub fn run_tool(tool: &Path, args: &[OsString], tmp: &Path, lim: ToolLimits) -> Result<ToolOutput, PublishError> {
    let mut cmd = Command::new(tool);
    cmd.env_clear();
    // Windows programs need these to start; none of them carries a secret.
    for k in ["SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "USERPROFILE", "USERNAME", "USERDOMAIN"] {
        if let Some(v) = std::env::var_os(k).filter(|_| cfg!(windows)) {
            cmd.env(k, v);
        }
    }
    // SECURITY: `nexus-share verify` unpacks into a guessable name in the temp folder; give it a private one (CWE-377).
    cmd.env("TMPDIR", tmp).env("TEMP", tmp).env("TMP", tmp).env("LC_ALL", "C").current_dir(tmp);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: no console window flashes up.
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|_| PublishError::Tool("nexus-share could not be started"))?;
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        stop(&mut child);
        return Err(PublishError::Failed("internal error"));
    };
    let out = capped_reader(out, lim.max_stdout);
    let err = capped_reader(err, lim.max_stderr);
    let start = Instant::now();
    let (mut got_out, mut got_err) = (None, None);
    let status = loop {
        // A reader that hits its cap reports at once, so an endless printer is ended early.
        got_out = got_out.or_else(|| out.try_recv().ok());
        got_err = got_err.or_else(|| err.try_recv().ok());
        let over = |g: &Option<Vec<u8>>, max: usize| g.as_ref().is_some_and(|b| b.len() > max);
        if over(&got_out, lim.max_stdout) || over(&got_err, lim.max_stderr) {
            stop(&mut child);
            return Err(PublishError::Failed("nexus-share printed far more than expected and was stopped"));
        }
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > lim.timeout => {
                stop(&mut child);
                return Err(PublishError::Failed("nexus-share took too long and was stopped"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => {
                stop(&mut child);
                return Err(PublishError::Failed("nexus-share could not be watched and was stopped"));
            }
        }
    };
    // The pipes close with the program; the wait is bounded in case something it started still holds one.
    let wait = Duration::from_secs(3);
    let stdout = got_out.or_else(|| out.recv_timeout(wait).ok());
    let stderr = got_err.or_else(|| err.recv_timeout(wait).ok());
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        stop(&mut child);
        return Err(PublishError::Failed("nexus-share did not finish cleanly"));
    };
    if stdout.len() > lim.max_stdout || stderr.len() > lim.max_stderr {
        return Err(PublishError::Failed("nexus-share printed far more than expected and was stopped"));
    }
    Ok(ToolOutput { code: status.code(), stdout, stderr })
}

/// Reads at most `max` + 1 bytes on a thread and sends them once (more than `max` means "over the cap").
fn capped_reader(r: impl Read + Send + 'static, max: usize) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = r.take(max as u64 + 1).read_to_end(&mut b);
        let _ = tx.send(b);
    });
    rx
}

/// Ends the program and, on Unix, everything in its process group.
fn stop(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: kill(2) has no memory effects; the group was created by `process_group(0)` and its leader has not
        // been waited for yet or has only just ended.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Checks that the program really is a `nexus-share` this IDE can drive: its usage text must name the options used.
pub fn probe_tool(tool: &Path, tmp: &Path) -> Result<(), PublishError> {
    let lim = ToolLimits { timeout: Duration::from_secs(10), ..Default::default() };
    let o = run_tool(tool, &[], tmp, lim)?;
    let text = String::from_utf8_lossy(&o.stderr);
    if ["nexus-share pack", "--apply-redaction", "--keep-staged", "nexus-share verify"].iter().all(|w| text.contains(w))
    {
        Ok(())
    } else {
        Err(PublishError::Tool("that program is not a nexus-share this IDE can use (too old, or something else)"))
    }
}

/// Turns the program's `error: <code>[:detail]` line into a fixed sentence. A detail is used only when it names a
/// file this package really has, so nothing the program prints is passed on (CWE-209, CWE-532).
fn tool_refusal(stderr: &[u8], files: &[String]) -> PublishError {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().find_map(|l| l.strip_prefix("error: ")).unwrap_or("");
    let (code, detail) = line.split_once(':').unwrap_or((line, ""));
    let msg = match code {
        "file_not_allowed" => "this kind of package may not hold this file",
        "bad_path" => "nexus-share does not accept this file name",
        "not_utf8" => "a text file is not UTF-8",
        "bad_skill" => "a skill needs exactly one SKILL.md that starts with a --- block holding name: and description:",
        "bad_quorum" => "a quorum package needs exactly one valid *.nxquorum.json file",
        "no_config_file" => "this kind of package needs at least one .json file",
        "bad_json" => "a .json file is not a valid JSON object",
        "json_too_deep" => "a .json file is nested too deeply",
        "file_too_big" => "a file is too large for this kind of package",
        "empty_package" => "there is nothing to publish",
        "too_many_files" => "there are too many files",
        "too_deep" => "the folders are nested too deeply",
        "executable_refused" => "the package holds a native program, which is never shared",
        "pickle_refused" => "the package holds a file format that can run code when loaded",
        "symlink_refused" => "the package holds a link",
        "bad_name" | "bad_version" | "bad_title" | "bad_summary" | "bad_licence" | "bad_categories" | "bad_readme" => {
            "nexus-share did not accept the name, version, texts, licence or categories"
        }
        "key-folder"
        | "key-unreadable"
        | "key-malformed"
        | "key-generation"
        | "key-write-failed"
        | "key-file-not-private" => {
            "your publisher key could not be used; check that only you can read the share-keys folder"
        }
        _ => "nexus-share refused the package",
    };
    match files.iter().find(|f| f.as_str() == detail) {
        Some(f) => PublishError::File(msg, f.clone()),
        None => PublishError::Failed(msg),
    }
}

// ---- the form ---------------------------------------------------------------------------------------------------

/// What the person filled in.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishForm {
    /// One folder (`.` for the whole open folder) or 1 to 200 files, relative to the workspace root.
    pub sources: Vec<String>,
    pub kind: String,
    pub name: String,
    pub version: String,
    pub title: String,
    pub summary: String,
    pub licence: String,
    pub categories: Vec<String>,
    pub mature: bool,
    /// Also sign with ML-DSA-65 (hybrid signature).
    pub pq: bool,
}

fn slug(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn version_ok(v: &str) -> bool {
    let p: Vec<&str> = v.split('.').collect();
    p.len() == 3
        && p.iter().all(|x| {
            !x.is_empty()
                && x.len() <= 6
                && x.bytes().all(|b| b.is_ascii_digit())
                && (x.len() == 1 || !x.starts_with('0'))
        })
}

fn line_ok(s: &str, max: usize) -> bool {
    let n = s.chars().count();
    // SECURITY: no control characters (CWE-117) and no leading `-` (CWE-88; a second guard, the value is always the
    // argument after its flag).
    n >= 1 && n <= max && !s.chars().any(char::is_control) && s.trim() == s && !s.starts_with('-')
}

/// Checks every form field against the allow-lists of `nexus-share-v1` before anything runs (CWE-20, NIST SI-10).
pub fn check_form(f: &PublishForm) -> Result<(), PublishError> {
    let bad = |m| Err(PublishError::Field(m));
    if !WORKSPACE_KINDS.contains(&f.kind.as_str()) {
        return bad("choose skill, prompt, workflow, quorum, router or mcp");
    }
    if !slug(&f.name, 64) {
        return bad("name: lowercase letters, digits and single dashes, at most 64");
    }
    if !version_ok(&f.version) {
        return bad("version: three numbers such as 1.0.0");
    }
    if !line_ok(&f.title, 120) {
        return bad("title: one line, 1 to 120 characters, not starting with a dash");
    }
    if !line_ok(&f.summary, 500) {
        return bad("summary: one line, 1 to 500 characters, not starting with a dash");
    }
    if !line_ok(&f.licence, 128) || !f.licence.bytes().all(|b| b.is_ascii_alphanumeric() || b" .+-()".contains(&b)) {
        return bad("licence: an SPDX id such as MIT or Apache-2.0");
    }
    if f.categories.len() > 4
        || f.categories.iter().any(|c| {
            let (top, sub) = c.split_once('/').map_or((c.as_str(), None), |(t, s)| (t, Some(s)));
            !TOP_CATEGORIES.contains(&top) || sub.is_some_and(|s| !slug(s, 32))
        })
    {
        return bad("categories: at most 4, such as skills or skills/code-review");
    }
    // SECURITY: nexus-share cleans files, not these texts, and they are public in every listing (CWE-200).
    let mail = |t: &str| {
        t.split_whitespace().any(|w| w.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.')))
    };
    if [&f.title, &f.summary].iter().any(|t| secret_redactor::redact(t).total() > 0 || mail(t)) {
        return bad("the title or summary looks like it holds a key, a password or an e-mail address");
    }
    if f.sources.is_empty() || f.sources.len() > MAX_SOURCES {
        return bad("choose one folder, or 1 to 200 files");
    }
    Ok(())
}

// ---- collecting the source --------------------------------------------------------------------------------------

/// A file to publish: its path in the package and in the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pick {
    pack: String,
    rel: String,
}

fn ws_err(e: WsError, rel: &str) -> PublishError {
    PublishError::File(e.message(), rel.to_string())
}

/// Confirms one source: allow-listed path, no link on the way, canonical path beneath the workspace root.
///
/// Returns true for a folder. Security: CWE-22, CWE-59.
fn check_source(ws: &Workspace, rel: &str) -> Result<bool, PublishError> {
    if rel == "." {
        return Ok(true);
    }
    ws.check_rel(rel).map_err(|_| PublishError::Field("a source is not a plain path inside the open folder"))?;
    let mut p = ws.root().to_path_buf();
    for part in rel.split('/') {
        p.push(part);
        let m = std::fs::symlink_metadata(&p).map_err(|_| PublishError::File("not found", rel.to_string()))?;
        if m.file_type().is_symlink() {
            return Err(PublishError::File("links are not published", rel.to_string()));
        }
    }
    let real = std::fs::canonicalize(&p).map_err(|_| PublishError::File("not found", rel.to_string()))?;
    if !real.starts_with(ws.root()) || real == ws.root() {
        return Err(PublishError::Field("a source is not inside the open folder"));
    }
    Ok(real.is_dir())
}

/// File and folder names the package format allows, minus names that look like options.
fn seg_ok(s: &str) -> bool {
    // SECURITY: a file called `--key` would turn into an option for whoever runs a command over `*` (CWE-88).
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with(['.', '-'])
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Lists what to publish and what is left out: names that start with a dot (`.git`, `.env`) and names that usually hold
/// secrets (`id_rsa`, `server.pem`, `secrets/`; the same list as for the assistant). A file chosen by hand with such a
/// name is refused, so the person sees why (CWE-200, CWE-538).
fn collect(ws: &Workspace, sources: &[String]) -> Result<(Vec<Pick>, Vec<String>), PublishError> {
    let mut picks = Vec::new();
    let mut left_out = Vec::new();
    let kinds: Vec<bool> = sources.iter().map(|s| check_source(ws, s)).collect::<Result<_, _>>()?;
    if kinds.contains(&true) {
        if sources.len() != 1 {
            return Err(PublishError::Field("choose one folder, or files only, not a mix"));
        }
        let root = if sources[0] == "." { String::new() } else { sources[0].clone() };
        let mut stack = vec![(root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if depth >= 8 {
                return Err(PublishError::File("the folders are nested too deeply", dir));
            }
            let l = ws.list_dir(&dir).map_err(|e| ws_err(e, &dir))?;
            if l.truncated {
                return Err(PublishError::File("there are too many files", dir));
            }
            for e in l.entries {
                if e.name.starts_with('.') || denied(&e.rel) {
                    left_out.push(e.rel);
                } else if e.kind == EntryKind::Symlink {
                    return Err(PublishError::File("links are not published", e.rel));
                } else if !seg_ok(&e.name) {
                    return Err(PublishError::File(
                        "rename this first (letters, digits, dot, dash, underscore; not starting with a dash)",
                        e.rel,
                    ));
                } else if e.kind == EntryKind::Dir {
                    stack.push((e.rel, depth + 1));
                } else {
                    let pack = e.rel.strip_prefix(&root).unwrap_or(&e.rel).trim_start_matches('/').to_string();
                    picks.push(Pick { pack, rel: e.rel });
                }
                if picks.len() > community::MAX_INSTALL_FILES || left_out.len() > 10_000 {
                    return Err(PublishError::Failed("there are too many files (at most 500)"));
                }
            }
        }
    } else {
        // Package paths start below the folder all chosen files share.
        let parent = |s: &str| s.rsplit_once('/').map_or(String::new(), |(d, _)| format!("{d}/"));
        let mut base = parent(&sources[0]);
        for s in sources {
            while !s.starts_with(&base) {
                base = parent(base.trim_end_matches('/'));
            }
        }
        for s in sources {
            if denied(s) {
                return Err(PublishError::File(
                    "files with this name often hold secrets, so it is not published",
                    s.clone(),
                ));
            }
            let pack = s[base.len()..].to_string();
            if !pack.split('/').all(seg_ok) {
                return Err(PublishError::File(
                    "this file name cannot be published (hidden, starts with a dash, or has unusual characters)",
                    s.clone(),
                ));
            }
            if picks.iter().any(|p: &Pick| p.rel == *s) {
                continue;
            }
            picks.push(Pick { pack, rel: s.clone() });
        }
    }
    picks.sort_by(|a, b| a.pack.cmp(&b.pack));
    left_out.sort();
    if picks.is_empty() {
        return Err(PublishError::Failed("there is nothing to publish"));
    }
    if let Some(p) = picks.iter().find(|p| secret_redactor::redact(&p.pack).total() > 0) {
        return Err(PublishError::File("a file name looks like a key or password", p.rel.clone()));
    }
    Ok((picks, left_out))
}

/// Copies the picks into the new folder `to`. Security: reads go through `guarded.rs` and are capped, so a link swapped
/// in after the checks cannot lead outside the folder, and a second name of a hidden file (a hard link) is refused
/// (CWE-59, CWE-200, CWE-367, CWE-400).
fn copy_in(ws: &Workspace, picks: &[Pick], to: &Path) -> Result<(), PublishError> {
    let mut total = 0u64;
    let guard = ws.guarded(denied);
    for p in picks {
        let (b, _) = guard.read_bytes(&p.rel, community::MAX_INSTALL_FILE).map_err(|e| match e {
            WsError::SecondName => PublishError::File(
                "this file has a second name on disk (a hard link) and may be a hidden one; publish a copy of it",
                p.rel.clone(),
            ),
            WsError::Hidden => {
                PublishError::File("files with this name often hold secrets, so it is not published", p.rel.clone())
            }
            e => ws_err(e, &p.rel),
        })?;
        total += b.len() as u64;
        if total > community::MAX_INSTALL_TOTAL {
            return Err(PublishError::Failed("the package is larger than 50 MiB"));
        }
        let dst = to.join(p.pack.split('/').collect::<PathBuf>());
        store::ensure_dir(dst.parent().ok_or(IO)?).map_err(|_| IO)?;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&dst).map_err(|_| IO)?;
        std::io::Write::write_all(&mut f, &b).map_err(|_| IO)?;
    }
    Ok(())
}

// ---- the review -------------------------------------------------------------------------------------------------

/// One line of the redaction review. Holds no text from the file (CWE-532).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule: &'static str,
    pub path: String,
    /// 1-based line in the person's own file; `None` when only the file is known.
    pub line: Option<usize>,
    pub count: u64,
    /// `removed` (cleaned in the package), `check` (the person must look) or `blocked` (publishing stops).
    pub state: &'static str,
}

/// Counts each marker in a line, longest markers first (they do not contain each other).
fn marks(l: &str) -> [u64; 6] {
    let mut n = [0; 6];
    for (i, (m, _)) in MARKERS.iter().enumerate() {
        n[i] = l.matches(m).count() as u64;
    }
    n
}

/// Works out where `cleaned` (nexus-share's output) differs from `source`: `(line, rule, count)`.
///
/// This does not look for secrets: it only compares the two texts, line by line, and reads the markers the cleaner
/// left. A removed key block joins lines, so after a change the next equal line is looked for (bounded, CWE-400).
/// Anything it cannot place is reported for the file as a whole by the caller.
fn locate(source: &str, cleaned: &str) -> Vec<(usize, &'static str, u64)> {
    const AHEAD: usize = 500;
    let s: Vec<&str> = source.split('\n').collect();
    let c: Vec<&str> = cleaned.split('\n').collect();
    let mut out = Vec::new();
    let mut i = 0;
    // Whether cleaned line `c` can come from source line `s`: same, or same text around the markers.
    let fits = |s: &str, c: &str| {
        if s == c {
            return true;
        }
        let first = MARKERS.iter().filter_map(|(m, _)| c.find(m)).min();
        let last = MARKERS.iter().filter_map(|(m, _)| c.rfind(m).map(|p| p + m.len())).max();
        matches!((first, last), (Some(a), Some(b)) if s.starts_with(&c[..a]) && s.ends_with(&c[b..]))
    };
    for (j, cl) in c.iter().enumerate() {
        let Some(sl) = s.get(i) else { break };
        if sl == cl {
            i += 1;
            continue;
        }
        let (was, now) = (marks(sl), marks(cl));
        for (k, (_, rule)) in MARKERS.iter().enumerate() {
            if now[k] > was[k] {
                out.push((i + 1, *rule, now[k] - was[k]));
            }
        }
        // A key block becomes one marker: go on after its END line.
        if now[0] > was[0] {
            i += s[i..].iter().take(AHEAD).position(|l| l.contains("-----END ")).unwrap_or(0);
        }
        i += 1;
        if let Some(next) = c.get(j + 1) {
            if !s.get(i).is_some_and(|x| fits(x, next)) {
                if let Some(k) = (i..s.len().min(i + AHEAD)).find(|k| s[*k] == *next) {
                    i = k;
                }
            }
        }
    }
    out
}

/// Looks at one cleaned file once more with the IDE's own secret scanner (docs/features/transcript-secret-redactor.md)
/// and names what the person must read themselves.
///
/// Known key shapes `blocked`; a value beside a word such as `password` is only `check` (often a placeholder).
fn second_look(path: &str, cleaned: &[u8], out: &mut Vec<Finding>) {
    let f = |rule, line, count, state| Finding { rule, path: path.to_string(), line, count, state };
    let Ok(text) = std::str::from_utf8(cleaned) else {
        out.push(f("not a text file, so it was not searched", None, 1, "check"));
        return;
    };
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    if !CLEANED_EXT.contains(&ext.as_str()) && ext != "xml" && path != "LICENSE" && path != "NOTICE" {
        out.push(f("nexus-share does not clean this file type", None, 1, "check"));
    }
    if secret_redactor::redact(text).counts.contains_key("private-key") {
        out.push(f("private key", None, 1, "blocked"));
    }
    for (n, line) in text.split('\n').enumerate() {
        // The cleaner's own markers are not findings. They get the form the scanner leaves alone: it reads any other
        // text right after `NAME=` as a value.
        let mut l = line.to_string();
        for (m, _) in MARKERS {
            l = l.replace(m, "[REDACTED:marker]");
        }
        for (kind, count) in secret_redactor::redact(&l).counts {
            match kind {
                "private-key" => {}
                "assigned-secret" => {
                    out.push(f("value beside a word like password or token", Some(n + 1), count as u64, "check"))
                }
                k => out.push(f(k, Some(n + 1), count as u64, "blocked")),
            }
        }
    }
}

/// A finished draft as the panel shows it.
#[derive(Debug, Clone, Serialize)]
pub struct Review {
    pub id: String,
    pub manifest: VerifiedManifest,
    pub findings: Vec<Finding>,
    /// Complete number of places nexus-share cleaned.
    pub removed: u64,
    /// Hidden files and folders that were not taken.
    pub left_out: Vec<String>,
    /// A known secret shape is still there; [`confirm`] refuses.
    pub blocked: bool,
    /// nexus-share checked both halves of the hybrid signature.
    pub pq_checked: bool,
}

/// What the shell keeps between review and confirm. Never sent to the webview.
#[derive(Debug, Clone)]
pub struct Draft {
    pub id: String,
    dir: PathBuf,
    cid: String,
    car_sha256: String,
    blocked: bool,
}

/// Where things live. `data` is the app's data folder, `keys` the publisher key folder handed to `nexus-share`
/// (created by it, owner-only; the IDE never reads a key).
#[derive(Debug, Clone)]
pub struct Places {
    pub data: PathBuf,
    pub keys: PathBuf,
}

impl Places {
    /// The usual places: keys in `~/.nexus/share-keys`, the folder nexus-share's own docs use, so one person has one
    /// publisher identity on a computer.
    pub fn usual(data: PathBuf) -> Result<Places, PublishError> {
        let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let home = std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|h| h.is_absolute())
            .ok_or(PublishError::Failed("your home folder is not known, so there is no place for the publisher key"))?;
        Ok(Places { data, keys: home.join(".nexus").join("share-keys") })
    }
    fn drafts(&self) -> PathBuf {
        self.data.join("community").join("drafts")
    }
    fn published(&self) -> PathBuf {
        self.data.join("community").join("published")
    }
}

/// Removes a draft folder when a step fails.
struct Cleanup(Option<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(d) = self.0.take() {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// Removes drafts a closed window left behind.
fn sweep(drafts: &Path) {
    for e in std::fs::read_dir(drafts).into_iter().flatten().flatten().take(1000) {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if old.is_some_and(|a| a > DRAFT_MAX_AGE) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Checks that `dir` holds exactly the signed files with their signed sizes and SHA-256 (CWE-345, CWE-494).
fn check_content(m: &VerifiedManifest, dir: &Path) -> Result<(), PublishError> {
    let mut found = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|_| IO)? {
            let e = e.map_err(|_| IO)?;
            let t = e.file_type().map_err(|_| IO)?;
            if t.is_dir() {
                stack.push(e.path());
            } else {
                found += 1;
            }
            if found > m.files.len() {
                return Err(CommunityError::BadSource("a package file is not in the signed manifest").into());
            }
        }
    }
    for f in &m.files {
        let b = community::read_source(dir, &f.path, community::MAX_INSTALL_FILE)?;
        let sha = crate::workspace::version_of(&b);
        if b.len() as u64 != f.bytes || sha != f.sha256 {
            return Err(CommunityError::BadSource("a package file does not match the signed manifest").into());
        }
    }
    Ok(())
}

fn hash_car(p: &Path) -> Result<String, PublishError> {
    let missing = || PublishError::Failed("nexus-share did not write a usable package");
    let m = std::fs::symlink_metadata(p).map_err(|_| missing())?;
    if !m.is_file() || m.len() > MAX_CAR {
        return Err(missing());
    }
    let mut h = Sha256::new();
    let mut f = std::fs::File::open(p).map_err(|_| missing())?.take(MAX_CAR);
    std::io::copy(&mut f, &mut h).map_err(|_| missing())?;
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Reads and verifies the manifest of a package folder. The text is returned byte for byte: the hub needs it exactly.
fn read_manifest(pkg: &Path) -> Result<(VerifiedManifest, String), PublishError> {
    let b = store::read_capped(&pkg.join("manifest.json"), community::MAX_MANIFEST as u64)
        .map_err(|_| PublishError::Failed("the package has no readable manifest"))?;
    let text = String::from_utf8(b).map_err(|_| PublishError::Failed("the package has no readable manifest"))?;
    Ok((verify_manifest(&text, &cid_of(text.as_bytes()))?, text))
}

/// Reads `redaction-report.json` as `path -> removed` and its total, after checking the SHA-256 the manifest signs.
fn read_report(pkg: &Path, manifest: &str) -> Result<(Vec<(String, u64)>, u64), PublishError> {
    let bad = || PublishError::Failed("nexus-share wrote no usable redaction report");
    let b = store::read_capped(&pkg.join("redaction-report.json"), 1 << 20).map_err(|_| bad())?;
    let m: Value = serde_json::from_str(manifest).map_err(|_| bad())?;
    let r: Value = serde_json::from_slice(&b).map_err(|_| bad())?;
    let removed = r["removed"].as_u64().ok_or_else(bad)?;
    if m["redaction"]["report_sha256"].as_str() != Some(crate::workspace::version_of(&b).as_str())
        || m["redaction"]["removed"].as_u64() != Some(removed)
    {
        return Err(bad());
    }
    let files = r["files"].as_array().ok_or_else(bad)?;
    let list = files
        .iter()
        .map(|f| Some((f["path"].as_str()?.to_string(), f["removed"].as_u64()?)))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(bad)?;
    Ok((list, removed))
}

/// Makes a signed draft of the chosen files and the review the person must confirm. Nothing is published, and the
/// workspace is only read.
///
/// * `ws` -- the open workspace. `form` -- the person's input. `tool` -- from [`find_tool`]. `at` -- [`Places`].
///
/// Security: see the module header. The secret scan happens in `nexus-share`; the original files stay as they are, and
/// the private working copy of them is deleted before this returns.
pub fn review(ws: &Workspace, form: &PublishForm, tool: &Tool, at: &Places) -> Result<(Review, Draft), PublishError> {
    check_form(form)?;
    let (picks, left_out) = collect(ws, &form.sources)?;
    let drafts = at.drafts();
    store::ensure_dir(&at.data).map_err(|_| IO)?;
    store::ensure_dir(&drafts).map_err(|_| IO)?;
    // The output must never land inside what is being published.
    let source = match form.sources[0].as_str() {
        "." => Some(ws.root().to_path_buf()),
        s if picks[0].rel != s => Some(ws.root().join(s)),
        _ => None,
    };
    let real_drafts = std::fs::canonicalize(&drafts).map_err(|_| IO)?;
    if source.is_some_and(|s| real_drafts.starts_with(s)) {
        return Err(PublishError::Field("this folder holds the IDE's own data; choose a smaller folder"));
    }
    sweep(&drafts);
    let id = store::random_id();
    let dir = drafts.join(&id);
    let mut guard = Cleanup(Some(dir.clone()));
    let (src, pkg, tmp) = (dir.join("src"), dir.join("pkg"), dir.join("tmp"));
    for d in [&dir, &src, &tmp] {
        store::ensure_dir(d).map_err(|_| IO)?;
    }
    probe_tool(&tool.path, &tmp)?;
    copy_in(ws, &picks, &src)?;
    if let Some(p) = at.keys.parent() {
        std::fs::create_dir_all(p).map_err(|_| PublishError::Failed("the publisher key folder cannot be made"))?;
    }

    // nexus-share has no report-only mode, so the draft is packed for real and thrown away unless confirmed.
    let mut args: Vec<OsString> = vec!["pack".into(), src.clone().into()];
    for (k, v) in [
        ("--kind", &form.kind),
        ("--name", &form.name),
        ("--version", &form.version),
        ("--title", &form.title),
        ("--summary", &form.summary),
        ("--licence", &form.licence),
    ] {
        args.extend([k.into(), v.into()]);
    }
    args.extend(["--out".into(), pkg.clone().into(), "--key-dir".into(), at.keys.clone().into()]);
    for c in &form.categories {
        args.extend(["--category".into(), c.into()]);
    }
    args.extend(["--apply-redaction".into(), "--keep-staged".into()]);
    if form.mature {
        args.push("--mature".into());
    }
    if form.pq {
        args.push("--pq".into());
    }
    let names: Vec<String> = picks.iter().map(|p| p.pack.clone()).collect();
    let o = run_tool(&tool.path, &args, &tmp, ToolLimits::default())?;
    if o.code != Some(0) {
        return Err(tool_refusal(&o.stderr, &names));
    }

    // SECURITY: check the result here instead of believing the program (CWE-345, CWE-347).
    let (manifest, text) = read_manifest(&pkg)?;
    let listed: Vec<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    if (manifest.kind.as_str(), manifest.name.as_str(), manifest.version.as_str())
        != (form.kind.as_str(), form.name.as_str(), form.version.as_str())
        || manifest.title != form.title
        || manifest.summary != form.summary
        || manifest.licence != form.licence
        || manifest.hybrid != form.pq
        || manifest.mature != form.mature
        || manifest.pointer_only
        || listed.len() != names.len()
        || !names.iter().all(|n| listed.contains(&n.as_str()))
    {
        return Err(PublishError::Failed("nexus-share made a different package than asked for"));
    }
    let content = pkg.join("content");
    check_content(&manifest, &content)?;
    let car_sha256 = hash_car(&pkg.join("content.car"))?;
    let (report, removed) = read_report(&pkg, &text)?;
    let mut verify: Vec<OsString> = vec!["verify".into(), pkg.clone().into()];
    if form.pq {
        verify.push("--require-pq".into());
    }
    if run_tool(&tool.path, &verify, &tmp, ToolLimits::default())?.code != Some(0) {
        return Err(PublishError::Failed("nexus-share could not verify the package it made"));
    }

    let mut findings = Vec::new();
    for p in &picks {
        let clean = community::read_source(&content, &p.pack, community::MAX_INSTALL_FILE)?;
        let count = report.iter().find(|(f, _)| *f == p.pack).map_or(0, |(_, n)| *n);
        let mut placed = 0;
        if count > 0 {
            let orig = community::read_source(&src, &p.pack, community::MAX_INSTALL_FILE)?;
            if let (Ok(o), Ok(c)) = (std::str::from_utf8(&orig), std::str::from_utf8(&clean)) {
                for (line, rule, n) in locate(o, c) {
                    placed += n;
                    findings.push(Finding { rule, path: p.pack.clone(), line: Some(line), count: n, state: "removed" });
                }
            }
            // The program's own count is the true one; say so when not every place could be named.
            if placed < count {
                findings.push(Finding {
                    rule: "secret or personal detail (place not known)",
                    path: p.pack.clone(),
                    line: None,
                    count: count - placed,
                    state: "removed",
                });
            }
        }
        second_look(&p.pack, &clean, &mut findings);
    }
    let blocked = findings.iter().any(|f| f.state == "blocked");
    // What stops or needs reading comes first, so the cap can never hide it behind cleaned lines.
    findings.sort_by_key(|f| match f.state {
        "blocked" => 0,
        "check" => 1,
        _ => 2,
    });
    findings.truncate(MAX_FINDINGS);

    // SECURITY: the working copy still holds the secrets; it is not needed any more.
    std::fs::remove_dir_all(&src).map_err(|_| IO)?;
    std::fs::remove_dir_all(&tmp).map_err(|_| IO)?;
    guard.0 = None;
    let mut left_out = left_out;
    left_out.truncate(100);
    let draft = Draft { id: id.clone(), dir, cid: manifest.cid.clone(), car_sha256, blocked };
    Ok((Review { id, manifest, findings, removed, left_out, blocked, pq_checked: form.pq }, draft))
}

/// Throws a draft away.
pub fn discard(d: &Draft) {
    let _ = std::fs::remove_dir_all(&d.dir);
}

/// A signed package on this computer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Published {
    pub cid: String,
    pub kind: String,
    pub name: String,
    pub version: String,
    pub title: String,
    /// Full path, so the person can open it or hand it to NEXUS.
    pub folder: String,
}

fn published_view(m: VerifiedManifest, dir: &Path) -> Published {
    Published {
        cid: m.cid,
        kind: m.kind,
        name: m.name,
        version: m.version,
        title: m.title,
        folder: dir.display().to_string(),
    }
}

/// Moves a reviewed draft to its final folder, `community/published/<kind>/<name>-<version>` in the app's data folder.
///
/// Security: refused while a known secret shape is left. The manifest, every content file and the CAR are checked again,
/// so the package is exactly the one that was reviewed (CWE-367); an existing package is never replaced (CWE-73).
pub fn confirm(d: &Draft, at: &Places) -> Result<Published, PublishError> {
    if d.blocked {
        return Err(PublishError::Failed("a key or token is still in the files; remove it and review again"));
    }
    let pkg = d.dir.join("pkg");
    let changed = PublishError::Failed("the draft changed since the review; review it again");
    let (m, _) = read_manifest(&pkg)?;
    if m.cid != d.cid || hash_car(&pkg.join("content.car"))? != d.car_sha256 {
        return Err(changed);
    }
    check_content(&m, &pkg.join("content"))?;
    let parent = at.published().join(&m.kind);
    store::ensure_dir(&parent).map_err(|_| IO)?;
    let to = parent.join(format!("{}-{}", m.name, m.version));
    if std::fs::symlink_metadata(&to).is_ok() {
        return Err(PublishError::Failed("you already made a package with this name and version; raise the version"));
    }
    std::fs::rename(&pkg, &to).map_err(|_| IO)?;
    discard(d);
    Ok(published_view(m, &to))
}

/// The packages made on this computer whose manifest still verifies (at most 200).
pub fn published(at: &Places) -> Vec<Published> {
    let mut out = Vec::new();
    for kind in WORKSPACE_KINDS {
        for e in std::fs::read_dir(at.published().join(kind)).into_iter().flatten().flatten().take(200) {
            if let Ok((m, _)) = read_manifest(&e.path()) {
                out.push(published_view(m, &e.path()));
            }
        }
    }
    out.sort_by(|a, b| (&a.kind, &a.name, &a.version).cmp(&(&b.kind, &b.name, &b.version)));
    out.truncate(200);
    out
}

/// Lists one finished package on the hub of the client's gateway: `POST /v1/hub/listings {"manifest": "<text>"}`.
///
/// Outward-facing: called only from the person's own click on the listing button, never by another step. Only the signed
/// manifest is sent, byte for byte; the files stay here until the person seeds them in NEXUS.
///
/// Security: the package is found by its CID among this computer's packages and verified again (CWE-345), so the
/// webview cannot have other text sent; the answer must name the same CID.
pub fn list_on_hub(client: &Client, at: &Places, cid: &str) -> Result<(), PublishError> {
    let p = published(at).into_iter().find(|p| p.cid == cid).ok_or(PublishError::Failed("package not found"))?;
    let (m, text) = read_manifest(Path::new(&p.folder))?;
    if m.cid != cid {
        return Err(PublishError::Failed("package not found"));
    }
    let v = client.api("POST", "/v1/hub/listings", Some(&json!({ "manifest": text }))).map_err(PublishError::Net)?;
    if v.get("cid").and_then(Value::as_str) != Some(cid) {
        return Err(PublishError::Net(NetError::BadAnswer));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> PublishForm {
        PublishForm {
            sources: vec!["skill".into()],
            kind: "skill".into(),
            name: "lint-helper".into(),
            version: "1.0.0".into(),
            title: "Lint helper".into(),
            summary: "Helps lint.".into(),
            licence: "MIT".into(),
            ..Default::default()
        }
    }

    #[test]
    fn form_fields_are_allow_listed() {
        assert_eq!(check_form(&form()), Ok(()));
        let bad: [fn(&mut PublishForm); 19] = [
            |f| f.summary = "ask a.b@example.org".into(),
            |f| f.kind = "lora".into(),
            |f| f.kind = "--key".into(),
            |f| f.name = "--key".into(),
            |f| f.name = "../x".into(),
            |f| f.name = "A".into(),
            |f| f.name = "a--b".into(),
            |f| f.version = "1.0".into(),
            |f| f.version = "01.0.0".into(),
            |f| f.version = "1.0.0-rc1".into(),
            |f| f.title = "--key-dir".into(),
            |f| f.title = "a\nb".into(),
            |f| f.title = "x".repeat(121),
            |f| f.summary = String::new(),
            |f| f.licence = "MIT; rm -rf /".into(),
            |f| f.categories = vec!["evil".into()],
            |f| f.categories = vec!["skills/../x".into()],
            |f| f.sources = vec![],
            |f| f.sources = vec!["a".into(); 201],
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut f = form();
            change(&mut f);
            assert!(matches!(check_form(&f), Err(PublishError::Field(_))), "case {i}");
        }
        // Assembled at run time so no key-shaped text is in the repository.
        let mut f = form();
        f.summary = format!("use {}{}", "ghp_", "0123456789abcdefghijABCDEFghij");
        assert!(check_form(&f).is_err());
    }

    #[test]
    fn findings_are_placed_by_line_without_text() {
        let src = "one\nkey: abcd1234\n-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----\nmail a@b.org, c@d.org\n\nold [USER] line\nend";
        let clean = "one\nkey: [REDACTED]\n[REDACTED_PRIVATE_KEY]\nmail [REDACTED_EMAIL], [REDACTED_EMAIL]\n\nold [USER] line\nend";
        assert_eq!(
            locate(src, clean),
            vec![(2, "password, key or secret value", 1), (3, "private key", 1), (7, "e-mail address", 2)]
        );
        assert!(locate("same\n", "same\n").is_empty());
        // Unrelated texts never panic and never invent a place.
        assert!(locate("", "a\nb").is_empty() && locate("a\nb", "").is_empty());
    }

    #[test]
    fn second_look_blocks_known_shapes_and_ignores_markers() {
        let mut out = Vec::new();
        second_look("a.md", b"password: [REDACTED]\ntoken = [REDACTED_TOKEN]\n", &mut out);
        second_look("run.sh", b"export DB_PASSWORD=[REDACTED]\nPGPASSWORD=\"[REDACTED]\" psql\n", &mut out);
        assert!(out.is_empty(), "{out:?}");
        // SECURITY: what stands right behind a marker is still read, so a half-cleaned value is named (CWE-200).
        second_look("run.sh", b"export DB_PASSWORD=[REDACTED]hunter22x9\n", &mut out);
        assert_eq!(out.len(), 1, "{out:?}");
        out.clear();
        let t = format!("x\nuse {}{}\npassword: changeme-please\n", "glpat-", "abcdefghijklmnopqrst");
        second_look("a.md", t.as_bytes(), &mut out);
        assert_eq!(
            out.iter().map(|f| (f.line, f.state)).collect::<Vec<_>>(),
            [(Some(2), "blocked"), (Some(3), "check")]
        );
        assert!(!serde_json::to_string(&out).unwrap().contains("abcdefghij"));
        out.clear();
        second_look("logo.png", &[0xff, 0xfe], &mut out);
        second_look("notes.rst", b"plain", &mut out);
        assert!(out.len() == 2 && out.iter().all(|f| f.state == "check" && f.line.is_none()));
    }

    #[test]
    fn tool_errors_become_fixed_text() {
        let files = vec!["run.sh".to_string()];
        let e = tool_refusal(b"error: file_not_allowed:run.sh\n", &files);
        assert_eq!(e.message(), "this kind of package may not hold this file: run.sh");
        // SECURITY: a detail that is not one of our files, and unknown codes, are never echoed (CWE-532).
        for raw in [&b"error: file_not_allowed:hunter2\n"[..], b"error: hunter2\n", b"panicked at hunter2", b"\xff\xfe"]
        {
            assert!(!tool_refusal(raw, &files).message().contains("hunter2"));
        }
    }

    #[test]
    fn path_lookup_skips_relative_entries_and_reports_missing() {
        let r = find_on_path("bin:.::relative/dir".into(), None);
        assert_eq!(r, Err(PublishError::Tool(NOT_INSTALLED)));
        assert_eq!(
            check_tool(Path::new("nexus-share"), None),
            Err(PublishError::Tool("nexus-share must be given by its full path"))
        );
    }

    #[test]
    fn names_that_look_like_options_or_escape_are_refused() {
        for s in ["--key", "-x", ".env", "..", "", "a b", "a\\b", "a:b", "é"] {
            assert!(!seg_ok(s), "{s}");
        }
        assert!(seg_ok("SKILL.md") && seg_ok("a-b_c.1"));
    }
}
