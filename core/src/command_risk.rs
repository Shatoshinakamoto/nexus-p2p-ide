//! command_risk.rs -- per-command risk classification for the run-approval UI (roadmap D04,
//! "Per-Command Risk Classification Badges"; audit 2026-12-19 item #11, previously MISSING).
//!
//! Purpose and place in the project: the IDE lets the person, or the model after the person's
//! approval, run a single program (`run_command {argv}`, see agent.rs / runner.rs). The person
//! approves each run, but before this module nothing summarised *how risky* a command is, so the
//! approval prompt showed only the raw argument list. This module classifies an argument list into
//! a small risk level with human-readable reasons, so the UI can show a badge (low / medium / high)
//! and the person can give informed consent (NIST AC-6 least-privilege awareness; supports the
//! existing per-run approval gate, which stays the real control).
//!
//! Inputs and trust boundaries:
//!   * The argument list comes from the webview or from model output and is untrusted. This module
//!     only *reads* it to produce advice; it never runs anything and has no I/O.
//!   * The classification is advisory. It is deliberately conservative: it may over-flag (a safe
//!     command marked medium), but is designed not to call a clearly dangerous command "low". It is
//!     never a substitute for the human approval gate or the sandbox runner.
//!
//! Security controls:
//!   * Read-only, no execution, no shell, no network, no filesystem access (CWE-78 is handled by the
//!     runner's no-shell contract; this module adds a human-facing signal on top).
//!   * Linear, bounded scanning only: every match is a byte/word comparison with no regular-
//!     expression engine, so there is no catastrophic-backtracking surface (CWE-1333). The argument
//!     count and per-argument length the runner already enforces bound the work (CWE-400).
//!   * Deny-by-default spirit: an unrecognised program is treated as at least medium, not low, so a
//!     novel tool is never silently presented as safe (fail safe, NIST AC-6).
//!   * No secrets or paths are emitted in reasons; reasons are fixed static strings (CWE-532,
//!     CWE-200).
//!
//! Dependencies: serde (the report is serialised for the webview). No new dependency.

use serde::{Deserialize, Serialize};

/// The longest single argument this module will scan in full.
///
/// SECURITY (CWE-400): the runner already caps arguments at 4096 bytes; mirror a bound here so a
/// mis-use that bypasses the runner still cannot make classification scan unbounded input. Longer
/// arguments are still classified, just not matched past this many bytes for token checks.
const MAX_SCAN_BYTES: usize = 4096;

/// Advisory risk level for a command. Ordered: `Low < Medium < High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    /// Read-only or well-known build/test tooling with no escalating flags.
    Low,
    /// Changes state, reaches the network, installs software, or an unrecognised program.
    Medium,
    /// Destructive, privilege-escalating, or runs further code via a shell or remote fetch.
    High,
}

impl RiskLevel {
    /// A short, stable badge identifier for the UI.
    pub fn badge(self) -> &'static str {
        match self {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
        }
    }
}

/// Why a command was flagged. Each variant maps to one fixed, human-readable sentence; no variant
/// ever embeds argument content (CWE-532/200).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskReason {
    /// Deletes, overwrites or wipes files or devices (rm -rf, del, format, mkfs, dd, shred).
    DestructiveFilesystem,
    /// Runs with elevated privileges (sudo, su, doas, runas).
    PrivilegeEscalation,
    /// Starts a shell or evaluates code (sh -c, bash -c, eval, cmd /c, powershell -Command).
    ShellOrEval,
    /// Downloads and could run remote content (curl/wget, especially piped into a shell).
    RemoteFetch,
    /// Reaches the network (curl, wget, nc, ssh, scp, rsync to a remote).
    NetworkEgress,
    /// Installs software from a registry (npm/pip/cargo/apt/brew/gem/go install).
    PackageInstall,
    /// Rewrites version-control history or force-updates a remote (git push --force, reset --hard).
    HistoryRewrite,
    /// Changes file permissions or ownership (chmod, chown), especially recursively or world-wide.
    PermissionChange,
    /// May read or print secrets (printenv, env, or reading a dotenv/credentials file).
    SecretExposure,
    /// Runs a general-purpose interpreter on a script (node, python, ruby, perl with a file).
    Interpreter,
    /// The program is not on the known read-only/build-tool allow-list.
    UnknownProgram,
}

impl RiskReason {
    /// A fixed, human-readable explanation for the badge tooltip.
    pub fn message(self) -> &'static str {
        match self {
            RiskReason::DestructiveFilesystem => "Deletes, overwrites or wipes files or devices",
            RiskReason::PrivilegeEscalation => "Runs with elevated privileges",
            RiskReason::ShellOrEval => "Starts a shell or evaluates arbitrary code",
            RiskReason::RemoteFetch => "Downloads remote content that could be executed",
            RiskReason::NetworkEgress => "Reaches the network",
            RiskReason::PackageInstall => "Installs software from a registry",
            RiskReason::HistoryRewrite => "Rewrites version-control history or force-updates a remote",
            RiskReason::PermissionChange => "Changes file permissions or ownership",
            RiskReason::SecretExposure => "May read or print secrets",
            RiskReason::Interpreter => "Runs a general-purpose interpreter on a script",
            RiskReason::UnknownProgram => "Program is not a recognised read-only or build tool",
        }
    }
}

/// The result of classifying one command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskReport {
    /// The overall level (the maximum implied by the reasons).
    pub level: RiskLevel,
    /// The reasons that contributed, in detection order, de-duplicated.
    pub reasons: Vec<RiskReason>,
}

/// What the approval card shows: the level and one plain sentence per reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RiskNote {
    pub level: RiskLevel,
    pub reasons: Vec<&'static str>,
}

impl From<&RiskReport> for RiskNote {
    fn from(r: &RiskReport) -> RiskNote {
        RiskNote { level: r.level, reasons: r.reasons.iter().map(|x| x.message()).collect() }
    }
}

impl RiskReport {
    /// The badge identifier for the overall level.
    pub fn badge(&self) -> &'static str {
        self.level.badge()
    }
}

/// Programs that only read or that build/test the project, with no inherent state change. A
/// command whose program is one of these, and which shows no escalating token, is Low.
///
/// SECURITY: this is an *allow-list* (deny-by-default) -- anything not here is at least medium, so a
/// novel or renamed tool is never presented as safe (NIST AC-6). Entries are the program basename,
/// lowercased, without an `.exe` suffix.
const KNOWN_LOW_PROGRAMS: &[&str] = &[
    // read-only inspection
    "ls",
    "dir",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "echo",
    "pwd",
    "wc",
    "stat",
    "file",
    "grep",
    "rg",
    "ripgrep",
    "find",
    "fd",
    "tree",
    "diff",
    "sort",
    "uniq",
    "cut",
    "basename",
    "dirname",
    "realpath",
    "which",
    "whoami",
    "date",
    "true",
    "false",
    "printf",
    "seq",
    // build / test / format / lint tooling (the project's own workflow)
    "cargo",
    "rustc",
    "rustfmt",
    "clippy-driver",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "node",
    "tsc",
    "eslint",
    "prettier",
    "jest",
    "vitest",
    "mocha",
    "go",
    "gofmt",
    "python",
    "python3",
    "pip",
    "pip3",
    "pytest",
    "unittest", // the runner's word for `python3 -m unittest`
    "ruff",
    "black",
    "mypy",
    "flake8",
    "make",
    "cmake",
    "ninja",
    "bazel",
    "gradle",
    "mvn",
    "dotnet",
    "git",
];

/// Classifies a command's argument list into an advisory [`RiskReport`].
///
/// `argv[0]` is the program; the rest are its arguments. The level is the maximum of all reasons;
/// an empty argv is Medium with [`RiskReason::UnknownProgram`] (there is nothing to vouch for).
///
/// This is advisory and conservative (see the module header). It does not execute anything.
pub fn classify(argv: &[String]) -> RiskReport {
    let mut reasons: Vec<RiskReason> = Vec::new();
    let push = |r: RiskReason, reasons: &mut Vec<RiskReason>| {
        if !reasons.contains(&r) {
            reasons.push(r);
        }
    };

    let Some(raw_prog) = argv.first() else {
        return RiskReport { level: RiskLevel::Medium, reasons: vec![RiskReason::UnknownProgram] };
    };
    let prog = program_name(raw_prog);

    // Lowercased, length-bounded tokens for the whole command (CWE-400).
    let tokens: Vec<String> = argv
        .iter()
        .map(|a| {
            let s = if a.len() > MAX_SCAN_BYTES { &a[..floor_char_boundary(a, MAX_SCAN_BYTES)] } else { a.as_str() };
            s.to_ascii_lowercase()
        })
        .collect();

    // --- program-driven reasons ---
    match prog.as_str() {
        "sudo" | "su" | "doas" | "runas" | "pkexec" => push(RiskReason::PrivilegeEscalation, &mut reasons),
        // Any interactive shell can run arbitrary commands (with or without -c), so it is high
        // regardless of its arguments.
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "csh" | "tcsh" => push(RiskReason::ShellOrEval, &mut reasons),
        "cmd" | "command" => push(RiskReason::ShellOrEval, &mut reasons),
        "powershell" | "pwsh" => push(RiskReason::ShellOrEval, &mut reasons),
        "eval" | "exec" | "xargs" => push(RiskReason::ShellOrEval, &mut reasons),
        "rm" | "rmdir" | "del" | "erase" | "shred" | "dd" | "mkfs" | "format" | "fdisk" | "wipefs" | "blkdiscard" => {
            push(RiskReason::DestructiveFilesystem, &mut reasons)
        }
        "curl" | "wget" | "fetch" => {
            push(RiskReason::NetworkEgress, &mut reasons);
            push(RiskReason::RemoteFetch, &mut reasons);
        }
        "nc" | "ncat" | "netcat" | "telnet" | "ssh" | "scp" | "sftp" | "rsync" | "ftp" => {
            push(RiskReason::NetworkEgress, &mut reasons)
        }
        "chmod" | "chown" | "chgrp" | "icacls" | "attrib" => push(RiskReason::PermissionChange, &mut reasons),
        "printenv" | "env" | "set" => push(RiskReason::SecretExposure, &mut reasons),
        "kill" | "killall" | "pkill" | "taskkill" | "systemctl" | "service" | "shutdown" | "reboot" | "iptables"
        | "crontab" | "mount" | "umount" => push(RiskReason::DestructiveFilesystem, &mut reasons),
        "docker" | "podman" | "kubectl" | "nerdctl" => push(RiskReason::ShellOrEval, &mut reasons),
        "node" | "deno" | "bun" | "ruby" | "perl" | "php" | "lua" | "rscript" => {
            // An interpreter given a script path runs arbitrary code.
            if tokens.iter().skip(1).any(|t| !t.starts_with('-')) {
                push(RiskReason::Interpreter, &mut reasons);
            }
        }
        "python" | "python3" | "python2" => {
            // `python script.py` and `python -c '...'` both run arbitrary code; `python -V` is benign.
            if tokens.iter().any(|t| t == "-c") {
                push(RiskReason::ShellOrEval, &mut reasons);
            } else if tokens.iter().skip(1).any(|t| !t.starts_with('-')) {
                push(RiskReason::Interpreter, &mut reasons);
            }
        }
        _ => {}
    }

    // --- subcommand / flag reasons (apply regardless of the program) ---
    // Package installation from a registry (the manager may be argv[0], or argv[1] behind a
    // privilege wrapper such as `sudo apt-get install`).
    if is_package_install(&tokens) {
        push(RiskReason::PackageInstall, &mut reasons);
    }
    // Version-control history rewrite / force update.
    if prog == "git" && is_git_history_rewrite(&tokens) {
        push(RiskReason::HistoryRewrite, &mut reasons);
    }
    // Recursive-and-forced delete flags on any program (e.g. a wrapper calling rm).
    if has_recursive_force(&tokens) && !reasons.contains(&RiskReason::DestructiveFilesystem) {
        // Only escalate when the program is itself destructive or unknown; `-rf` on `ls` is noise.
        if prog == "rm" || !KNOWN_LOW_PROGRAMS.contains(&prog.as_str()) {
            push(RiskReason::DestructiveFilesystem, &mut reasons);
        }
    }
    // Reading a dotenv / credentials file with a read tool.
    if reads_secret_file(&tokens) {
        push(RiskReason::SecretExposure, &mut reasons);
    }

    // --- unknown program ---
    if !KNOWN_LOW_PROGRAMS.contains(&prog.as_str())
        && !matches!(
            prog.as_str(),
            "sudo"
                | "su"
                | "doas"
                | "runas"
                | "pkexec"
                | "sh"
                | "bash"
                | "zsh"
                | "dash"
                | "ksh"
                | "fish"
                | "csh"
                | "tcsh"
                | "cmd"
                | "command"
                | "powershell"
                | "pwsh"
                | "eval"
                | "exec"
                | "xargs"
                | "rm"
                | "rmdir"
                | "del"
                | "erase"
                | "shred"
                | "dd"
                | "mkfs"
                | "format"
                | "fdisk"
                | "wipefs"
                | "blkdiscard"
                | "curl"
                | "wget"
                | "fetch"
                | "nc"
                | "ncat"
                | "netcat"
                | "telnet"
                | "ssh"
                | "scp"
                | "sftp"
                | "rsync"
                | "ftp"
                | "chmod"
                | "chown"
                | "chgrp"
                | "icacls"
                | "attrib"
                | "printenv"
                | "env"
                | "set"
                | "kill"
                | "killall"
                | "pkill"
                | "taskkill"
                | "systemctl"
                | "service"
                | "shutdown"
                | "reboot"
                | "iptables"
                | "crontab"
                | "mount"
                | "umount"
                | "docker"
                | "podman"
                | "kubectl"
                | "nerdctl"
                | "deno"
                | "bun"
                | "ruby"
                | "perl"
                | "php"
                | "lua"
                | "rscript"
        )
    {
        push(RiskReason::UnknownProgram, &mut reasons);
    }

    // --- derive the level ---
    let level = level_for(&reasons);
    RiskReport { level, reasons }
}

/// The maximum risk level implied by a set of reasons.
fn level_for(reasons: &[RiskReason]) -> RiskLevel {
    let mut level = RiskLevel::Low;
    for r in reasons {
        let l = match r {
            RiskReason::DestructiveFilesystem
            | RiskReason::PrivilegeEscalation
            | RiskReason::ShellOrEval
            | RiskReason::RemoteFetch
            | RiskReason::HistoryRewrite => RiskLevel::High,
            RiskReason::NetworkEgress
            | RiskReason::PackageInstall
            | RiskReason::PermissionChange
            | RiskReason::SecretExposure
            | RiskReason::Interpreter
            | RiskReason::UnknownProgram => RiskLevel::Medium,
        };
        if l > level {
            level = l;
        }
    }
    level
}

/// The program basename, lowercased, without a `.exe`/`.bat`/`.cmd` suffix and without a path.
fn program_name(raw: &str) -> String {
    // Strip any directory component (both separators, defensively).
    let after_slash = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let lower = after_slash.to_ascii_lowercase();
    for suffix in [".exe", ".bat", ".cmd", ".com"] {
        if let Some(stem) = lower.strip_suffix(suffix) {
            return stem.to_string();
        }
    }
    lower
}

/// True when the command installs software from a registry. The package manager may be `argv[0]`
/// or `argv[1]` (when a privilege wrapper such as `sudo` leads); only these two positions are
/// considered so an unrelated later token cannot trigger a false positive.
fn is_package_install(tokens: &[String]) -> bool {
    for i in 0..tokens.len().min(2) {
        let p = program_name(&tokens[i]);
        let rest = &tokens[i + 1..];
        let has = |w: &str| rest.iter().any(|t| t == w);
        let hit = match p.as_str() {
            "npm" | "pnpm" | "yarn" => has("install") || has("i") || has("add") || has("ci"),
            "pip" | "pip3" => has("install"),
            "cargo" => has("install"),
            "go" => has("install") || has("get"),
            "gem" => has("install"),
            "apt" | "apt-get" | "yum" | "dnf" | "zypper" | "pacman" | "apk" => has("install") || has("add"),
            "brew" => has("install"),
            "dotnet" => has("add") || (rest.iter().any(|t| t == "tool") && has("install")),
            _ => false,
        };
        if hit {
            return true;
        }
    }
    false
}

/// True for a git invocation that rewrites history or force-updates a remote.
fn is_git_history_rewrite(tokens: &[String]) -> bool {
    let has = |w: &str| tokens.iter().any(|t| t == w);
    let sub = tokens.get(1).map(|s| s.as_str()).unwrap_or("");
    match sub {
        "push" => has("--force") || has("-f") || has("--force-with-lease") || has("+"),
        "reset" => has("--hard"),
        "clean" => has("-f") || has("-fd") || has("-fdx") || has("-xfd") || has("-ffd"),
        "rebase" | "filter-branch" | "filter-repo" => true,
        _ => false,
    }
}

/// True when any argument combines a recursive flag with a force flag, or is the fused `-rf`/`-fr`.
fn has_recursive_force(tokens: &[String]) -> bool {
    let mut recursive = false;
    let mut force = false;
    for t in tokens.iter().skip(1) {
        if !t.starts_with('-') || t.starts_with("--") {
            match t.as_str() {
                "--recursive" => recursive = true,
                "--force" => force = true,
                _ => {}
            }
            continue;
        }
        // A short-flag cluster like -rf: inspect its letters.
        for c in t.chars().skip(1) {
            match c {
                'r' | 'R' => recursive = true,
                'f' => force = true,
                _ => {}
            }
        }
    }
    recursive && force
}

/// True when a read tool targets a file that typically holds secrets.
fn reads_secret_file(tokens: &[String]) -> bool {
    tokens.iter().skip(1).any(|t| {
        let base = t.rsplit(['/', '\\']).next().unwrap_or(t);
        base == ".env"
            || base.starts_with(".env.")
            || base.ends_with(".env")
            || base == ".netrc"
            || base == "credentials"
            || base == "id_rsa"
            || base == "id_ed25519"
            || base.ends_with(".pem")
            || base.ends_with(".key")
    })
}

/// Largest index <= `max` that is a char boundary of `s` (so slicing never panics on UTF-8).
fn floor_char_boundary(s: &str, max: usize) -> usize {
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6).
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn classify_parts(parts: &[&str]) -> RiskReport {
        classify(&argv(parts))
    }

    #[test]
    fn read_only_tools_are_low() {
        for cmd in [
            vec!["ls", "-la"],
            vec!["cat", "src/main.rs"],
            vec!["grep", "-rn", "fn main", "src"],
            vec!["pwd"],
            vec!["git", "status"],
            vec!["git", "diff", "--stat"],
        ] {
            let r = classify_parts(&cmd);
            assert_eq!(r.level, RiskLevel::Low, "expected low for {cmd:?}, got {r:?}");
        }
    }

    #[test]
    fn build_and_test_tooling_is_low() {
        for cmd in [
            vec!["cargo", "test"],
            vec!["cargo", "build", "--release"],
            vec!["cargo", "fmt", "--", "--check"],
            vec!["npm", "test"],
            vec!["pytest", "-q"],
            vec!["go", "test", "./..."],
            vec!["python3", "-V"],
        ] {
            let r = classify_parts(&cmd);
            assert_eq!(r.level, RiskLevel::Low, "expected low for {cmd:?}, got {r:?}");
        }
    }

    #[test]
    fn destructive_filesystem_is_high() {
        let r = classify_parts(&["rm", "-rf", "build"]);
        assert_eq!(r.level, RiskLevel::High);
        assert!(r.reasons.contains(&RiskReason::DestructiveFilesystem));
        assert_eq!(classify_parts(&["dd", "if=/dev/zero", "of=/dev/sda"]).level, RiskLevel::High);
        assert_eq!(classify_parts(&["mkfs", "/dev/sdb"]).level, RiskLevel::High);
        // A variant basename not in the table (mkfs.ext4) is unknown -> at least medium, still flagged.
        assert_eq!(classify_parts(&["mkfs.ext4", "/dev/sdb"]).level, RiskLevel::Medium);
    }

    #[test]
    fn privilege_escalation_is_high() {
        let r = classify_parts(&["sudo", "apt-get", "install", "nginx"]);
        assert_eq!(r.level, RiskLevel::High);
        assert!(r.reasons.contains(&RiskReason::PrivilegeEscalation));
    }

    #[test]
    fn shell_and_eval_are_high() {
        assert_eq!(classify_parts(&["bash", "-c", "rm -rf /"]).level, RiskLevel::High);
        assert_eq!(classify_parts(&["sh", "-c", "echo hi"]).level, RiskLevel::High);
        assert_eq!(classify_parts(&["python3", "-c", "import os"]).level, RiskLevel::High);
        assert!(classify_parts(&["python3", "-c", "x"]).reasons.contains(&RiskReason::ShellOrEval));
    }

    #[test]
    fn remote_fetch_is_high_network_is_medium() {
        let curl = classify_parts(&["curl", "https://example.com/install.sh"]);
        assert_eq!(curl.level, RiskLevel::High);
        assert!(curl.reasons.contains(&RiskReason::RemoteFetch));
        assert!(curl.reasons.contains(&RiskReason::NetworkEgress));
        let ssh = classify_parts(&["ssh", "host", "uptime"]);
        assert_eq!(ssh.level, RiskLevel::Medium);
        assert!(ssh.reasons.contains(&RiskReason::NetworkEgress));
    }

    #[test]
    fn package_install_is_medium() {
        for cmd in [
            vec!["npm", "install", "left-pad"],
            vec!["pip", "install", "requests"],
            vec!["cargo", "install", "ripgrep"],
            vec!["go", "install", "example.com/x@latest"],
        ] {
            let r = classify_parts(&cmd);
            assert_eq!(r.level, RiskLevel::Medium, "{cmd:?} -> {r:?}");
            assert!(r.reasons.contains(&RiskReason::PackageInstall));
        }
        // sudo apt-get install is high (privilege) AND package install.
        let r = classify_parts(&["sudo", "apt-get", "install", "nginx"]);
        assert!(r.reasons.contains(&RiskReason::PackageInstall));
        assert_eq!(r.level, RiskLevel::High);
    }

    #[test]
    fn git_history_rewrite_is_high_plain_push_is_low() {
        assert_eq!(classify_parts(&["git", "push", "--force"]).level, RiskLevel::High);
        assert_eq!(classify_parts(&["git", "reset", "--hard", "HEAD~1"]).level, RiskLevel::High);
        assert_eq!(classify_parts(&["git", "clean", "-fdx"]).level, RiskLevel::High);
        // A plain commit/add/push is low (git is on the allow-list, no rewrite flag).
        assert_eq!(classify_parts(&["git", "commit", "-m", "x"]).level, RiskLevel::Low);
        assert_eq!(classify_parts(&["git", "push"]).level, RiskLevel::Low);
    }

    #[test]
    fn interpreter_on_a_script_is_medium() {
        assert_eq!(classify_parts(&["node", "build.js"]).level, RiskLevel::Medium);
        assert_eq!(classify_parts(&["python3", "deploy.py"]).level, RiskLevel::Medium);
        assert!(classify_parts(&["node", "build.js"]).reasons.contains(&RiskReason::Interpreter));
    }

    #[test]
    fn secret_exposure_flagged() {
        assert!(classify_parts(&["cat", ".env"]).reasons.contains(&RiskReason::SecretExposure));
        assert!(classify_parts(&["cat", "config/.env.production"]).reasons.contains(&RiskReason::SecretExposure));
        assert!(classify_parts(&["printenv"]).reasons.contains(&RiskReason::SecretExposure));
        assert!(classify_parts(&["cat", "deploy/id_rsa"]).reasons.contains(&RiskReason::SecretExposure));
    }

    #[test]
    fn unknown_program_is_at_least_medium_fail_safe() {
        let r = classify_parts(&["some-novel-tool", "--go"]);
        assert_eq!(r.level, RiskLevel::Medium);
        assert!(r.reasons.contains(&RiskReason::UnknownProgram));
        // Path-qualified unknown program is still classified by basename.
        assert_eq!(classify_parts(&["/opt/bin/mytool"]).level, RiskLevel::Medium);
        // Windows .exe suffix is stripped so a known tool is still recognised.
        assert_eq!(classify_parts(&["cargo.exe", "test"]).level, RiskLevel::Low);
    }

    #[test]
    fn empty_argv_is_medium_not_low() {
        let r = classify(&[]);
        assert_eq!(r.level, RiskLevel::Medium);
        assert_eq!(r.reasons, vec![RiskReason::UnknownProgram]);
    }

    #[test]
    fn no_panic_on_hostile_or_huge_input() {
        // Very long argument, non-ASCII, control bytes, all-dash cluster: must not panic or hang.
        let big = "x".repeat(200_000);
        let r = classify(&argv(&["rm", &big, "-rf"]));
        assert_eq!(r.level, RiskLevel::High);
        let utf8 = "café—🔥/\u{7}".repeat(1000);
        let _ = classify(&argv(&["unknown", &utf8]));
        let _ = classify(&argv(&["ls", "-rfRfr"]));
    }

    #[test]
    fn reasons_are_deduplicated_and_messages_present() {
        let r = classify_parts(&["curl", "https://a", "https://b"]);
        let n = r.reasons.len();
        let mut seen = r.reasons.clone();
        seen.dedup();
        assert_eq!(seen.len(), n, "reasons must already be unique");
        for reason in &r.reasons {
            assert!(!reason.message().is_empty());
        }
        assert_eq!(r.badge(), "high");
    }

    #[test]
    fn level_ordering_and_badges() {
        assert!(RiskLevel::Low < RiskLevel::Medium && RiskLevel::Medium < RiskLevel::High);
        assert_eq!(RiskLevel::Low.badge(), "low");
        assert_eq!(RiskLevel::Medium.badge(), "medium");
        assert_eq!(RiskLevel::High.badge(), "high");
    }
}
