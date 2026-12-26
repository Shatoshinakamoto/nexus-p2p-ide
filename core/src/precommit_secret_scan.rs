//! precommit_secret_scan.rs -- a pre-commit secret & key redaction check for the Source Control view.
//!
//! Purpose: roadmap D02 "Pre-Commit Secret & Key Redaction Check" (audit 2026-12-19, item #6, previously MISSING).
//! The IDE could commit a secret straight into git history: `supply_chain_gate` has a lone `-----BEGIN PRIVATE KEY-----`
//! substring rule but it was written for the *agent-edit* pre-accept path, not the Source Control commit button, so a
//! person (or an agent checkpoint) could stage and commit an API key, token or private key with nothing to stop it.
//! This module scans exactly what is about to be committed -- the staged diff -- for secrets and refuses the commit
//! fail-closed unless the person explicitly overrides after seeing the findings.
//!
//! Inputs and trust boundaries:
//!   * The input is the staged unified diff from `scm::Repo::staged_diff` (git output, already bounded and produced
//!     with hooks off and a cleared environment). It is untrusted *content* -- it is whatever the person or an agent
//!     staged -- and is parsed defensively here.
//!   * Detection reuses `secret_redactor` (the merged transcript redactor), so there is ONE place that knows what a
//!     secret looks like (DRY, and no second detector to drift). Findings report the secret's *kind* and a *redacted*
//!     preview only -- the raw secret is never copied out of the diff into a finding (CWE-532, CWE-200).
//!
//! Security controls:
//!   * Fail closed: `guarded_commit` commits only when the scan finds nothing, or when the caller passes an explicit
//!     `SecretPolicy::AllowWithOverride` that records the person's informed decision; a scan error never silently
//!     allows the commit (CWE-693 / safe default). The underlying `Repo::commit` still runs with hooks off.
//!   * No regex, no backtracking: scanning is a single left-to-right pass over the diff reusing `secret_redactor`'s
//!     linear detectors (ReDoS-free, CWE-1333).
//!   * Bounded: at most `MAX_FINDINGS` are reported and at most `MAX_ADDED_LINES` added lines are scanned, so a huge
//!     diff cannot exhaust memory or time (CWE-400); the diff itself is already capped by `run`'s MAX_OUTPUT.
//!   * No secret in a finding: only the kind(s) and the redactor's masked preview are kept; the path comes from the
//!     diff's `+++ b/...` header, not from the file system.
//!
//! Dependencies: std, the crate's own `secret_redactor` (detection) and `scm` (staged diff + commit). No new crate.
//!
//! Limitations (see docs/features/precommit-secret-scan.md): it scans ADDED lines of the staged diff only -- it does
//! not scan a secret already in history, a binary blob (shown by git as "Binary files differ"), or a secret split
//! across lines. It recognises the shapes `secret_redactor` knows (PEM keys; GitHub/GitLab/Slack/Google/AWS/OpenAI
//! tokens; JWTs; Bearer; sensitive `key=value`); a bespoke secret format will pass. It is a safety net, not a
//! guarantee; pair it with server-side secret scanning and `gitleaks` in CI.

use crate::scm::{Repo, ScmError};
use crate::secret_redactor;

/// Most findings reported from one scan (CWE-400).
pub const MAX_FINDINGS: usize = 500;
/// Most added lines scanned from one staged diff (CWE-400); a larger diff is scanned up to here and marked truncated.
pub const MAX_ADDED_LINES: usize = 200_000;
/// Longest added line scanned in full; a longer line is still scanned (the redactor caps its own spans) but this
/// bounds the preview we keep.
pub const MAX_PREVIEW_BYTES: usize = 200;

/// One secret found in the staged diff.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SecretFinding {
    /// The file the added line belongs to (from the diff's `+++ b/<path>` header), or "(unknown)" before any header.
    pub path: String,
    /// The new-file line number of the added line (from the hunk header), 1-based; 0 if it could not be determined.
    pub line: u32,
    /// The kind(s) of secret the redactor matched on this line (e.g. "github-token", "pem-private-key").
    pub kinds: Vec<String>,
    /// The line with its secret(s) masked by `secret_redactor`, clamped to MAX_PREVIEW_BYTES -- never the raw secret.
    pub redacted_preview: String,
}

/// The result of scanning a staged diff.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanReport {
    pub findings: Vec<SecretFinding>,
    /// True when scanning stopped at a cap (more added lines or more findings than the limit).
    pub truncated: bool,
}

impl ScanReport {
    /// Whether any secret was found.
    pub fn has_secrets(&self) -> bool {
        !self.findings.is_empty()
    }

    /// A one-line, path-free summary count by kind, for a log line (never contains a secret).
    pub fn total(&self) -> usize {
        self.findings.len()
    }
}

/// What to do when the staged diff contains a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPolicy {
    /// Default: refuse the commit if any secret is found (`ScmError::SecretsStaged`).
    Block,
    /// The person saw the findings and chose to commit anyway (e.g. a deliberate test fixture). Records their intent.
    AllowWithOverride,
}

/// Scans a staged unified diff (as from `git diff --cached -U0`) for secrets on its added lines.
///
/// This is pure and filesystem-free, so it is unit-tested directly. It tracks the current file from `+++ b/<path>`
/// headers and the current new-file line number from `@@ ... +start[,count] @@` hunk headers, then reuses
/// `secret_redactor::redact` on each added (`+`, not `+++`) line; a line whose redaction count is non-zero becomes a
/// finding carrying the kind(s) and the masked line.
///
/// Security: single linear pass, no regex (CWE-1333); bounded by MAX_ADDED_LINES and MAX_FINDINGS (CWE-400); the raw
/// secret is never stored -- only the redactor's masked `text` is kept (CWE-532, CWE-200).
pub fn scan_diff(diff: &str) -> ScanReport {
    let mut report = ScanReport::default();
    let mut path = String::from("(unknown)");
    let mut new_line: u32 = 0;
    let mut added_seen = 0usize;
    // Added lines of the current file, as (line_number, content), flushed when the file changes or the diff ends.
    let mut group: Vec<(u32, String)> = Vec::new();
    // Lines of the current hunk that are still to come, old and new side. SECURITY: inside a hunk a line is content
    // whatever it looks like, so an added line that starts with `++ ` cannot pass for a file header and hide what
    // follows (CWE-20, CWE-693).
    let (mut old_left, mut new_left) = (0u32, 0u32);

    for raw in diff.lines() {
        if old_left > 0 || new_left > 0 {
            match raw.as_bytes().first() {
                Some(b'+') => {
                    if added_seen >= MAX_ADDED_LINES {
                        report.truncated = true;
                        break;
                    }
                    added_seen += 1;
                    group.push((new_line, raw[1..].to_string()));
                    new_line = new_line.saturating_add(1);
                    new_left = new_left.saturating_sub(1);
                    continue;
                }
                Some(b'-') => {
                    old_left = old_left.saturating_sub(1);
                    continue;
                }
                Some(b'\\') => continue, // "\ No newline at end of file"
                Some(b' ') | None => {
                    new_line = new_line.saturating_add(1);
                    old_left = old_left.saturating_sub(1);
                    new_left = new_left.saturating_sub(1);
                    continue;
                }
                // Not a hunk line: the counts were wrong. Read it as a header below.
                Some(_) => (old_left, new_left) = (0, 0),
            }
        }
        if let Some(rest) = raw.strip_prefix("+++ ") {
            // New-file header: a file boundary. Scan the previous file's added lines, then switch path.
            flush_group(&path, &mut group, &mut report);
            path = parse_diff_path(rest);
            continue;
        }
        if raw.starts_with("--- ") {
            continue; // old-file header; ignore
        }
        if let Some(h) = raw.strip_prefix("@@") {
            // Hunk header: `@@ -a,b +c,d @@ ...`; take the `+c` as the next added line's number.
            if let Some((n, old, new)) = parse_hunk(h) {
                (new_line, old_left, new_left) = (n, old, new);
            }
            continue;
        }
        // Within a hunk, with -U0 there are essentially only added (`+`) and removed (`-`) lines.
        if let Some(added) = strip_added(raw) {
            if added_seen >= MAX_ADDED_LINES {
                report.truncated = true;
                break;
            }
            added_seen += 1;
            group.push((new_line, added.to_string()));
            new_line = new_line.saturating_add(1);
        }
        // A removed line (`-`, not `---`) does not advance the new-file line number and is not committed; skip it.
        // Any other line (context, "\ No newline at end of file", "Binary files ... differ") is ignored.
    }
    flush_group(&path, &mut group, &mut report);
    report
}

/// Scans one file's accumulated added lines for secrets and appends findings. Clears `group`.
///
/// Two passes, both reusing `secret_redactor` (the single source of what a secret looks like):
///   1. Per line, for precise line numbers on single-line secrets (tokens, JWTs, Bearer, `key=value`).
///   2. Over the file's whole added block, to catch a secret that SPANS lines (a PEM private-key block) which no
///      single line would reveal. Any kind the block shows beyond what the per-line pass already counted is reported
///      once, attributed to the line of the `-----BEGIN ` marker (or the first added line).
fn flush_group(path: &str, group: &mut Vec<(u32, String)>, report: &mut ScanReport) {
    if group.is_empty() {
        return;
    }
    use std::collections::BTreeMap;
    let mut per_line_counts: BTreeMap<String, usize> = BTreeMap::new();

    // Pass 1: precise single-line findings.
    for (lno, content) in group.iter() {
        if report.findings.len() >= MAX_FINDINGS {
            report.truncated = true;
            group.clear();
            return;
        }
        let red = secret_redactor::redact(content);
        if red.total() > 0 {
            for (k, c) in &red.counts {
                *per_line_counts.entry((*k).to_string()).or_insert(0) += c;
            }
            let kinds: Vec<String> = red.counts.keys().map(|k| (*k).to_string()).collect();
            report.findings.push(SecretFinding {
                path: path.to_string(),
                line: *lno,
                kinds,
                redacted_preview: clamp(&red.text, MAX_PREVIEW_BYTES),
            });
        }
    }

    // Pass 2: whole added block, to catch a multi-line secret (e.g. a PEM key) the per-line pass cannot see.
    let blob: String = group.iter().map(|(_, c)| c.as_str()).collect::<Vec<_>>().join("\n");
    let blob_red = secret_redactor::redact(&blob);
    if blob_red.total() > per_line_counts.values().sum::<usize>() {
        // The line to attribute a multi-line secret to: the `-----BEGIN ` marker if present, else the first added line.
        let begin_line = group.iter().find(|(_, c)| c.contains("-----BEGIN ")).map(|(l, _)| *l).unwrap_or(group[0].0);
        for (kind, blob_c) in &blob_red.counts {
            let seen = per_line_counts.get(*kind).copied().unwrap_or(0);
            if *blob_c > seen {
                if report.findings.len() >= MAX_FINDINGS {
                    report.truncated = true;
                    break;
                }
                report.findings.push(SecretFinding {
                    path: path.to_string(),
                    line: begin_line,
                    kinds: vec![(*kind).to_string()],
                    redacted_preview: format!("[REDACTED:{kind}] (spans multiple added lines)"),
                });
            }
        }
    }
    group.clear();
}

/// Scans the repo's staged diff and commits only if the policy allows.
///
/// * `repo` -- an open `scm::Repo`.
/// * `message` -- the commit message (validated by `Repo::commit`).
/// * `policy` -- `Block` (default, refuse on any secret) or `AllowWithOverride` (the person chose to proceed).
///
/// Returns `Ok((short_commit_id, report))` on success -- the report is returned even on success so the caller can log
/// what was overridden. Returns `Err(ScmError::SecretsStaged)` when `Block` and a secret is present; the scan report
/// is available via a prior `scan_repo` call for the UI to show.
///
/// Security: fail-closed -- a scan error (e.g. git failure) propagates and the commit does not happen; only an empty and
/// complete report, or an explicit `AllowWithOverride`, proceeds to `Repo::commit` (CWE-693).
pub fn guarded_commit(repo: &Repo, message: &str, policy: SecretPolicy) -> Result<(String, ScanReport), ScmError> {
    let report = scan_repo(repo)?;
    if (report.has_secrets() || report.truncated) && policy == SecretPolicy::Block {
        return Err(ScmError::SecretsStaged);
    }
    let id = repo.commit(message)?;
    Ok((id, report))
}

/// Scans the repo's current staged diff without committing (for the UI to show findings before the person decides).
///
/// A staged change that is too large to read gives an empty report marked `truncated`: the person is told that it was not
/// looked through, and may still commit it.
pub fn scan_repo(repo: &Repo) -> Result<ScanReport, ScmError> {
    match repo.staged_diff() {
        Ok(diff) => Ok(scan_diff(&diff)),
        Err(ScmError::TooLarge) => Ok(ScanReport { findings: vec![], truncated: true }),
        Err(e) => Err(e),
    }
}

/// Extracts the path from a `+++ ` header value: strips a leading `b/` (or `a/`), handles `/dev/null`.
fn parse_diff_path(rest: &str) -> String {
    // git may append a tab and timestamp; take up to the first tab.
    let p = rest.split('\t').next().unwrap_or(rest).trim();
    if p == "/dev/null" {
        return "(deleted)".to_string();
    }
    let p = p.strip_prefix("b/").or_else(|| p.strip_prefix("a/")).unwrap_or(p);
    if p.is_empty() {
        "(unknown)".to_string()
    } else {
        p.to_string()
    }
}

/// Parses a hunk header body `" -a,b +c,d @@ ..."` -> `(c, b, d)`; a count that is not written is 1.
fn parse_hunk(h: &str) -> Option<(u32, u32, u32)> {
    let side = |sign: char| {
        let t = h.split_whitespace().find_map(|t| t.strip_prefix(sign))?;
        let (start, count) = t.split_once(',').unwrap_or((t, "1"));
        Some((start.parse::<u32>().ok()?, count.parse::<u32>().ok()?))
    };
    let ((_, old), (start, new)) = (side('-')?, side('+')?);
    Some((start, old, new))
}

/// Returns the content of an added diff line (`+content`), or `None` if the line is not an added content line.
fn strip_added(raw: &str) -> Option<&str> {
    if raw.starts_with("+++") {
        return None; // header, not content
    }
    raw.strip_prefix('+')
}

/// Clamps a string to at most `max` bytes without splitting a UTF-8 char.
fn clamp(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    //! Security unit tests with malicious and edge inputs (CLAUDE.md section 6 step 6). Secret-shaped fixtures are
    //! ASSEMBLED AT RUNTIME from a prefix + synthetic body so no secret-shaped literal is committed to this repo
    //! (GitHub push protection + the supply-chain gitleaks job both reject a contiguous token literal).
    use super::*;

    /// Builds a secret-shaped string from a prefix and a synthetic body, so the literal never appears in source.
    fn cat(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }

    #[test]
    fn clean_diff_has_no_findings() {
        let diff = "\
diff --git a/src/main.rs b/src/main.rs
--- a/src/main.rs
+++ b/src/main.rs
@@ -0,0 +1,2 @@
+fn main() {
+    println!(\"hello\");
";
        let r = scan_diff(diff);
        assert!(!r.has_secrets());
        assert!(!r.truncated);
    }

    #[test]
    fn detects_a_token_on_an_added_line_with_path_and_line() {
        // Assemble a GitHub-PAT-shaped token at runtime (prefix + 36 body chars).
        let tok = cat("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let diff = format!(
            "\
+++ b/config/app.env
@@ -0,0 +1,1 @@
+API_TOKEN={tok}
"
        );
        let r = scan_diff(&diff);
        assert!(r.has_secrets());
        assert_eq!(r.findings.len(), 1);
        let f = &r.findings[0];
        assert_eq!(f.path, "config/app.env");
        assert_eq!(f.line, 1);
        // The raw token must NOT appear in the finding; the masked preview must.
        assert!(!f.redacted_preview.contains(&tok));
        assert!(f.redacted_preview.contains("[REDACTED"));
    }

    #[test]
    fn removed_lines_and_context_are_not_flagged() {
        // A secret being REMOVED (a `-` line) is not being committed into the new content, so it is not flagged.
        let tok = cat("ghp_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");
        let diff = format!(
            "\
+++ b/notes.txt
@@ -1,1 +1,1 @@
-OLD_TOKEN={tok}
+OLD_TOKEN=removed
"
        );
        let r = scan_diff(&diff);
        assert!(!r.has_secrets());
    }

    /// An added line whose text starts with `++ ` looks like a file header; it must not hide itself or its neighbours.
    #[test]
    fn an_added_line_cannot_pass_for_a_file_header() {
        let tok = cat("ghp_", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8");
        let diff = format!("--- a/x\n+++ b/x\n@@ -1,0 +5,2 @@\n+++ b/other TOKEN={tok}\n+plain\n");
        let r = scan_diff(&diff);
        assert_eq!((r.findings.len(), r.findings[0].path.as_str(), r.findings[0].line), (1, "x", 5));
        // With context lines (an agent's patch) the line numbers still fit.
        let r = scan_diff(&format!("+++ b/y\n@@ -1,2 +1,3 @@\n a\n+TOKEN={tok}\n b\n"));
        assert_eq!(r.findings[0].line, 2);
    }

    #[test]
    fn line_numbers_track_across_hunks() {
        let tok = cat("ghp_", "M0n1O2p3Q4r5S6t7U8v9W0x1Y2z3A4b5C6d7");
        let diff = format!(
            "\
+++ b/a.txt
@@ -0,0 +10,2 @@
+clean line
+KEY={tok}
"
        );
        let r = scan_diff(&diff);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].line, 11); // second added line, starting at +10
    }

    #[test]
    fn multi_line_pem_private_key_block_is_detected() {
        // A real private-key commit adds the whole block across several lines; no single line reveals it, so this
        // exercises the pass-2 (whole-added-block) detection. Markers assembled at runtime (no PEM literal committed).
        let begin = cat("-----BEGIN ", "RSA PRIVATE KEY-----");
        let end = cat("-----END ", "RSA PRIVATE KEY-----");
        let body = "MIIEowIBAAKCAQEA1234567890abcdefGHIJKLmnop+/QRSTUVWXYZ0123456789ab";
        let diff = format!(
            "\
+++ b/secrets/id_rsa
@@ -0,0 +1,3 @@
+{begin}
+{body}
+{end}
"
        );
        let r = scan_diff(&diff);
        assert!(r.has_secrets(), "expected the multi-line PEM block to be flagged");
        let f = r.findings.iter().find(|f| f.kinds.iter().any(|k| k.contains("private"))).expect("private-key kind");
        assert_eq!(f.path, "secrets/id_rsa");
        assert_eq!(f.line, 1); // attributed to the BEGIN marker line
        assert!(!f.redacted_preview.contains(body)); // the key body is never copied into a finding
    }

    #[test]
    fn findings_are_capped() {
        let tok = cat("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let mut diff = String::from("+++ b/many.env\n@@ -0,0 +1,100000 @@\n");
        for _ in 0..(MAX_FINDINGS + 50) {
            diff.push_str(&format!("+K={tok}\n"));
        }
        let r = scan_diff(&diff);
        assert!(r.truncated);
        assert_eq!(r.findings.len(), MAX_FINDINGS);
    }

    #[test]
    fn deleted_file_header_does_not_panic() {
        let diff = "\
+++ /dev/null
@@ -1,1 +0,0 @@
-gone
";
        let r = scan_diff(diff);
        assert!(!r.has_secrets());
    }

    // ---- end-to-end against the real git (skipped if git is not installed), mirroring scm.rs's e2e test.

    use crate::scm::{find_git, Repo};
    use crate::workspace::Workspace;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn temp(tag: &str) -> TempDir {
        let n = TMP.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("p2pide-precommit-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(std::fs::canonicalize(&p).unwrap())
    }

    #[test]
    fn guarded_commit_blocks_a_staged_secret_then_allows_override() {
        let t = temp("guard");
        let d = &t.0;
        let Some(git) = find_git(d) else { return }; // no git in this environment -> skip
        let g = |args: &[&str]| {
            Command::new(&git).arg("-C").arg(d).args(args).output().unwrap();
        };
        g(&["init", "-q"]);
        g(&["config", "user.name", "Test"]);
        g(&["config", "user.email", "test@example.invalid"]);

        // Stage a file that contains a runtime-assembled token (no secret literal in this source).
        let tok = cat("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        std::fs::write(d.join("app.env"), format!("API_TOKEN={tok}\n")).unwrap();
        let ws = Workspace::open(d).unwrap();
        let repo = Repo::open(&ws).unwrap();
        repo.stage(&ws, Some("app.env")).unwrap();

        // Block policy: the commit is refused fail-closed, and the scan pinpoints the secret.
        assert_eq!(guarded_commit(&repo, "add config", SecretPolicy::Block).map(|_| ()), Err(ScmError::SecretsStaged));
        let report = scan_repo(&repo).unwrap();
        assert!(report.has_secrets());
        assert_eq!(report.findings[0].path, "app.env");

        // Override: the person saw the finding and chose to proceed -> the commit goes through.
        let (id, overridden) = guarded_commit(&repo, "add config", SecretPolicy::AllowWithOverride).unwrap();
        assert!(!id.is_empty());
        assert!(overridden.has_secrets()); // the report is still returned so the override can be logged
    }

    /// Regression (2026-12-26): a staged change over the output limit could not be committed at all.
    #[test]
    fn a_change_too_large_to_look_through_needs_the_persons_yes() {
        let t = temp("large");
        let d = &t.0;
        let Some(git) = find_git(d) else { return };
        for args in [&["init", "-q"][..], &["config", "user.name", "T"], &["config", "user.email", "t@example.invalid"]]
        {
            Command::new(&git).arg("-C").arg(d).args(args).output().unwrap();
        }
        std::fs::write(d.join("big.txt"), "one more line of text\n".repeat(420_000)).unwrap(); // over 8 MiB
        let ws = Workspace::open(d).unwrap();
        let repo = Repo::open(&ws).unwrap();
        repo.stage(&ws, Some("big.txt")).unwrap();
        let r = scan_repo(&repo).unwrap();
        assert!(r.truncated && !r.has_secrets());
        assert!(guarded_commit(&repo, "add", SecretPolicy::Block).is_err(), "not without the yes");
        let (id, r) = guarded_commit(&repo, "add", SecretPolicy::AllowWithOverride).unwrap();
        assert!(!id.is_empty() && r.truncated);
    }

    #[test]
    fn guarded_commit_allows_a_clean_staged_change() {
        let t = temp("clean");
        let d = &t.0;
        let Some(git) = find_git(d) else { return };
        let g = |args: &[&str]| {
            Command::new(&git).arg("-C").arg(d).args(args).output().unwrap();
        };
        g(&["init", "-q"]);
        g(&["config", "user.name", "Test"]);
        g(&["config", "user.email", "test@example.invalid"]);

        std::fs::write(d.join("readme.md"), "# hello\nno secrets here\n").unwrap();
        let ws = Workspace::open(d).unwrap();
        let repo = Repo::open(&ws).unwrap();
        repo.stage(&ws, Some("readme.md")).unwrap();

        let (id, report) = guarded_commit(&repo, "add readme", SecretPolicy::Block).unwrap();
        assert!(!id.is_empty());
        assert!(!report.has_secrets());
    }
}
