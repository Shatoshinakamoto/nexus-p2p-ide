//! File: core/src/edit_hunks.rs
//! Purpose: `D03` Per-Hunk Partial Edit Acceptance and `D03` Undo-After-Accept Instant Snapshot Restore
//! for the NEXUS P2P IDE agent-review flow. The audit (2026-12-19) found that accepting an agent's
//! proposed change was whole-file only (`core/src/agent.rs`) and that an accepted write could not be
//! rolled back. This module adds both, as pure, workspace-confined operations: split a proposed change
//! into line hunks (`compute_hunks`); apply only the hunks the developer selected (`apply_selected`);
//! capture the pre-write content so an accepted change can be undone (`SnapshotStore`).
//!
//! Inputs / outputs & trust boundaries: `before`/`after` are editor + UNTRUSTED agent text; the selected
//! hunk ids come from the UI. Writes go only through `Workspace::write_text`, which confines the path
//! beneath the workspace root (CWE-22/CWE-59) and enforces the optimistic-concurrency version check
//! (CWE-367 TOCTOU). This module performs no path handling of its own and executes nothing.
//!
//! Security controls: CWE-367 (version-checked writes and undo so a concurrent edit is never clobbered),
//! CWE-400 (bounded diff size and a bounded snapshot byte budget - no unbounded memory of file contents),
//! CWE-707/data-integrity (lossless line handling: terminators are preserved so applying every hunk
//! reproduces `after` byte-for-byte, and applying none reproduces `before`). NIST SI-10 (information input
//! validation), SC-5 (resource exhaustion), CM-3/CM-5 (reviewed, reversible change). All matching is
//! linear / bounded-DP - no backtracking regex (CWE-1333).
//!
//! Dependencies: `serde` (already in the workspace) to expose hunks to the webview; `crate::workspace`
//! for the confined, version-checked write path. No new third-party crate.

use crate::workspace::{Workspace, WsError};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Upper bound on the number of lines on either side that the line-level LCS diff will align. Beyond
/// this (after trimming the common prefix/suffix), the whole differing middle is emitted as a single
/// hunk instead of running an O(n·m) alignment. SECURITY: bounds diff cost (CWE-400); partial accept
/// degrades to whole-middle accept — still correct, never wrong.
const MAX_DIFF_LINES: usize = 4000;

/// Default number of accept snapshots kept for undo.
pub const DEFAULT_SNAPSHOT_CAP: usize = 50;

/// Default total byte budget for retained snapshot contents. Oldest snapshots are evicted first once the
/// budget is exceeded. SECURITY: bounds retained memory (CWE-400); 16 MiB ≈ a handful of large files.
pub const DEFAULT_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// One contiguous changed region between `before` and `after`. Equal regions are not hunks. `before_*`
/// index into the *lines-with-terminators* view of `before` (see [`split_keep`]); the hunk replaces
/// `before` lines `[before_start, before_start + before_len)` with `after_lines`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunk {
    /// Stable 0-based index of this hunk within the change (also its selection id).
    pub id: usize,
    pub before_start: usize,
    pub before_len: usize,
    /// The removed lines (with terminators), for display.
    pub before_lines: Vec<String>,
    /// The added lines (with terminators), applied when this hunk is accepted.
    pub after_lines: Vec<String>,
}

impl Hunk {
    /// A pure insertion (nothing removed).
    pub fn is_insertion(&self) -> bool {
        self.before_len == 0
    }
    /// A pure deletion (nothing added).
    pub fn is_deletion(&self) -> bool {
        self.after_lines.is_empty()
    }
}

/// Splits `s` into lines that each include their trailing `\n` (the last line may have none). Concatenating
/// the result reproduces `s` exactly, which is what makes hunk application lossless. An empty string
/// yields an empty vector.
fn split_keep(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            out.push(&s[start..=i]);
            start = i + 1;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// Computes the changed hunks between `before` and `after`.
///
/// Returns an empty vector when the two are identical. Hunks are ordered by `before_start` and never
/// overlap, so [`apply_selected`] can reconstruct the file in one pass.
///
/// # Security
/// Bounded work (CWE-400): common prefix/suffix are trimmed in O(n), and the differing middle is aligned
/// with an LCS DP only while it stays within [`MAX_DIFF_LINES`]; otherwise it becomes one hunk.
pub fn compute_hunks(before: &str, after: &str) -> Vec<Hunk> {
    let b = split_keep(before);
    let a = split_keep(after);

    // Common prefix.
    let mut p = 0;
    while p < b.len() && p < a.len() && b[p] == a[p] {
        p += 1;
    }
    // Common suffix (not overlapping the prefix).
    let mut s = 0;
    while s < (b.len() - p) && s < (a.len() - p) && b[b.len() - 1 - s] == a[a.len() - 1 - s] {
        s += 1;
    }

    let mid_b = &b[p..b.len() - s];
    let mid_a = &a[p..a.len() - s];
    if mid_b.is_empty() && mid_a.is_empty() {
        return Vec::new(); // identical
    }

    let mut hunks = Vec::new();
    if mid_b.len() > MAX_DIFF_LINES || mid_a.len() > MAX_DIFF_LINES {
        // Too large to align cheaply: emit the whole differing middle as one hunk (fail-safe).
        hunks.push(Hunk {
            id: 0,
            before_start: p,
            before_len: mid_b.len(),
            before_lines: mid_b.iter().map(|x| x.to_string()).collect(),
            after_lines: mid_a.iter().map(|x| x.to_string()).collect(),
        });
        return hunks;
    }

    // Align the middle with a line-level LCS, then split into hunks at equal lines.
    let ops = lcs_ops(mid_b, mid_a);
    let mut bi = p; // index into `b`
    let mut rem: Vec<String> = Vec::new();
    let mut add: Vec<String> = Vec::new();
    let mut hunk_before_start = p;
    let mut next_id = 0;
    let flush = |hunk_before_start: usize,
                 rem: &mut Vec<String>,
                 add: &mut Vec<String>,
                 id: &mut usize,
                 out: &mut Vec<Hunk>| {
        if rem.is_empty() && add.is_empty() {
            return;
        }
        out.push(Hunk {
            id: *id,
            before_start: hunk_before_start,
            before_len: rem.len(),
            before_lines: std::mem::take(rem),
            after_lines: std::mem::take(add),
        });
        *id += 1;
    };

    for op in ops {
        match op {
            DiffOp::Equal => {
                flush(hunk_before_start, &mut rem, &mut add, &mut next_id, &mut hunks);
                bi += 1;
                hunk_before_start = bi;
            }
            DiffOp::Remove(line) => {
                if rem.is_empty() && add.is_empty() {
                    hunk_before_start = bi;
                }
                rem.push(line);
                bi += 1;
            }
            DiffOp::Add(line) => {
                if rem.is_empty() && add.is_empty() {
                    hunk_before_start = bi;
                }
                add.push(line);
            }
        }
    }
    flush(hunk_before_start, &mut rem, &mut add, &mut next_id, &mut hunks);
    hunks
}

enum DiffOp {
    Equal,
    Remove(String),
    Add(String),
}

/// Classic LCS dynamic-programming alignment of two line slices, emitting an edit script. Called only
/// when both sides are within [`MAX_DIFF_LINES`], so the `(n+1)·(m+1)` table is bounded.
fn lcs_ops(b: &[&str], a: &[&str]) -> Vec<DiffOp> {
    let n = b.len();
    let m = a.len();
    // dp[i][j] = LCS length of b[i..] and a[j..].
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if b[i] == a[j] { dp[i + 1][j + 1] + 1 } else { dp[i + 1][j].max(dp[i][j + 1]) };
        }
    }
    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if b[i] == a[j] {
            ops.push(DiffOp::Equal);
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(DiffOp::Remove(b[i].to_string()));
            i += 1;
        } else {
            ops.push(DiffOp::Add(a[j].to_string()));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Remove(b[i].to_string()));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Add(a[j].to_string()));
        j += 1;
    }
    ops
}

/// Rebuilds the file text from `before`, applying only the hunks whose id is in `accepted`. A hunk not in
/// `accepted` leaves its `before` lines unchanged.
///
/// Invariants (checked by tests): accepting every hunk reproduces `after` byte-for-byte; accepting none
/// reproduces `before` byte-for-byte. Lossless because [`split_keep`] preserves line terminators.
pub fn apply_selected(before: &str, hunks: &[Hunk], accepted: &[usize]) -> String {
    let b = split_keep(before);
    let mut out = String::with_capacity(before.len());
    let mut cursor = 0;
    for h in hunks {
        // Copy the unchanged lines before this hunk.
        for line in &b[cursor..h.before_start] {
            out.push_str(line);
        }
        if accepted.contains(&h.id) {
            for line in &h.after_lines {
                out.push_str(line);
            }
        } else {
            for line in &b[h.before_start..h.before_start + h.before_len] {
                out.push_str(line);
            }
        }
        cursor = h.before_start + h.before_len;
    }
    for line in &b[cursor..] {
        out.push_str(line);
    }
    out
}

/// A record of one accepted write, kept so it can be undone. Holds the content that was on disk *before*
/// the write and the version the write produced, so an undo can restore the old content only if the file
/// is still exactly what this accept wrote (optimistic concurrency, CWE-367).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptSnapshot {
    pub rel: String,
    /// Content before the accepted write (what an undo restores). `None` ⇒ the file did not exist, so an
    /// undo would need to delete it (not performed here; see `undo_last`).
    pub prev_content: Option<String>,
    /// The version the file was at before the write (for display / provenance).
    pub prev_version: Option<String>,
    /// The version produced by the accepted write.
    pub new_version: String,
    pub accepted_hunks: usize,
    pub total_hunks: usize,
    pub time_unix: u64,
}

/// A bounded, in-memory ring of accept snapshots for undo. Oldest entries are evicted when either the
/// count cap or the byte budget is exceeded. SECURITY: bounded retained memory (CWE-400).
#[derive(Debug)]
pub struct SnapshotStore {
    cap: usize,
    byte_budget: usize,
    bytes: usize,
    entries: VecDeque<AcceptSnapshot>,
}

impl Default for SnapshotStore {
    fn default() -> Self {
        Self::new(DEFAULT_SNAPSHOT_CAP, DEFAULT_SNAPSHOT_BYTES)
    }
}

impl SnapshotStore {
    pub fn new(cap: usize, byte_budget: usize) -> Self {
        Self { cap: cap.max(1), byte_budget: byte_budget.max(1), bytes: 0, entries: VecDeque::new() }
    }

    fn snap_bytes(s: &AcceptSnapshot) -> usize {
        s.prev_content.as_ref().map(|c| c.len()).unwrap_or(0) + s.rel.len()
    }

    /// Forgets everything (another folder was opened).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }

    /// Forgets the newest snapshot, when it cannot be taken back (a created file, or a file edited since).
    pub fn forget_last(&mut self) {
        if let Some(s) = self.entries.pop_back() {
            self.bytes = self.bytes.saturating_sub(Self::snap_bytes(&s));
        }
    }

    /// The file whose accepted change [`SnapshotStore::undo_last`] would take back. Created files are skipped and
    /// forgotten: taking them back would mean deleting a file, which the IDE leaves to the person.
    pub fn next_rel(&mut self) -> Option<String> {
        while self.entries.back().is_some_and(|s| s.prev_content.is_none()) {
            self.forget_last();
        }
        self.entries.back().map(|s| s.rel.clone())
    }

    fn record(&mut self, snap: AcceptSnapshot) {
        self.bytes += Self::snap_bytes(&snap);
        self.entries.push_back(snap);
        while self.entries.len() > self.cap || (self.bytes > self.byte_budget && self.entries.len() > 1) {
            if let Some(old) = self.entries.pop_front() {
                self.bytes = self.bytes.saturating_sub(Self::snap_bytes(&old));
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The most recent snapshot still retained, if any.
    pub fn latest(&self) -> Option<&AcceptSnapshot> {
        self.entries.back()
    }

    /// Undoes the most recent accepted write by restoring its `prev_content`, but only if the file is
    /// still at the version that write produced (`new_version`); otherwise returns `WsError::Conflict`
    /// and keeps the snapshot (the user edited the file after accepting — do not clobber it).
    ///
    /// Returns `(restored_version, rel)`. A snapshot whose `prev_content` is `None` (the accept created a
    /// new file) cannot be undone here — deleting a file is a separate, confirmed action — and returns
    /// `WsError::WrongKind` without consuming the snapshot.
    ///
    /// # Security
    /// CWE-367: the version check means an undo never silently overwrites a change made after the accept.
    pub fn undo_last(&mut self, ws: &Workspace) -> Result<(String, String), WsError> {
        let snap = self.entries.back().ok_or(WsError::NotFound)?;
        let prev = match &snap.prev_content {
            Some(c) => c.clone(),
            None => return Err(WsError::WrongKind), // created file: not undoable here
        };
        let rel = snap.rel.clone();
        // Restore only if the file is still exactly what the accept produced.
        let restored = ws.write_text(&rel, &prev, Some(&snap.new_version))?;
        self.bytes = self.bytes.saturating_sub(Self::snap_bytes(snap));
        self.entries.pop_back();
        Ok((restored, rel))
    }
}

/// One proposed agent change under review: the path, the content it was based on (`before`), the agent's
/// full proposed content (`after`), and the version the agent read (`None` for a newly created file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposedChange<'a> {
    pub rel: &'a str,
    pub before: &'a str,
    pub after: &'a str,
    pub base_version: Option<&'a str>,
}

/// Accepts a selected subset of a proposed change's hunks: computes the hunks, applies the ones in
/// `accepted_ids`, writes the result through the confined, version-checked workspace path, and records an
/// undo snapshot. Returns the new version.
///
/// * `accepted_ids` — hunk ids to apply; empty accepts nothing (writes `before` unchanged), all ids
///   accepts everything (writes `after`).
/// * `base_version` is passed to the write so a file changed on disk since is refused (`WsError::Conflict`).
///
/// # Security
/// The write is confined and version-checked by `Workspace::write_text` (CWE-22/CWE-59/CWE-367); the
/// snapshot makes the accept reversible (CM-3). No execution, no extra path handling here.
pub fn accept_hunks(
    ws: &Workspace,
    change: &ProposedChange<'_>,
    accepted_ids: &[usize],
    now_unix: u64,
    store: &mut SnapshotStore,
) -> Result<String, WsError> {
    let hunks = compute_hunks(change.before, change.after);
    let merged = apply_selected(change.before, &hunks, accepted_ids);
    let new_version = ws.guarded(crate::agent::denied).write_text(change.rel, &merged, change.base_version)?;
    store.record(AcceptSnapshot {
        rel: change.rel.to_string(),
        // Only snapshot a real prior content; a created file (base_version None) is not undoable here.
        prev_content: change.base_version.map(|_| change.before.to_string()),
        prev_version: change.base_version.map(|s| s.to_string()),
        new_version: new_version.clone(),
        accepted_hunks: accepted_ids.iter().filter(|id| hunks.iter().any(|h| h.id == **id)).count(),
        total_hunks: hunks.len(),
        time_unix: now_unix,
    });
    Ok(new_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_created_file_does_not_block_taking_back_the_change_before_it() {
        let snap = |rel: &str, prev: Option<&str>| AcceptSnapshot {
            rel: rel.into(),
            prev_content: prev.map(String::from),
            prev_version: None,
            new_version: "v".into(),
            accepted_hunks: 1,
            total_hunks: 1,
            time_unix: 0,
        };
        let mut s = SnapshotStore::default();
        s.record(snap("a.txt", Some("a")));
        s.record(snap("new.txt", None));
        assert_eq!(s.next_rel().as_deref(), Some("a.txt"));
        s.forget_last();
        assert_eq!((s.next_rel(), s.bytes), (None, 0));
    }

    #[test]
    fn split_keep_is_lossless() {
        for s in ["", "a", "a\n", "a\nb", "a\nb\n", "\n", "\n\n", "x\r\ny\n"] {
            assert_eq!(split_keep(s).concat(), s, "round-trip failed for {s:?}");
        }
    }

    #[test]
    fn identical_text_has_no_hunks() {
        assert!(compute_hunks("a\nb\nc\n", "a\nb\nc\n").is_empty());
        assert!(compute_hunks("", "").is_empty());
    }

    #[test]
    fn separate_edits_become_separate_hunks() {
        let before = "one\ntwo\nthree\nfour\nfive\n";
        let after = "ONE\ntwo\nthree\nFOUR\nfive\n"; // line 1 and line 4 changed, separated by equals
        let hunks = compute_hunks(before, after);
        assert_eq!(hunks.len(), 2, "expected two separate hunks, got {hunks:?}");
        assert_eq!(hunks[0].id, 0);
        assert_eq!(hunks[1].id, 1);
    }

    #[test]
    fn apply_all_reproduces_after_and_apply_none_reproduces_before() {
        let cases = [
            ("one\ntwo\nthree\n", "ONE\ntwo\nTHREE\n"),
            ("a\nb\nc\nd\n", "a\nx\ny\nd\n"),
            ("", "new\ncontent\n"),                     // pure insertion
            ("old\nlines\n", ""),                       // pure deletion
            ("keep\nremove\nkeep2\n", "keep\nkeep2\n"), // mid deletion
            ("no-newline-eof", "changed-eof"),
        ];
        for (before, after) in cases {
            let hunks = compute_hunks(before, after);
            let all: Vec<usize> = hunks.iter().map(|h| h.id).collect();
            assert_eq!(apply_selected(before, &hunks, &all), after, "apply-all for {before:?}->{after:?}");
            assert_eq!(apply_selected(before, &hunks, &[]), before, "apply-none for {before:?}->{after:?}");
        }
    }

    #[test]
    fn applying_one_of_two_hunks_takes_only_that_change() {
        let before = "one\ntwo\nthree\nfour\nfive\n";
        let after = "ONE\ntwo\nthree\nFOUR\nfive\n";
        let hunks = compute_hunks(before, after);
        assert_eq!(hunks.len(), 2);
        // Accept only the second hunk (line 4): line 1 stays, line 4 changes.
        let got = apply_selected(before, &hunks, &[1]);
        assert_eq!(got, "one\ntwo\nthree\nFOUR\nfive\n");
        // Accept only the first hunk.
        let got0 = apply_selected(before, &hunks, &[0]);
        assert_eq!(got0, "ONE\ntwo\nthree\nfour\nfive\n");
    }

    #[test]
    fn large_middle_degrades_to_one_hunk_but_stays_lossless() {
        let before: String = (0..(MAX_DIFF_LINES + 10)).map(|i| format!("b{i}\n")).collect();
        let after: String = (0..(MAX_DIFF_LINES + 10)).map(|i| format!("a{i}\n")).collect();
        let hunks = compute_hunks(&before, &after);
        assert_eq!(hunks.len(), 1);
        let all: Vec<usize> = hunks.iter().map(|h| h.id).collect();
        assert_eq!(apply_selected(&before, &hunks, &all), after);
        assert_eq!(apply_selected(&before, &hunks, &[]), before);
    }

    fn temp_ws() -> (tempdir_like::TempDir, Workspace) {
        let td = tempdir_like::TempDir::new();
        let ws = Workspace::open(td.path()).unwrap();
        (td, ws)
    }

    #[test]
    fn accept_hunks_writes_merge_and_undo_restores() {
        let (_td, ws) = temp_ws();
        // Seed a file and learn its version.
        let v0 = ws.write_text("f.txt", "one\ntwo\nthree\nfour\nfive\n", None).unwrap();
        let before = "one\ntwo\nthree\nfour\nfive\n";
        let after = "ONE\ntwo\nthree\nFOUR\nfive\n";
        let mut store = SnapshotStore::default();
        // Accept only hunk 1 (line 4).
        let change = ProposedChange { rel: "f.txt", before, after, base_version: Some(&v0) };
        let v1 = accept_hunks(&ws, &change, &[1], 1000, &mut store).unwrap();
        assert_eq!(ws.read_text("f.txt").unwrap().text, "one\ntwo\nthree\nFOUR\nfive\n");
        assert_eq!(store.len(), 1);
        assert_eq!(store.latest().unwrap().accepted_hunks, 1);
        assert_eq!(store.latest().unwrap().total_hunks, 2);
        // Undo restores the pre-accept content, but only against the version the accept produced.
        let (vr, rel) = store.undo_last(&ws).unwrap();
        assert_eq!(rel, "f.txt");
        assert_ne!(vr, v1);
        assert_eq!(ws.read_text("f.txt").unwrap().text, before);
        assert!(store.is_empty());
    }

    #[test]
    fn undo_refuses_when_file_changed_after_accept() {
        let (_td, ws) = temp_ws();
        let v0 = ws.write_text("f.txt", "a\nb\n", None).unwrap();
        let mut store = SnapshotStore::default();
        let change = ProposedChange { rel: "f.txt", before: "a\nb\n", after: "A\nb\n", base_version: Some(&v0) };
        accept_hunks(&ws, &change, &[0], 1, &mut store).unwrap();
        // The user edits the file after accepting.
        let cur = ws.read_text("f.txt").unwrap().version;
        ws.write_text("f.txt", "A\nb\nEDITED\n", Some(&cur)).unwrap();
        // Undo must refuse (conflict) and keep the snapshot — never clobber the later edit.
        assert_eq!(store.undo_last(&ws).unwrap_err(), WsError::Conflict);
        assert_eq!(store.len(), 1);
        assert_eq!(ws.read_text("f.txt").unwrap().text, "A\nb\nEDITED\n");
    }

    #[test]
    fn snapshot_store_is_bounded_by_count() {
        let mut store = SnapshotStore::new(2, DEFAULT_SNAPSHOT_BYTES);
        for i in 0..5 {
            store.record(AcceptSnapshot {
                rel: format!("f{i}"),
                prev_content: Some("x".into()),
                prev_version: Some("v".into()),
                new_version: "w".into(),
                accepted_hunks: 1,
                total_hunks: 1,
                time_unix: i,
            });
        }
        assert_eq!(store.len(), 2);
        assert_eq!(store.latest().unwrap().rel, "f4");
    }

    // Minimal temp-dir helper (std only) so this module's tests need no extra dev-dependency.
    mod tempdir_like {
        use std::path::{Path, PathBuf};
        pub struct TempDir {
            path: PathBuf,
        }
        impl TempDir {
            pub fn new() -> Self {
                let mut p = std::env::temp_dir();
                let uniq = format!(
                    "nexus-edit-hunks-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
                );
                p.push(uniq);
                std::fs::create_dir_all(&p).unwrap();
                // Canonicalize so the path matches the workspace root the way the other modules' tests do.
                TempDir { path: std::fs::canonicalize(&p).unwrap() }
            }
            pub fn path(&self) -> &Path {
                &self.path
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }
    }
}
