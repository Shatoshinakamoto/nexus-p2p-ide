//! File: core/src/mission_snapshot.rs
//! Purpose: `D02` One-Click Mission Snapshot Rollback for the NEXUS P2P IDE. A "mission" (Autopilot /
//! Auto Improve) can change many workspace files; the 2026-12-19 audit found there was no way to roll a
//! whole mission's changes back in one action. This module captures the pre-mission content of the
//! workspace files (either an explicit set the mission will touch, or a bounded tree scan) into one
//! labelled snapshot, and restores them all in one call - version-checked, so a developer's later edit is
//! never silently clobbered.
//!
//! Inputs / outputs & trust boundaries: file paths come from the mission/pull plan or the workspace scan;
//! all reads and writes go only through `crate::workspace::Workspace`, which confines every path beneath
//! the workspace root (openat2 `RESOLVE_BENEATH`, CWE-22/CWE-59) and enforces the optimistic-concurrency
//! version check (CWE-367). This module does no path handling of its own and executes nothing.
//!
//! Security controls: CWE-367 (restore writes are version-checked so a concurrent/manual edit is reported
//! as a conflict, not overwritten), CWE-400/CWE-770 (bounded file count and byte budget - a huge tree can
//! never be captured whole), CWE-22/CWE-59 (confinement, via the workspace), data-integrity (byte-for-byte
//! content capture and restore). NIST SP 800-53 CM-3/CM-5 (reviewed, reversible change), SC-5 (resource
//! availability), SI-10 (input validation). No backtracking regex (CWE-1333) - no regex at all.
//!
//! Limitations (see docs/features/mission-snapshot-rollback.md): core has no file-delete API, so a file
//! the mission *created* (absent at capture) cannot be removed by restore; it is reported under
//! `created_since` for the person to remove. Only UTF-8 text files are captured (the workspace read API
//! is text-only); binary files are reported under `skipped_binary`.
//!
//! Dependencies: `serde`/`serde_json` (already in the workspace) for persisting a snapshot; `crate::workspace`
//! for the confined, version-checked file access. No new third-party crate.

use crate::workspace::{FileText, Workspace, WsError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Most files one snapshot will capture. SECURITY: bounds work and memory (CWE-400/CWE-770).
pub const MAX_SNAPSHOT_FILES: usize = 5000;

/// Total byte budget for captured content in one snapshot. Capture stops (and marks `truncated`) once
/// adding the next file would exceed it. SECURITY: bounds retained memory (CWE-400). 64 MiB ≈ a large
/// source tree's text.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// One file's captured state. `content`/`version` are `None` when the file did not exist at capture time
/// (so restore would need to recreate it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSnap {
    pub rel: String,
    pub content: Option<String>,
    pub version: Option<String>,
}

/// A labelled snapshot of the workspace taken before (or at a checkpoint of) a mission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionSnapshot {
    pub mission_id: String,
    pub label: String,
    pub time_unix: u64,
    pub files: Vec<FileSnap>,
    /// Files skipped because they are not UTF-8 text (the workspace read API is text-only).
    #[serde(default)]
    pub skipped_binary: Vec<String>,
    /// True if the file-count or byte budget was hit and the capture is incomplete.
    #[serde(default)]
    pub truncated: bool,
    /// The version each captured file had when the mission ended ([`seal`]); a file that was gone then has no entry.
    /// Empty until sealed.
    #[serde(default)]
    pub after: BTreeMap<String, String>,
}

/// Records what the mission left behind. Call it when the mission's changes are on disk, before the person goes on
/// working: [`restore`] puts back only files that still are exactly as recorded here.
pub fn seal(ws: &Workspace, snap: &mut MissionSnapshot) {
    snap.after =
        snap.files.iter().filter_map(|f| ws.read_text(&f.rel).ok().map(|now| (f.rel.clone(), now.version))).collect();
}

/// Notes that a reviewed change of the mission was written: `rel` is now at `version`. Used when the person accepts a
/// mission's files one by one after [`seal`]; paths outside the snapshot are ignored.
pub fn note_written(snap: &mut MissionSnapshot, rel: &str, version: &str) {
    if snap.files.iter().any(|f| f.rel == rel) {
        snap.after.insert(rel.to_string(), version.to_string());
    }
}

/// [`restore`] for a snapshot of named paths: `created_since` lists the captured paths that did not exist and do now.
pub fn restore_captured(ws: &Workspace, snap: &MissionSnapshot) -> RestoreReport {
    let mut report = restore(ws, snap);
    report.created_since = snap
        .files
        .iter()
        .filter(|f| f.content.is_none() && ws.read_text(&f.rel).is_ok())
        .map(|f| f.rel.clone())
        .collect();
    report
}

impl MissionSnapshot {
    /// The files whose state on disk was changed since the capture, as far as [`note_written`] and [`seal`] were told.
    pub fn written(&self) -> Vec<String> {
        let changed = |f: &&FileSnap| self.after.get(&f.rel).is_some_and(|v| f.version.as_ref() != Some(v));
        self.files.iter().filter(changed).map(|f| f.rel.clone()).collect()
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }
}

/// Captures the given paths' current content into a snapshot. A path that does not exist is recorded with
/// `content: None` (so restore can recreate it). A non-text file is recorded under `skipped_binary`.
///
/// # Security
/// Reads go through the confined, size-bounded `Workspace::read_text` (CWE-22/CWE-59/CWE-400). Capture is
/// bounded by [`MAX_SNAPSHOT_FILES`] and [`MAX_SNAPSHOT_BYTES`].
pub fn capture_paths(ws: &Workspace, mission_id: &str, label: &str, rels: &[String], now_unix: u64) -> MissionSnapshot {
    let mut snap = MissionSnapshot {
        mission_id: mission_id.to_string(),
        label: label.to_string(),
        time_unix: now_unix,
        files: Vec::new(),
        skipped_binary: Vec::new(),
        truncated: false,
        after: BTreeMap::new(),
    };
    let mut bytes = 0usize;
    for rel in rels {
        if snap.files.len() >= MAX_SNAPSHOT_FILES {
            snap.truncated = true;
            break;
        }
        match ws.read_text(rel) {
            Ok(FileText { text, version }) => {
                if bytes.saturating_add(text.len()) > MAX_SNAPSHOT_BYTES {
                    snap.truncated = true;
                    break;
                }
                bytes += text.len();
                snap.files.push(FileSnap { rel: rel.clone(), content: Some(text), version: Some(version) });
            }
            Err(WsError::NotFound) => {
                // Did not exist at capture: recorded so restore can recreate / so it is known.
                snap.files.push(FileSnap { rel: rel.clone(), content: None, version: None });
            }
            Err(WsError::NotText) => snap.skipped_binary.push(rel.clone()),
            // Any other error (too large, wrong kind, bad path): skip but mark incomplete.
            Err(_) => snap.truncated = true,
        }
    }
    snap
}

/// Captures a bounded scan of the whole workspace tree (gitignore is not consulted here; this is a raw
/// safety net for a mission that may touch files not in its declared plan). Prefer [`capture_paths`] with
/// the mission's known file set where possible.
pub fn capture_tree(ws: &Workspace, mission_id: &str, label: &str, now_unix: u64) -> MissionSnapshot {
    let (files, truncated) = ws.all_files(MAX_SNAPSHOT_FILES);
    let rels: Vec<String> = files.into_iter().map(|(rel, _size)| rel).collect();
    let mut snap = capture_paths(ws, mission_id, label, &rels, now_unix);
    snap.truncated = snap.truncated || truncated;
    snap
}

/// Outcome of a restore, per file, so the UI can show exactly what the rollback did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Files whose content was changed back to the snapshot.
    pub restored: Vec<String>,
    /// Files that were absent at restore time and were recreated from the snapshot.
    pub recreated: Vec<String>,
    /// Files already identical to the snapshot (no write needed).
    pub unchanged: Vec<String>,
    /// Files that changed on disk during the restore (a race) - left as-is, not overwritten.
    pub conflicts: Vec<String>,
    /// Files captured as absent that now exist (created by the mission). Core cannot delete; the person
    /// removes these to complete a rollback.
    pub created_since: Vec<String>,
    /// Files that could not be read/written during restore (e.g. a kind change); left as-is.
    pub errors: Vec<String>,
}

impl RestoreReport {
    /// True if the restore fully reproduced the snapshot with nothing left for the person to do.
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty() && self.created_since.is_empty() && self.errors.is_empty()
    }
}

/// Restores every file in `snap` to its captured content, in one call.
///
/// For each snapshotted file:
/// * absent in snapshot (`content: None`) — skipped here; such a file is a "mission-created" case handled
///   by [`created_files`], since core cannot delete.
/// * identical to the snapshot now — left alone (`unchanged`).
/// * present, different, and still as the mission left it (see [`seal`]) — written back to the snapshot content.
/// * present but changed after the mission, or never sealed — somebody's later work: reported in `conflicts`, not
///   overwritten. The same holds for a change made between our read and our write.
/// * present in snapshot, gone when the mission ended, and absent now — the mission deleted it: recreated.
/// * present in snapshot and when the mission ended, but absent now — the person deleted it: reported in `conflicts`.
///
/// # Security
/// Every write is confined and version-checked (`Workspace::write_text`, CWE-22/CWE-59/CWE-367). A
/// concurrent edit is reported, never clobbered. No execution.
pub fn restore(ws: &Workspace, snap: &MissionSnapshot) -> RestoreReport {
    let mut r = RestoreReport::default();
    for f in &snap.files {
        let Some(want) = &f.content else {
            continue; // absent at capture: not a restore target (see created_files for the inverse)
        };
        match ws.read_text(&f.rel) {
            Ok(FileText { text, version }) => {
                if &text == want {
                    r.unchanged.push(f.rel.clone());
                } else if snap.after.get(&f.rel) != Some(&version) {
                    // SECURITY: not what the mission left, so somebody edited it since (CWE-367, lost update).
                    r.conflicts.push(f.rel.clone());
                } else {
                    // Against the version just read, so a change during the restore is caught too.
                    match ws.write_text(&f.rel, want, Some(&version)) {
                        Ok(_) => r.restored.push(f.rel.clone()),
                        Err(WsError::Conflict) => r.conflicts.push(f.rel.clone()),
                        Err(_) => r.errors.push(f.rel.clone()),
                    }
                }
            }
            // The mission left it there, so the person deleted it since; their decision stays.
            Err(WsError::NotFound) if snap.after.contains_key(&f.rel) => r.conflicts.push(f.rel.clone()),
            Err(WsError::NotFound) => {
                // Present in snapshot, gone when the mission ended: recreate it.
                match ws.write_text(&f.rel, want, None) {
                    Ok(_) => r.recreated.push(f.rel.clone()),
                    Err(WsError::Conflict) => r.conflicts.push(f.rel.clone()),
                    Err(_) => r.errors.push(f.rel.clone()),
                }
            }
            Err(_) => r.errors.push(f.rel.clone()),
        }
    }
    r
}

/// Lists files that exist in the workspace now but were absent (or not captured) in `snap` — i.e. files
/// the mission created. Core has no delete API, so these are reported for the person to remove to finish a
/// rollback; they are also added to a [`RestoreReport`] via [`restore_with_created`].
pub fn created_files(ws: &Workspace, snap: &MissionSnapshot) -> Vec<String> {
    use std::collections::BTreeSet;
    // Paths the snapshot knew about with real content (absent-at-capture entries don't count as "known
    // present", so a file the mission created that happens to share such a path is still reported).
    let known_present: BTreeSet<&str> =
        snap.files.iter().filter(|f| f.content.is_some()).map(|f| f.rel.as_str()).collect();
    let (now, _truncated) = ws.all_files(MAX_SNAPSHOT_FILES);
    now.into_iter().map(|(rel, _)| rel).filter(|rel| !known_present.contains(rel.as_str())).collect()
}

/// Convenience: [`restore`] plus the `created_since` list filled in from the current tree.
pub fn restore_with_created(ws: &Workspace, snap: &MissionSnapshot) -> RestoreReport {
    let mut report = restore(ws, snap);
    report.created_since = created_files(ws, snap);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP: AtomicU64 = AtomicU64::new(0);

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let n = TMP.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("p2pide-missnap-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            TempDir(std::fs::canonicalize(&p).unwrap())
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ws_with(files: &[(&str, &str)]) -> (TempDir, Workspace, std::path::PathBuf) {
        let t = TempDir::new("ws");
        let root = t.0.join("ws");
        std::fs::create_dir_all(&root).unwrap();
        for (rel, body) in files {
            let p = root.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(p, body).unwrap();
        }
        let ws = Workspace::open(&root).unwrap();
        (t, ws, root)
    }

    #[test]
    fn capture_then_restore_reverts_mission_edits() {
        let (_t, ws, _root) = ws_with(&[("a.txt", "A0\n"), ("b.txt", "B0\n")]);
        let mut snap = capture_paths(&ws, "m1", "before mission", &["a.txt".into(), "b.txt".into()], 100);
        assert_eq!(snap.file_count(), 2);
        assert!(!snap.truncated);
        // Mission edits both files (via normal version-checked writes).
        let va = ws.read_text("a.txt").unwrap().version;
        ws.write_text("a.txt", "A-mission\n", Some(&va)).unwrap();
        let vb = ws.read_text("b.txt").unwrap().version;
        ws.write_text("b.txt", "B-mission\n", Some(&vb)).unwrap();
        // One-click rollback.
        seal(&ws, &mut snap);
        let r = restore(&ws, &snap);
        assert_eq!(r.restored.len(), 2, "{r:?}");
        assert!(r.is_clean());
        assert_eq!(ws.read_text("a.txt").unwrap().text, "A0\n");
        assert_eq!(ws.read_text("b.txt").unwrap().text, "B0\n");
    }

    /// The shell's order: capture and seal when the files arrive for review, note each accepted one, then put back.
    #[test]
    fn accepted_files_go_back_and_the_persons_own_edits_stay() {
        let (_t, ws, _root) = ws_with(&[("a.txt", "a"), ("b.txt", "b")]);
        let rels = ["a.txt", "b.txt", "new.txt"].map(String::from);
        let mut snap = capture_paths(&ws, "m", "pull", &rels, 1);
        seal(&ws, &mut snap);
        let base = ws.read_text("a.txt").unwrap().version;
        let v = ws.write_text("a.txt", "mission", Some(&base)).unwrap();
        note_written(&mut snap, "a.txt", &v);
        note_written(&mut snap, "new.txt", &ws.write_text("new.txt", "n", None).unwrap());
        let base = ws.read_text("b.txt").unwrap().version;
        ws.write_text("b.txt", "mine", Some(&base)).unwrap();
        let r = restore_captured(&ws, &snap);
        assert_eq!(
            (r.restored, r.conflicts, r.created_since),
            (vec!["a.txt".to_string()], vec!["b.txt".to_string()], vec!["new.txt".to_string()])
        );
        assert_eq!(ws.read_text("b.txt").unwrap().text, "mine");
    }

    /// Regression (2026-12-22): an edit made after the mission was overwritten by the rollback.
    #[test]
    fn a_later_edit_is_a_conflict_and_stays() {
        let (_t, ws, _root) = ws_with(&[("a.txt", "A0\n"), ("b.txt", "B0\n")]);
        let put = |rel: &str, text: &str| {
            let v = ws.read_text(rel).unwrap().version;
            ws.write_text(rel, text, Some(&v)).unwrap();
        };
        let mut snap = capture_paths(&ws, "m", "l", &["a.txt".into(), "b.txt".into()], 1);
        put("a.txt", "A-mission\n");
        put("b.txt", "B-mission\n");
        // Never sealed: nobody can say whose text this is, so nothing is overwritten.
        assert_eq!(restore(&ws, &snap).conflicts.len(), 2);
        seal(&ws, &mut snap);
        put("a.txt", "A-by-hand\n");
        let r = restore(&ws, &snap);
        assert_eq!((r.conflicts, r.restored), (vec!["a.txt".to_string()], vec!["b.txt".to_string()]));
        assert_eq!(ws.read_text("a.txt").unwrap().text, "A-by-hand\n");
    }

    #[test]
    fn unchanged_files_are_not_rewritten() {
        let (_t, ws, _root) = ws_with(&[("a.txt", "same\n")]);
        let mut snap = capture_paths(&ws, "m", "l", &["a.txt".into()], 1);
        seal(&ws, &mut snap);
        let r = restore(&ws, &snap);
        assert_eq!(r.unchanged, vec!["a.txt".to_string()]);
        assert!(r.restored.is_empty());
        assert!(r.is_clean());
    }

    /// Regression (2026-12-26): "Put them back as they were" created a file again that the person had deleted.
    #[test]
    fn a_file_the_person_deleted_stays_deleted() {
        let (_t, ws, root) = ws_with(&[("a.txt", "a"), ("b.txt", "b")]);
        let mut snap = capture_paths(&ws, "m", "pull", &["a.txt".into(), "b.txt".into()], 1);
        seal(&ws, &mut snap);
        let base = ws.read_text("a.txt").unwrap().version;
        note_written(&mut snap, "a.txt", &ws.write_text("a.txt", "mission", Some(&base)).unwrap());
        for f in ["a.txt", "b.txt"] {
            std::fs::remove_file(root.join(f)).unwrap();
        }
        let r = restore_captured(&ws, &snap);
        assert_eq!((r.recreated.len(), r.conflicts.len()), (0, 2), "{r:?}");
        assert!(!root.join("a.txt").exists() && !root.join("b.txt").exists());
    }

    #[test]
    fn a_file_the_mission_deleted_is_recreated() {
        let (_t, ws, root) = ws_with(&[("keep.txt", "v\n"), ("gone.txt", "bye\n")]);
        let mut snap = capture_paths(&ws, "m", "l", &["keep.txt".into(), "gone.txt".into()], 1);
        // Simulate the mission deleting gone.txt on disk (core exposes no delete API).
        std::fs::remove_file(root.join("gone.txt")).unwrap();
        assert!(matches!(ws.read_text("gone.txt"), Err(WsError::NotFound)));
        seal(&ws, &mut snap);
        let r = restore(&ws, &snap);
        assert_eq!(r.recreated, vec!["gone.txt".to_string()]);
        assert_eq!(ws.read_text("gone.txt").unwrap().text, "bye\n");
    }

    #[test]
    fn created_files_are_reported_not_deleted() {
        let (_t, ws, _root) = ws_with(&[("a.txt", "A\n")]);
        let snap = capture_paths(&ws, "m", "l", &["a.txt".into()], 1);
        // Mission creates a new file.
        ws.write_text("new.txt", "created by mission\n", None).unwrap();
        let report = restore_with_created(&ws, &snap);
        assert_eq!(report.created_since, vec!["new.txt".to_string()]);
        // Core cannot delete, so the file is still there (reported, not removed).
        assert_eq!(ws.read_text("new.txt").unwrap().text, "created by mission\n");
        assert!(!report.is_clean()); // created_since means the rollback is not fully clean
    }

    #[test]
    fn capture_tree_scans_the_workspace() {
        let (_t, ws, _root) = ws_with(&[("a.txt", "A\n"), ("sub/b.txt", "B\n")]);
        let snap = capture_tree(&ws, "m", "l", 1);
        let mut rels: Vec<&str> = snap.files.iter().map(|f| f.rel.as_str()).collect();
        rels.sort();
        assert_eq!(rels, vec!["a.txt", "sub/b.txt"]);
    }

    #[test]
    fn non_text_file_is_skipped_as_binary() {
        let (_t, ws, root) = ws_with(&[("a.txt", "A\n")]);
        // Write a non-UTF-8 file directly to disk.
        std::fs::write(root.join("bin.dat"), [0xff_u8, 0xfe, 0x00, 0x01]).unwrap();
        let snap = capture_paths(&ws, "m", "l", &["a.txt".into(), "bin.dat".into()], 1);
        assert_eq!(snap.file_count(), 1); // only the text file captured
        assert_eq!(snap.skipped_binary, vec!["bin.dat".to_string()]);
    }

    #[test]
    fn restore_reports_conflict_is_impossible_here_but_recreate_handles_race_absent() {
        // A file captured as present, deleted, then restored: recreated (covered above). This test asserts
        // the clean-report accounting: a mix of restored + unchanged is still clean.
        let (_t, ws, _root) = ws_with(&[("x.txt", "0\n"), ("y.txt", "same\n")]);
        let mut snap = capture_paths(&ws, "m", "l", &["x.txt".into(), "y.txt".into()], 1);
        let vx = ws.read_text("x.txt").unwrap().version;
        ws.write_text("x.txt", "mission\n", Some(&vx)).unwrap();
        seal(&ws, &mut snap);
        let r = restore(&ws, &snap);
        assert_eq!(r.restored, vec!["x.txt".to_string()]);
        assert_eq!(r.unchanged, vec!["y.txt".to_string()]);
        assert!(r.is_clean());
    }
}
