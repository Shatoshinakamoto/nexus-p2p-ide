# One-click mission snapshot rollback (`core::mission_snapshot`)

## Overview
An Autopilot / Auto Improve **mission** can change many workspace files at once. The 2026-12-19 audit
found there was no way to undo a whole mission in one action (audit item **#3**, D02). This module
captures the workspace's pre-mission state into one labelled snapshot and restores it in a single call,
**version-checked** so a developer's own later edit is never silently discarded.

## How it works
```mermaid
flowchart LR
  subgraph before mission
    C[capture_paths / capture_tree] --> S[(MissionSnapshot<br/>rel, content, version)]
  end
  M[mission edits files via the pull/accept path] --> D[workspace changed]
  S -. one-click rollback .-> R[restore]
  D --> R
  R --> RR[RestoreReport<br/>restored / recreated / unchanged<br/>conflicts / created_since / errors]
```

- **`capture_paths(ws, mission_id, label, rels, now)`** — snapshots the current content + version of each
  named path (the mission's declared/pull file set). A missing path is recorded with `content: None` (so
  restore can recreate it); a non-UTF-8 file is recorded under `skipped_binary`.
- **`capture_tree(ws, mission_id, label, now)`** — a bounded whole-workspace scan, for a mission that may
  touch files outside its declared plan.
- **`restore(ws, &snap) -> RestoreReport`** — for each snapshotted file: identical now → `unchanged`;
  still as the mission left it (see `seal`) → the snapshot content is written back → `restored`; changed after the
  mission → left alone → `conflicts`; present in snapshot but gone now → `recreated`, unless the file was still there when the
  mission ended: then the person deleted it, and it stays deleted (`conflicts`); a race during the restore →
  `conflicts` (left as-is, **not** overwritten).
- **`created_files` / `restore_with_created`** — lists files that exist now but weren't in the snapshot
  (mission-created). Core has no delete API, so these are **reported** (`created_since`) for the person to
  remove, never auto-deleted.

- **`seal(ws, &mut snap)`** — call it when the mission has ended. It notes how the mission left each file. `restore` then
  leaves every file that was changed after that alone and lists it under `conflicts` (since 2026-12-26; before, a restore
  wrote over later edits). Without `seal` it cannot tell a later edit from the mission's own.

Bounds: `MAX_SNAPSHOT_FILES = 5000`, `MAX_SNAPSHOT_BYTES = 64 MiB` (capture marks `truncated` if hit).

## How it is secure
- **Threat model.** Paths come from the mission/pull plan or a workspace scan. Every read/write goes
  through `crate::workspace::Workspace`, which confines the path beneath the workspace root and enforces
  the version check. This module does no path handling of its own and executes nothing.
- **Controls & standards:** CWE-367 (restore writes are version-checked — a concurrent/manual edit is
  reported as a conflict, not clobbered), CWE-22/CWE-59 (confinement via the workspace), CWE-400/CWE-770
  (bounded file count + byte budget), data-integrity (byte-for-byte capture/restore). NIST CM-3/CM-5
  (reviewed, reversible change), SC-5, SI-10. No regex (CWE-1333 N/A).
- **Honest about what it can't do.** Core cannot delete files, so a mission-created file is reported, not
  removed; the `RestoreReport::is_clean()` flag is false while any `created_since`, `conflicts` or
  `errors` remain, so the UI can show the rollback is not fully complete.

## How to use it
```rust
use p2p_ide_core::mission_snapshot::{capture_paths, restore_with_created, seal};

// Before starting / accepting a mission, snapshot the files it will touch.
let mut snap = capture_paths(&ws, &mission_id, "before Auto Improve", &mission_files, now_unix);
// ... mission runs, its changes land via the normal pull/accept path ...
seal(&ws, &mut snap); // from here on, a changed file is the person's own edit

// One-click rollback.
let report = restore_with_created(&ws, &snap);
if !report.is_clean() {
    // show report.conflicts (edited since) and report.created_since (remove to finish)
}
```
In the window since 2026-12-26: when you accept a file that a mission changed, its old text is kept. "Put them back as they
were" in the Missions view restores all of them in one step, leaves files alone that changed since, and names new files that
stay (`mission_written`, `mission_put_back`). The snapshot lives in memory: it is gone when the IDE closes or another folder opens.

## Dependencies
- `serde` / `serde_json` (already in the workspace) — snapshot persistence.
- `crate::workspace` — confined, version-checked file access. **No new third-party crate.**

## Limitations & known risks
- **No delete in core** → mission-created files are reported, not removed (remove them to finish a
  rollback). Mitigation: the IDE's git integration remains the durable, delete-capable record.
- **Text only** → binary files are skipped (`skipped_binary`); the workspace read API is UTF-8 text only.
- **In-memory/serialized snapshot**, bounded by file count and 64 MiB — a very large tree captures
  partially and sets `truncated`. Prefer `capture_paths` with the mission's known file set.

## Troubleshooting
- *`conflicts` non-empty after restore* — those files were edited during the restore; reload and decide
  per file.
- *`truncated: true` on a capture* — the tree exceeded the caps; capture the mission's explicit file set
  instead of the whole tree.

## Test evidence
See the `HistoryTest/runs/…_mission-snapshot-*` folder linked from `docs/CHANGELOG.md` for this change.
