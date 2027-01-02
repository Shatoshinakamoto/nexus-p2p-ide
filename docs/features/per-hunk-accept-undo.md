# Per-hunk edit acceptance & undo-after-accept (`core::edit_hunks`)

## Overview
When the agent proposes a change to a file, the developer should be able to accept **only the parts they
want**, and to **roll back** an accepted write if it turns out wrong. The 2026-12-19 audit found neither
was possible: accepting a change was whole-file only (`core/src/agent.rs`), and an accepted agent write
could not be undone. This module (closing audit items **#1** and **#2**) adds both as pure,
workspace-confined operations.

## How it works
```mermaid
flowchart LR
  P[proposed change<br/>before + after] --> H[compute_hunks]
  H --> V[hunks shown in Accept dialog]
  V -->|developer selects ids| M[apply_selected]
  M --> W["Workspace::write_text<br/>(confined, version-checked)"]
  W --> S[SnapshotStore.record]
  S -. undo_last .-> W2["restore prev content<br/>(only if file unchanged since)"]
```

- **`compute_hunks(before, after) -> Vec<Hunk>`** — a line-level diff. It trims the common prefix/suffix
  in O(n), then aligns the differing middle with an LCS DP (bounded by `MAX_DIFF_LINES = 4000`; a larger
  middle degrades to a single hunk). Each `Hunk` has a stable `id`, the removed lines and the added lines.
- **`apply_selected(before, hunks, accepted_ids) -> String`** — rebuilds the file applying only the
  hunks whose id is selected. **Lossless**: lines keep their terminators (`split_keep`), so accepting
  *all* hunks reproduces `after` byte-for-byte and accepting *none* reproduces `before` byte-for-byte.
- **`accept_hunks(ws, &ProposedChange, accepted_ids, now, &mut SnapshotStore)`** — computes + applies +
  writes through `Workspace::write_text` (confined, version-checked) and records an undo snapshot.
- **`SnapshotStore::undo_last(ws)`** — restores the most recent accept's pre-write content, **only if the
  file is still exactly what that accept produced** (optimistic concurrency); otherwise returns
  `WsError::Conflict` and keeps the snapshot, so a later manual edit is never clobbered.

## How it is secure
- **Threat model.** `before`/`after` are editor + untrusted agent text; selected ids come from the UI.
  This module does no path handling and executes nothing — every write goes through
  `Workspace::write_text`, which confines the path beneath the workspace root (openat2 `RESOLVE_BENEATH`)
  and enforces the version check.
- **Controls & standards:** CWE-367 (version-checked write **and** undo — a concurrent edit is never
  silently overwritten), CWE-22/CWE-59 (confinement, via the workspace), CWE-400 (bounded diff size +
  bounded snapshot byte budget, `DEFAULT_SNAPSHOT_BYTES = 16 MiB`, oldest evicted first), data-integrity
  (lossless terminator handling), CWE-1333 (linear / bounded-DP matching, no backtracking regex). NIST
  SI-10, SC-5, CM-3/CM-5 (reviewed, reversible change).
- **Fail-safe degradation.** A middle too large to align cheaply becomes one whole-middle hunk — partial
  accept degrades to whole-middle accept, never to a wrong merge.
- **Created-file undo is deliberately out of scope.** A snapshot for a newly created file carries no
  prior content; `undo_last` returns `WsError::WrongKind` rather than deleting a file (deletion is a
  separate, confirmed action).

## How to use it
```rust
use p2p_ide_core::edit_hunks::{compute_hunks, accept_hunks, ProposedChange, SnapshotStore};

// Show the hunks in the Accept dialog.
let hunks = compute_hunks(&before, &after);

// Developer ticks hunks 0 and 2; write just those, and remember how to undo.
let mut undo = SnapshotStore::default();
let change = ProposedChange { rel: "src/main.rs", before: &before, after: &after,
                              base_version: Some(&version) };
let new_version = accept_hunks(&ws, &change, &[0, 2], now_unix, &mut undo)?;

// Later, roll the accepted write back (refused if the file changed since).
let (restored_version, rel) = undo.undo_last(&ws)?;
```
In the window since 2026-12-26: "Review changes" lists the parts of a file with a tick for each; **Accept and save** writes the
ticked ones, and the others are dropped: ask the assistant again if you want them after all. **Take it back** takes the last
accepted change back, one after the other, as long as the file was not changed since and no other agent holds its claim (`change_parts`, `change_accept`, `change_undo_next`, `change_undo`).

## Dependencies
- `serde` (already in the workspace) — exposes `Hunk` to the webview.
- `crate::workspace` — the confined, version-checked write path. **No new third-party crate.**

## Limitations & known risks
- **Line-level, not word-level.** Hunks are whole-line; a one-character change flags its whole line.
- **In-memory undo.** The snapshot store is per session and bounded; it is not a persistent history.
  Mitigation: the IDE's git integration remains the durable record.
- **LCS cap.** Beyond `MAX_DIFF_LINES` the middle is one hunk — partial selection is coarser for very
  large rewrites (still correct).

## Troubleshooting
- *`undo_last` returns `Conflict`* — the file was edited after the accept; the undo refuses on purpose.
  Reload and decide manually.
- *`undo_last` returns `WrongKind`* — the accept created the file; undo does not delete files.

## Test evidence
See the `HistoryTest/runs/…_perhunk-*` folder linked from `docs/CHANGELOG.md` for this change.
