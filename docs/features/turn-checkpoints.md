# Turn checkpoints (SHP-2)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-2. Code: `core/src/checkpoints.rs`
(plus `Repo::run_env` in `core/src/scm.rs` and `Workspace::remove_file`). Idea credited to Sheprd's checkpoints
(Apache-2.0, behaviour read from its docs, no code copied; see `CREDITS.md`).

## 1. Overview

Before and after an agent turn (or whenever the person asks) the IDE records the **whole working tree**: tracked files
with unstaged edits and untracked files that are not ignored. Checkpoints can be listed, compared, and restored.
Compared with [mission snapshots](mission-snapshot-rollback.md) (copies of the files one mission touches), a checkpoint
also covers files the agent created and files a shell command changed, and Git stores each file content once.

## 2. How it works

```mermaid
sequenceDiagram
  participant IDE
  participant Git as git (hooks, fsmonitor, network off)
  IDE->>Git: GIT_INDEX_FILE=<data>/checkpoint-index/index-<random> read-tree HEAD
  IDE->>Git: same private index: add -A -- .  (respects .gitignore)
  IDE->>Git: write-tree -> tree;  commit-tree tree -p HEAD (message on stdin)
  IDE->>Git: update-ref refs/p2p-ide/checkpoints/<branch key>/<id> <commit> ""  (create only)
  IDE->>Git: delete refs beyond the newest 50 of this branch
```

* **Id:** `<13-digit unix ms>-<8 hex>`; sorts by time.
* **Branch key:** 16 hex of SHA-256 of the branch name, so branch text never reaches a ref name.
* **Message:** `p2p-ide-checkpoint v1`, then `branch:`, `label:`, `created_ms:`. Refs under the prefix that are not such
  commits are ignored when listing.
* **Diff:** `diff(a, Some(b))` between two checkpoints, `diff(a, None)` against the files now
  (`--no-ext-diff --no-textconv`).
* **Restore:** refuse during merge / rebase / cherry-pick / revert and on another branch; take a `before restore`
  checkpoint (returned, so the restore can be undone); `reset --hard` to the commit the checkpoint was taken on;
  remove files that exist now but not in the checkpoint; write the checkpoint's files through a private index. The
  person's index ends equal to that commit, so restored changes show as unstaged (staging is not restored).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Capturing changes the person's staging area | Private temporary index in the app data folder, deleted after use | CWE-367 |
| Repository settings that run programs | `scm::Repo::open` refuses risky `.git/config`; hooks, fsmonitor, protocols, auto-gc off; no ext diff / textconv | CWE-829, CWE-78 |
| Injected label or branch text | Sent on stdin, cleaned to one line, capped at 200 chars | CWE-88, CWE-117 |
| Bad or traversal ids from the webview | `id_ok` allow-list | CWE-20 |
| Git reporting hostile paths during restore | `Workspace::check_rel` then removal through the cap-std root handle; links removed, never followed | CWE-22, CWE-59 |
| Huge untracked trees | 20,000 files, 50 MiB per file, 512 MiB total checked before hashing | CWE-400 |
| Copying secrets into Git storage without the person knowing | Automatic checkpoints are opt-in per folder, off on any doubt, with the warning beside the switch | CWE-538, NIST CM-7 |
| Losing work by restoring | Safety checkpoint first; restore needs the person's confirmation in the UI | NIST CP-9, CP-10 |
| Temp file planting | Random 64-bit name from the OS CSPRNG | CWE-377 |

Checkpoint refs are local: `git push` does not send `refs/p2p-ide/*` unless pushed by name.

## 4. How to use it

```rust
use p2p_ide_core::{checkpoints::Checkpoints, workspace::Workspace};

let ws = Workspace::open(folder)?;
let cp = Checkpoints::open(&ws, &data_dir)?;
let start = cp.create("turn start")?;
// ... the agent works ...
let end = cp.create("turn end")?;
let patch = cp.diff(&start.id, Some(&end.id))?;
let undo = cp.restore(&start.id)?;   // after the person confirms; `undo.id` restores the state before
```

**In the app (2026-12-22):** Source Control › **Checkpoints**. Type an optional label and press **Take checkpoint**;
each entry shows its label and time, **Changes** shows the diff from it to the files on disk (as text), and the
restore button asks again (**Yes, restore**) before anything changes; the notice names the safety checkpoint. Shell
commands `checkpoint_list`, `checkpoint_create`, `checkpoint_diff`, `checkpoint_restore`
(`app/src-tauri/src/checkpoints.rs`) share the Source Control one-git-write-at-a-time flag.

**Automatic checkpoints (2026-12-22, off by default):** tick **Take checkpoints automatically around agent turns** in the
same section. The switch is per folder (`checkpoint_auto_get` / `checkpoint_auto_set`; stored as
`<data_dir>/checkpoint-auto/<folder key>`). When it is on, the IDE takes a checkpoint:

| Label | When | Waits |
|---|---|---|
| `agent turn start` | before the first model request of an Agent turn (Tools on) | at most 10 seconds; not after Stop |
| `agent turn end` | after the turn, only if files changed meanwhile | no, in the background |
| `agent changes reviewed` | after the last proposed change was accepted or rejected, only if files changed | no, in the background |

The third one exists because the agent only *proposes* changes: they reach the disk when the person accepts them, which
is usually after the turn. An automatic checkpoint is never an error for the turn. It is skipped, with the audit line
`checkpoint auto_skipped`, when the folder is not a git repository, has no commit, is in a merge or rebase, has too many
new files, git is busy, or it takes longer than 10 seconds (a late one is dropped, so a label never describes a later state).

## 5. Dependencies

The person's own `git` (found on an absolute PATH entry outside the open folder), `sha2` 0.10.9, `getrandom` 0.2,
`serde` -- all already in `core/Cargo.lock`; cargo audit clean on 2026-12-21. No new dependency.

## 6. Limitations and known risks

* **Untracked, not-ignored files are stored in the local Git object database**, including an unignored `.env`. Add
  secrets to `.gitignore`. Objects of deleted checkpoints stay until Git prunes them.
* This also holds for automatic checkpoints, which is why they are off by default and say so beside the switch.
* The 50-per-branch limit counts automatic ones too, but beyond 10 they are pruned before the person's own checkpoints.
* While an automatic checkpoint runs, a stage, commit or restore pressed at that moment says git is still busy.
* On a large repository the start checkpoint can miss its 10 seconds; take one by hand before the turn.
* Needs at least one commit (`NoHead` otherwise) and a `.git` folder at the workspace root (no worktree/submodule
  roots yet).
* Staging state is not restored; ignored files are never touched; empty folders left by removed files remain.
* A restore moves the branch back (`reset --hard`); commits made after the checkpoint stay reachable from the safety
  checkpoint and the reflog.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| "This repository has no commit yet" | Make a first commit |
| "Too many or too large new files" | Ignore build output or large files in `.gitignore` |
| "Finish or abort the merge ..." | Finish the merge / rebase, then restore |
| "taken on another branch" | Switch to that branch first |
| A git error about ownership or settings | See [source-control.md](source-control.md) |

## 8. Test evidence

`core/src/checkpoints.rs` tests (7): id and label rules; untracked-but-not-ignored capture with the index unchanged;
list, diff and restore round trip including undo; refusals (bad id, unknown id, other branch, merge in progress);
50-per-branch pruning; repository without commit; planted foreign refs ignored. Run: [2026-12-21_100002Z_ide-core_e87b7a9](../../HistoryTest/runs/2026-12-21_100002Z_ide-core_e87b7a9/RUN.md) (449 passed, 0 failed).

UI (2026-12-22): 4 ui-smoke checks (label as text, changes as text, restore needs a second click, safety
checkpoint listed); shell clippy and webview jobs: [`HistoryTest/runs/2026-12-22_041814Z_ide-app_3da371a`](../../HistoryTest/runs/2026-12-22_041814Z_ide-app_3da371a/RUN.md) (ui-smoke 178 passed, 0 failed).

Automatic (2026-12-22): 2 core tests (opt-in, unchanged skipped, merge and non-git folder skipped, a cancelled one is not
recorded; the person's own checkpoint survives 52 automatic ones) and 3 ui-smoke checks (off by default, warning tied to the
switch, on and off). Full ci.yml replay: [`HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d`](../../HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d/RUN.md) (core 492 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 206 passed, 0 failed).
Not tested: the shell's 10-second wait and background threads (compiled and clippy-clean only), Windows.
