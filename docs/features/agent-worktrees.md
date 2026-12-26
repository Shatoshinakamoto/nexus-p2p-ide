# Agent worktrees (SHP-3)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-3. Code:
`core/src/agent_worktrees.rs`, `Repo::open` in `core/src/scm.rs`, shell `app/src-tauri/src/worktrees.rs`, view
`app/src/components/WorktreesSection.tsx`. Idea credited to Sheprd (Apache-2.0, behaviour read from its docs, no code
copied; see `CREDITS.md`).

## 1. Overview

Two agents in one checkout step on each other's files. An agent worktree gives an agent its own checkout of the same
repository, on its own branch, in the app's data folder. The person makes it, opens it as the current folder, goes back
to the main folder, and finishes it. Path locks ([agent-path-locks.md](agent-path-locks.md)) still cover several agents in
one checkout; [overlap reports](overlap-reports.md) tell agents in different worktrees about each other.

## 2. How it works

```mermaid
flowchart LR
  P[Person: New worktree] --> R[record &lt;id&gt;.json]
  R --> G[git worktree add -b agent/name at HEAD]
  G --> O[Open: becomes the current folder]
  O --> B[Back to main folder]
  B --> F[Finish: report of what would be lost]
  F -->|second click, token of that report| D[git worktree remove, record deleted, branch kept]
```

* **Place:** `<data>/agent-worktrees/<repository key>/<id>/`, the app's record `<id>.json` beside it. The repository key
  is 16 hex of SHA-256 of the common Git folder; the id is a slug of the agent's name and 8 random hex.
* **Branch:** `agent/<name>` unless another is given. It must not exist yet. It starts at the open folder's current
  commit; uncommitted changes are not carried over.
* **Report:** uncommitted and new files, files Git ignores (such as `.env` or build output), commits on no other local or
  remote-tracking branch, and commits on no branch at all (made on a detached HEAD). At most 50 of each are shown, with
  the totals.
* **States:** `ready`; `missing` (folder deleted by hand, can still be finished); `damaged` (the folder is something else
  now, so the app does not touch it); `leftover` (a real folder at the worktree's place with no `.git` entry, which is
  what a removal that git could not finish leaves behind: **Finish** lists every file still in it and, after the
  second click, deletes the rest and the record).
* **Finishing safely (2026-12-22, PC check SHP-PC-3):** before git removes anything the app moves the folder to
  `<id>.leaving` and back. On Windows that fails while another program has a file in it open, so the person gets
  "a file in that worktree is open in another program" and nothing is changed. Before this check git had already
  deleted the `.git` link, its registration and some files when it met the open file. Worktree git calls also pin
  `core.longpaths=true`, so paths over 260 characters work on Windows.
* **Linked worktrees in general:** source control, checkpoints and the agent's commits now also work when the open folder
  is a linked worktree the person made. Checkpoints are kept per branch, and a branch is checked out in one worktree only.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Deleting something the app did not make | Only ids with a valid record; the folder is computed from the id, must not be a link, and must still be a worktree of this repository | CWE-22, CWE-59, CWE-73, NIST AC-6 |
| Losing work | Report first, second click, and the report's token; if anything changed since, removal is refused; the branch stays unless the box is ticked | CWE-367, NIST CP-9 |
| Repository settings that run programs, hidden behind a link | The check reads the settings Git will read: `config` of the common folder and any `config.worktree`; `extensions.worktreeConfig` stays refused; a `.git` folder with a `commondir` file is refused | CWE-829, CWE-94 |
| A downloaded folder whose `.git` file points at another repository of the person | The link must hold in both directions (`<common>/worktrees/<name>/gitdir` names this `.git` file) | CWE-346, CWE-59 |
| Hooks, network, options or patterns through names | Hooks and protocols off (`scm::Repo::run_env`), argument lists, allow-listed names that cannot start with `-`, `git check-ref-format` as well | CWE-78, CWE-88, CWE-20 |
| Git LFS fetching from an address in the repository's `.lfsconfig` | `GIT_LFS_SKIP_SMUDGE=1`: LFS files stay pointers | CWE-918 |
| The webview opening any folder | It sends an id, never a path; "main folder" works only from a worktree the app made | CWE-73 |
| Resource use | 32 worktrees per repository, 10 minutes per checkout, capped lists and records | CWE-400 |

No agent tool reaches these commands. Audit words: `agent-worktree created | create_refused | removed | remove_refused`.

## 4. How to use it

1. Source Control › **Agent worktrees**: type the agent's name (and a branch if you like), press **New worktree**.
2. **Open** makes it the current folder. Save or close changed files first. Agent chat, Source Control, checkpoints and
   Run now work there.
3. Commit in the worktree, then **Back to main folder**, and merge the branch with your own git.
4. **Finish** shows what would be lost. **Yes, remove** deletes the folder. Tick **Also delete branch** to delete the
   branch too.

```rust
let w = AgentWorktrees::open(&ws, &data_dir)?;
let v = w.create("builder", None)?;              // branch agent/builder
let folder = w.folder_of(&v.id)?;                // open this as the workspace
let r = w.report(&v.id)?;                        // show it to the person
w.remove(&v.id, Some(&r.token), false)?;         // after the second click
```

Shell commands: `agent_worktrees_list`, `agent_worktree_create(agent, branch?)`, `agent_worktree_open(id?)`,
`agent_worktree_report(id)`, `agent_worktree_remove(id, token, deleteBranch)`.

## 5. Dependencies

The person's own `git` (tested with 2.43.0), and `serde`, `serde_json`, `sha2`, `getrandom`, already in
`core/Cargo.lock`. No new dependency, so no new CVE check was needed.

## 6. Limitations and known risks

* **Not wired to Missions.** A mission does not get its own worktree yet; the person makes one and opens it. Agents cannot
  make one themselves.
* Each window works in one folder. Use a second IDE window to have two agents at work at the same time: start it with
  `--new-window` ([single-instance.md](single-instance.md)). Finishing a
  worktree that is open in another window is not detected.
* The app does not merge. Finishing keeps the branch, so the same agent name needs another branch name next time.
* Edits hidden with `git update-index --assume-unchanged` or `--skip-worktree` are not in the report. Neither are commits
  only the worktree's reflog still knows.
* A worktree with checked-out submodules is removed by Git only when it also has uncommitted changes; else finish it with
  your own git.
* If Git is stopped half way (a file open in another program on Windows), the entry can show "changed outside the app".
* Checkpoints taken on a detached HEAD share one list between worktrees.
* The settings are checked before Git runs, not at the same instant (as before).
* Submodule folders are still not supported. Not tested on macOS. Windows: checked on a PC at 8e9cdf3, passed (SHP-PC-3).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| "that branch already exists" | Choose another agent or branch name |
| "a file in that worktree is open in another program" | Close the file (editor, terminal, viewer) and press **Finish** again; nothing was changed |
| A worktree shows "partly removed; Finish removes the rest" | A removal was interrupted. Press **Finish**, read the list of files still there, confirm. Its branch and commits are kept unless you tick the box |
| "it holds work that would be lost, or it changed since you looked" | Press **Finish** again and read the new report |
| "that folder is no longer the worktree the app made" | Look at the folder; run `git worktree list` and remove it yourself |
| "this folder's link to its main repository is broken" | The folder or the main repository was moved: `git worktree repair` |
| LFS files are small text files | Run `git lfs pull` in the worktree |

## 8. Test evidence

`core/tests/agent_worktrees.rs` with the real git and temporary repositories, 9 tests for this page: life cycle without
hooks; source control and checkpoints inside a worktree; settings check over the common folder and `config.worktree`;
foreign, broken and one-way links; token rules; clean, merged, detached and missing cases; records that are missing,
copied or hostile, and swapped folders; names and clean-up after a failure; the cap of 32. ui-smoke: 8 checks. Full ci.yml
replay: [`HistoryTest/runs/2026-12-22_090521Z_ide-app_bdfc937`](../../HistoryTest/runs/2026-12-22_090521Z_ide-app_bdfc937/RUN.md)
(core 521 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 227 passed, 0 failed).
Not tested: the Tauri command wrappers (compiled and clippy-clean only), Git LFS, macOS.

Windows fixes of 2026-12-22 (PC check SHP-PC-3), full ci.yml replay on Linux: [`HistoryTest/runs/2026-12-22_113124Z_ide-app_9f08eb7`](../../HistoryTest/runs/2026-12-22_113124Z_ide-app_9f08eb7/RUN.md). The recheck on a Windows PC at 8e9cdf3 (2026-12-22) passed, with `core.autocrlf` off and on and with a 332-character path: [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), section 7.
