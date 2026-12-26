# Turn checkpoints (SHP-2)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-2. Code: `core/src/checkpoints.rs`
(plus `Repo::run_env` in `core/src/scm.rs` and `Workspace::remove_file`). Idea credited to Sheprd's checkpoints
(Apache-2.0, behaviour read from its docs, no code copied; see `CREDITS.md`).

## 1. Overview

Before and after an agent turn (or whenever the person asks) the IDE records the **whole working tree**: tracked files
with unstaged edits and untracked files that are not ignored. Untracked files whose names look like secrets are left out
unless the person includes them. Checkpoints can be listed, compared, and restored.
Compared with [mission snapshots](mission-snapshot-rollback.md) (copies of the files one mission touches), a checkpoint
also covers files the agent created and files a shell command changed, and Git stores each file content once.

## 2. How it works

```mermaid
sequenceDiagram
  participant IDE
  participant Git as git (hooks, fsmonitor, network off)
  IDE->>Git: GIT_INDEX_FILE=<data>/checkpoint-index/index-<random> read-tree HEAD
  IDE->>Git: same private index: add -u (tracked files), then update-index with the new files by name
  Note over IDE,Git: new files: not ignored, and likely secrets taken off the list before git reads them
  IDE->>Git: write-tree -> tree, commit-tree tree -p HEAD (message on stdin)
  IDE->>Git: update-ref refs/p2p-ide/checkpoints/<branch key>/<id> <commit> ""  (create only)
  IDE->>Git: delete refs beyond the newest 50 of this branch
```

* **Id:** `<13-digit unix ms>-<8 hex>`; sorts by time.
* **Branch key:** 16 hex of SHA-256 of the branch name, so branch text never reaches a ref name.
* **Message:** `p2p-ide-checkpoint v1`, then `branch:`, `label:`, `created_ms:`, and `skipped:` and `included:` as one
  line of JSON each (`[number, [names]]`, at most 50 names and 4 KiB; the number is always the real one). Refs under the prefix that are not such
  commits are ignored when listing.
* **Turn link (SHP-9):** `auto_held` and `create_or_same` also give the id of the checkpoint that holds the files as they
  are now (the new one, or the newest when nothing changed). The chat stores it on the turn's prompt, and
  [Rewind](rewind-and-fork.md) offers to restore exactly that checkpoint.
* **Diff:** `diff(a, Some(b))` between two checkpoints, `diff(a, None)` against the files now
  (`--no-ext-diff --no-textconv`). A file one side left out as a likely secret is not compared, so it never looks deleted.
* **Restore:** refuse during merge / rebase / cherry-pick / revert and on another branch; take a `before restore`
  checkpoint (returned, so the restore can be undone); `reset --mixed` to the commit the checkpoint was taken on (moves
  the branch and the index, touches no file); then only files that differ: remove those that exist now but not in the
  checkpoint, write the others through a private index. The person's index ends equal to that commit, so restored changes
  show as unstaged (staging is not restored).

### Likely secret files

**The list** (`checkpoints::likely_secret`; by name only, any upper or lower case, in any folder) is everything the chat agent
may never read (`agent::denied`) plus a few more names:

| Kind | Names |
|---|---|
| Environment files | `.env`, `.env.*`, `*.env`, `.envrc`; **not** `.env.example`, `.env.sample`, `.env.template` |
| Private keys and key stores | `*.pem`, `*.key`, `*.p8`, `*.p12`, `*.pkcs12`, `*.pfx`, `*.ppk`, `*.jks`, `*.keystore`, `*.kdbx`; `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, also with `.`, `_` or `-` and more after it |
| Credentials files | `credentials`, `.credentials`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.pgpass`, `.htpasswd`, `.vault-token`, `*.kubeconfig`, `client_secret*.json`; `credentials`, `secret`, `secrets`, `service-account` with a data ending (`json yml yaml toml ini xml csv txt properties conf`) |
| Folders | anything in `.ssh`, `.gnupg`, `.aws`, `.docker`, `.kube`, `secrets` |

**Capture.** "Untracked" means neither in the last commit nor staged. Tracked files are captured as they are on disk, secret
or not: git holds them already. A file taken out of git (`git rm --cached .env`) but still in the last commit counts as
untracked. Left-out files are never read by git, not even into an unreferenced object. A checkpoint by hand names them first
and the person chooses **Leave them out** (first choice), **Include them** or **Cancel**; the answer is a list of names, so a
file that appears after the question is left out. Automatic checkpoints always leave them out.

**Restore.** The rule: *a restore never changes or removes a file whose content the safety checkpoint does not hold, and
never removes a likely secret.*

| The likely secret now | In the checkpoint | What a restore does |
|---|---|---|
| Untracked | Left out, or was not there, or an older checkpoint without the record | Nothing |
| Staged or committed since | Left out or not there | Leaves the file as it is (after the restore it is untracked) and says so |
| Untracked or ignored now | There (it was tracked then, or an older checkpoint) | Leaves the file as it is and says so |
| Tracked | There (tracked then too) | Restores it; the safety checkpoint has the present version |
| Not on disk | There | Writes it; nothing can be lost |
| Untracked | **Included** by the person | Restores it, after the safety checkpoint recorded the present version |

The same rule protects ordinary **ignored** files (they are in no checkpoint) and stops git from removing a folder that is in
the way together with ignored or left-out files inside it. The notice after a restore names what was left as it is.

**The safety checkpoint** before a restore leaves likely secrets out like any other. Storing them "to be safe" would put
passwords into git without a question, and is not needed because the restore does not touch them. The one exception is the
last row above: the person already chose to keep that file in this folder's checkpoints, and without a copy the overwrite
could not be undone.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Capturing changes the person's staging area | Private temporary index in the app data folder, deleted after use | CWE-367 |
| Repository settings that run programs | `scm::Repo::open` refuses risky `.git/config`; hooks, fsmonitor, protocols, auto-gc off; no ext diff / textconv | CWE-829, CWE-78 |
| Injected label or branch text | Sent on stdin, cleaned to one line, capped at 200 chars | CWE-88, CWE-117 |
| A password typed into a label | Known secret shapes are masked before the label is written into git | CWE-312 |
| Bad or traversal ids from the webview | `id_ok` allow-list | CWE-20 |
| Git reporting hostile paths during restore | `Workspace::check_rel` then removal through the cap-std root handle; links removed, never followed | CWE-22, CWE-59 |
| Huge untracked trees | 20,000 files, 50 MiB per file, 512 MiB total checked before hashing | CWE-400 |
| Copying secrets into Git storage without the person knowing | Likely secrets left out by name and listed; included only by exact name after a question; automatic checkpoints also opt-in per folder, off on any doubt | CWE-538, CWE-312, NIST CM-7 |
| A secret appears between the question or listing and the capture | git gets an explicit list of files, never "everything" | CWE-367 |
| Losing a file by restoring that no checkpoint holds | Files outside the safety checkpoint are never written over or removed; any doubt about a path counts as "exists" | NIST CP-9, SI-7 |
| Losing work by restoring | Safety checkpoint first; restore needs the person's confirmation in the UI | NIST CP-9, CP-10 |
| A file name with line breaks forges a field of the record | Names are stored as one line of JSON | CWE-117 |
| Temp file planting | Random 64-bit name from the OS CSPRNG | CWE-377 |

Checkpoints that NEXUS took (`refs/nexus/checkpoints/`, the same record) are untrusted text like the IDE's own: ids and object names are
checked, a restore goes through the same steps, and the IDE never writes or removes one.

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
let done = cp.restore(&start.id)?;   // after the person confirms; `done.saved.id` restores the state before
let ask = cp.likely_secrets()?;      // names to show; then cp.create_with("mine", &chosen)?
```

**In the app (2026-12-22):** Source Control › **Checkpoints**. Type an optional label and press **Take checkpoint**. If
new files look like secrets, they are named and **Leave them out** has the keyboard; **Include them** copies them into the
folder's local Git storage. Each checkpoint shows what it left out or includes;
each entry shows its label and time, **Changes** shows the diff from it to the files on disk (as text), and the
restore button asks again (**Yes, restore**) before anything changes; the notice names the safety checkpoint. Shell
commands `checkpoint_list`, `checkpoint_secrets`, `checkpoint_create` (`label`, `include`: names), `checkpoint_diff`, `checkpoint_restore`
(`app/src-tauri/src/checkpoints.rs`) share the Source Control one-git-write-at-a-time flag.

**Automatic checkpoints (2026-12-22, off by default):** tick **Take checkpoints automatically around agent turns** in the
same section. The switch is per folder (`checkpoint_auto_get` / `checkpoint_auto_set`; stored as
`<data_dir>/checkpoint-auto/<folder key>`). When it is on, the IDE takes a checkpoint:
Since 2026-12-26 one is also taken before the changed files of a project come back from the gateway for review (missions).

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

* **Line endings and long paths (fixed 2026-12-22, PC check SHP-PC-1).** Every checkpoint git call now runs with
  `core.autocrlf=false`, `core.safecrlf=false` and `core.longpaths=true`, whatever the person's git settings say. Before,
  Git for Windows' default `core.autocrlf=true` made a restore write LF files back with CRLF, and files with paths over
  260 characters were silently left out. Still true: a `.gitattributes` rule that marks files as text (`text`,
  `text=auto`, `eol=`) is the repository's own choice and converts line endings on capture and restore, as any checkout
  of that repository does. Because checkpoints now store the bytes on disk, "Changes" against a checkpoint taken before
  this fix can show whole files as changed on Windows.
* **Likely secrets are recognised by name only.** A password in `notes.txt` or `config.py` is stored in the local Git
  object database like any untracked, not-ignored file. Add such files to `.gitignore`. Objects of deleted checkpoints stay
  until Git prunes them. This is also why automatic checkpoints are off by default.
* A file with a listed name that is no secret (a public certificate `ca.pem`, code in a folder named `secrets`) is left out
  too while it is untracked, so a checkpoint cannot bring it back. The checkpoint names it; include it by hand or commit it.
* After a restore a key file that an agent created stays on disk; it is named in the notice when git tracked it.
* Checkpoints taken before 2026-12-22 (second change) may hold likely secrets; the list says "From an older version".
  Restoring one is safe. To drop one: `git update-ref -d refs/p2p-ide/checkpoints/<key>/<id>`, then let Git prune.
* A file that changes in the moment between the safety checkpoint and the write is not protected (as with any git command).
* The 50-per-branch limit counts automatic ones too, but beyond 10 they are pruned before the person's own checkpoints.
* While an automatic checkpoint runs, a stage, commit or restore pressed at that moment says git is still busy.
* On a large repository the start checkpoint can miss its 10 seconds; take one by hand before the turn.
* Needs at least one commit (`NoHead` otherwise) and a repository at the workspace root: its own `.git` folder or, since
  2026-12-22, a linked worktree ([agent-worktrees.md](agent-worktrees.md)). Submodule roots are not supported.
* Staging state is not restored; ignored files are never touched; empty folders left by removed files remain.
* A restore moves the branch back; commits made after the checkpoint stay reachable from the safety
  checkpoint and the reflog.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| "This repository has no commit yet" | Make a first commit |
| After a restore every line of a file shows as changed | The checkpoint was taken before the 2026-12-22 line-ending fix, or `.gitattributes` marks the file as text; take a new checkpoint |
| "Too many or too large new files" | Ignore build output or large files in `.gitignore` |
| "Finish or abort the merge ..." | Finish the merge / rebase, then restore |
| "Left as they are now: ..." after a restore | Those files were not saved by any checkpoint, or look like secrets; compare or change them by hand |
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
Likely secrets (2026-12-22): 13 core tests with real git, one per row of the restore table and more: names; nothing stored
(checked in git's object store) by a checkpoint, a diff or the question; left out, then changed, staged or committed; tracked,
then taken out of git, ignored, committed or gone; older checkpoints with and without the file; included, overwritten and
undone; a file or folder in the way; forged names; more than 50 files. Each protection was removed in turn and at least one
test failed every time. 8 ui-smoke checks (named as text, first choice, Cancel, left out, included, record, notice). Run:
[`HistoryTest/runs/2026-12-22_085955Z_ide-app_2d05cb1`](../../HistoryTest/runs/2026-12-22_085955Z_ide-app_2d05cb1/RUN.md) (core 509 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 214 passed, 0 failed).
Not tested: the shell's 10-second wait and background threads (compiled and clippy-clean only).

Windows fixes of 2026-12-22 (PC checks SHP-PC-1 and SHP-PC-2), full ci.yml replay on Linux: [`HistoryTest/runs/2026-12-22_093539Z_ide-app_5dfdf32`](../../HistoryTest/runs/2026-12-22_093539Z_ide-app_5dfdf32/RUN.md). The second recheck on a Windows PC at 8e9cdf3 (2026-12-22) passed: [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), section 7.
