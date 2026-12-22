# Rewind and fork (SHP-9)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-9 (IDE half). Code:
`core/src/rewind_fork.rs`, the checkpoint link in `core/src/agent_turn.rs` (`TurnCheckpoint`), `core/src/checkpoints.rs`
(`auto_held`) and `core/src/chats.rs` (`ChatMessage.checkpoint`, `ChatStore::guard`), shell
`app/src-tauri/src/rewind.rs`, view `app/src/components/RewindFork.tsx` inside `ChatView.tsx`. Idea credited to Sheprd
(Apache-2.0, behaviour read from its docs, no code copied; see `CREDITS.md`).

## 1. Overview

Two things a person wants after an agent turn went the wrong way, or went well enough to try a second idea:

* **Rewind.** Cut a stopped chat back to just before one of your prompts. The prompt and everything after it leave the
  conversation, and the prompt text goes back into the message box. If you tick the box and type `rewind files`, the
  files go back too, to the [checkpoint](turn-checkpoints.md) that was taken when that turn started.
* **Fork.** Start from one of the assistant's answers in a new [agent worktree](agent-worktrees.md). A new chat there
  begins with an excerpt of the conversation up to that answer. You see the excerpt and can edit it before it is used.

A fork never runs a tool again. The excerpt is text only: a tool step is one line with the tool's name and target, as the
chat already showed it.

## 2. How it works

```mermaid
flowchart TD
  T[Agent turn starts] -->|automatic checkpoints on| C[checkpoint id kept for the turn]
  C --> S[chat saved: id stored on that prompt]
  S --> R{Rewind to this prompt}
  R -->|box not ticked| CUT[conversation cut and saved]
  R -->|box ticked + typed words| RES[Checkpoints::restore: safety checkpoint, then files]
  RES --> CUT
  CUT --> U[removed messages kept in memory: Put them back]
  S --> F{Fork from an answer}
  F --> E[excerpt drafted, text only, capped]
  E --> P[person reviews and edits]
  P --> W[new worktree + new chat with the excerpt]
```

**The link between a turn and its checkpoint.** When an Agent turn (Tools on) starts and automatic checkpoints are
switched on for the folder, the shell takes the start checkpoint as before. Its id is now kept
(`agent_turn::TurnCheckpoint`), and the chat view stores it on that turn's prompt (`messages[].checkpoint` in the chat
file). When nothing changed since the newest checkpoint, no new one is taken and the turn is linked to that newest one,
which holds exactly the same files. A turn that is refused before it starts, or whose checkpoint came too late, has no
link.

**Rewind** (`rewind_fork::rewind`):

1. Refused while an answer is coming in. The command holds the same one-turn-at-a-time flag as a turn.
2. The chat is loaded from the history by id under the chat's file lock. The position must name one of your prompts.
3. With the files box: the typed words are compared in the core, then the existing checkpoint restore runs. It first
   saves the current state as a checkpoint, refuses on another branch or during a merge or rebase, moves the branch back
   to the commit of the checkpoint, and writes only files that checkpoint holds.
4. Only then is the cut conversation saved. If the restore is refused, the conversation stays as it was.
5. The chat as it was before stays in the app's memory. **Put them back** restores the messages as long as the chat was
   not changed since (no new message, no second rewind) and the app was not closed.

**When the files box is greyed out,** the panel says why: no checkpoint was taken for that turn (automatic checkpoints are
off by default, and plain chat takes none), the checkpoint is gone (only the newest are kept), it was taken on another
branch, or the folder is not a Git repository.

**Fork** (`rewind_fork::excerpt`, `clean_excerpt`, `fork`):

1. The draft holds the messages up to and including the chosen answer. Speaker lines start with `--- You`,
   `--- Assistant` or `--- Tool step (not run again): <name> <target>`. Error lines are left out. One message is cut at
   8 KiB; when the whole is over 32 KiB the oldest messages are left out and the draft says how many.
2. You edit the text and give the agent a name. The size is counted in bytes and the button is off when it is too long.
3. The core checks the edited text again (size first, control characters dropped, likely secrets masked), makes the
   worktree on branch `agent/<name>` at the last commit, and saves one new chat in that worktree's history. Its first
   message is a fixed header ("Below is an excerpt of an earlier conversation, as text only. ...") and your text.
4. **Open the fork** opens the worktree and shows that chat. Nothing is sent to a model until you write a prompt there.
5. Text you had typed but not sent does not come along. On every change of folder the message box is emptied and the
   text is kept in memory; a bar above the message box ("Text you had not sent in the folder before is kept") offers
   **Put it in the message box** and **Discard**. The kept text stays until you choose, also when you change folder
   again, and is gone when the app closes.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Files changed by a slip of the mouse | Files go back only with the box ticked AND the words `rewind files` typed; the core compares the words itself, not only the UI | CWE-693, NIST CP-10 |
| Losing work in a restore | Only the existing `Checkpoints::restore` changes files: safety checkpoint first, never a file the checkpoint does not hold, never a likely secret file | NIST CP-9, CP-10 |
| A rewind or fork racing a running turn | Each command takes the chat's one-turn-at-a-time flag; a restore and a new worktree also take Source Control's one-git-write flag | CWE-362, CWE-367 |
| Two IDE windows cutting the same chat | Load-cut-save holds an OS file lock beside the chat file (`ChatStore::guard`) | CWE-362 |
| A forged or stale position or id from the webview | The chat is loaded from the store by id (16 hex); the position must name a prompt (rewind) or an answer with text (fork); nothing from the webview's copy of the chat is used | CWE-20, CWE-129, CWE-73 |
| A checkpoint link that names something else | Stored and loaded only when it has the checkpoint id format and sits on a prompt; a chat file with any other link is refused | CWE-20 |
| A checkpoint of another branch | Refused by the restore; the conversation is then not cut either | NIST CP-10 |
| Replaying tool calls in a fork | The excerpt is text. Tool steps are one line of name and target; no arguments, no results; nothing is run and nothing is sent to a model by the fork | OWASP LLM06 |
| Text in an answer posing as another speaker in the excerpt | A speaker line starts with `--- `; a line of message text that starts with `---` gets a space in front | CWE-116, OWASP LLM01 |
| An oversized excerpt | 32 KiB cap, checked on the raw input before anything else, in the shell and in the core; refused, never silently cut | CWE-400, CWE-770 |
| Secrets carried into the new chat | The excerpt passes the secret redactor before it is stored (best effort, by shape) | CWE-312, CWE-532 |
| Markup in prompts, labels or file names | React renders them as text; the excerpt is a textarea value | CWE-79 |
| A refused fork leaving things behind | Everything is checked before the worktree is made | CWE-459 |
| Unsent text for one chat sent in another | A change of folder empties the message box; the text is kept in memory (100,000 characters at most), never sent or stored, and comes back only when the person asks | CWE-449, CWE-770 |

No agent tool reaches these commands. Audit words: `chat-rewind rewound | rewound_with_files | undone | refused`,
`chat-fork created | refused`. Following these standards does not make the product certified; that needs an assessment.

## 4. How to use it

1. To be able to put files back later, switch on **Take checkpoints automatically around agent turns** for the folder (Source Control ›
   Checkpoints). It is off by default.
2. **Rewind:** when no answer is coming in, press **Rewind** on one of your prompts. Read what will be removed. Leave the
   box unticked to change the conversation only. To put the files back as well, tick the box, read the warning, type
   `rewind files` and press **Rewind and put files back**. The state from before is saved as a checkpoint named
   "before restore of ..." under Source Control › Checkpoints.
3. **Put them back** (the bar above the message box) restores the removed messages. It does not change files.
4. **Fork:** press **Fork** on an answer. Type an agent name, read and edit the excerpt, press **Create fork**, then
   **Open the fork** or **Stay here**. Save or close changed files before you open it. If you had typed a message
   without sending it, the fork's message box is empty and a bar offers the text back.

```rust
use p2p_ide_core::rewind_fork::{self, FilesRequest, CONFIRM_WORDS};
let pre = rewind_fork::preview(&chat, index, Some((&ws, &data_dir)))?;      // what would happen, and why files may not
let files = Some(FilesRequest { ws: &ws, data_dir: &data_dir, confirm: CONFIRM_WORDS });
let (done, undo) = rewind_fork::rewind(&store, &chat.id, index, files, false)?;
rewind_fork::undo(&store, &undo, false)?;                                   // conversation only
let draft = rewind_fork::excerpt(&chat, answer_index)?;                     // show draft.text to the person
let forked = rewind_fork::fork(&ws, &data_dir, &chat, answer_index, "builder", &edited_text, false)?;
```

Shell commands: `chat_turn_checkpoint()`, `chat_rewind_preview(chatId, index)`,
`chat_rewind(chatId, index, restoreFiles, confirm)`, `chat_rewind_undo(chatId)`, `chat_fork_preview(chatId, index)`,
`chat_fork(chatId, index, agent, excerpt)`.

## 5. Dependencies

No new dependency. Uses the person's own `git` through the existing checkpoint and worktree code (tested with 2.43.0)
and crates already in `core/Cargo.lock` (`serde`, `serde_json`, `sha2`). No lockfile changed, so no new CVE check was
needed (2026-12-22).

## 6. Limitations and known risks

* **Files need a checkpoint.** Without the automatic checkpoint switch, or for a plain chat turn, the files cannot be put
  back with a rewind. Older chats have no links.
* **A restore is for the whole folder,** not only the files the agent changed: your own later edits and later commits on
  the branch go back too (the safety checkpoint keeps them). Ignored files and likely secret files stay as they are.
* **Open editor tabs** are not reloaded after a restore; a tab with old text gets the usual "changed on disk" warning when
  you save.
* **Changes still waiting for review** stay in the list after a rewind. After a restore, accepting one is refused when its
  file no longer matches.
* **Undo is for the session and one step deep:** the newest rewind only, lost when the app closes. It never changes files.
* **A fork starts at the last commit.** Uncommitted changes and the files as they were at that answer are not carried.
  To fork from an older state, rewind with files first, commit, then fork.
* **Unsent text is kept in memory only.** The text that was in the message box when the folder changed is offered back
  until you take or discard it; it is lost when the app closes, and beyond 100,000 characters the oldest part goes.
* **The excerpt is still untrusted text for the next model.** It can carry instructions an earlier answer contained. Read
  it before you create the fork; the header tells the model that no tool was run again.
* **The new chat begins with a message of yours and no answer.** Your first prompt there follows it directly; a few
  strict model servers want user and assistant messages to alternate. If the first turn is refused, paste the excerpt
  into your prompt instead.
* Chats saved with this version carry `checkpoint` on some messages; an older build of the IDE does not open such a chat.
* The file lock covers rewinds and undos. A plain save of the same chat from a second window at the same instant can
  still win over a rewind (as two windows saving one chat always could).
* Not tested on macOS. Windows: PC check SHP-PC-5 passed at 8e9cdf3 (section 8). The engine half of SHP-9 is open.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| "an answer is still coming in; stop it first" | Press **Stop**, then rewind or fork |
| The files box is grey | Read the line under it; switch on automatic checkpoints for later turns |
| "type "rewind files" to put the files back" | Type exactly those two words, or untick the box |
| "the checkpoint of that turn was taken on another branch" | Check out that branch, then rewind again |
| "Finish or abort the merge, rebase, cherry-pick or revert first." | Do that with git, then rewind again |
| "the chat changed after the rewind" | The removed messages are gone for good; nothing was overwritten |
| "the excerpt is larger than 32 KiB" | Shorten the excerpt |
| "that branch already exists" | Use another agent name |
| "the files were put back, but the conversation could not be saved" | The disk may be full; the state before is in the newest checkpoint |

## 8. Test evidence

`core/src/rewind_fork.rs` has 13 unit tests with the real git and temporary repositories: positions out of range and on
the wrong kind of message; refusal while a turn runs; hostile chat ids; hostile checkpoint links in memory and in a chat
file on disk; no restore without the typed words; restore through the checkpoint with an ignored file and a `.env` left
alone and the safety checkpoint usable; a checkpoint of another branch and a missing one (conversation not cut); the
reasons of the files option; the turn link for a new, an unchanged and a cancelled checkpoint; excerpt as text with
speaker lines that cannot be forged; caps on long conversations and on one huge message; oversized, empty and
control-character excerpts; a fork that makes one worktree and one chat with only the reviewed text; refused forks that
leave nothing behind. `core/src/agent_turn.rs` has one more test for the link. ui-smoke has 14 SHP-9 checks.
Full ci.yml replay on the tree as pushed (core 569 passed, 0 failed, 6 ignored; webview unit 23; ui-smoke 262 passed,
0 failed; shell lint clean; Linux only): [`HistoryTest/runs/2026-12-22_100426Z_ide-app_c3bb91d`](../../HistoryTest/runs/2026-12-22_100426Z_ide-app_c3bb91d/RUN.md). The run before the
rebase onto repository memory: [`HistoryTest/runs/2026-12-22_100056Z_ide-app_8fac7e8`](../../HistoryTest/runs/2026-12-22_100056Z_ide-app_8fac7e8/RUN.md).

PC check SHP-PC-5 on Windows (2026-12-22, at 8e9cdf3) passed: files came back byte for byte, the fork was made on its
own branch and nothing was sent. It found that unsent text rode into the fork's chat. The fix has three more ui-smoke
checks (17 SHP-9 checks now; with the fix taken out the first of them fails): [`HistoryTest/runs/2026-12-22_133044Z_ide-app_8f42aef`](../../HistoryTest/runs/2026-12-22_133044Z_ide-app_8f42aef/RUN.md)
(core 572 passed, 0 failed, 6 ignored; webview unit 23; ui-smoke 272 passed, 0 failed; Linux only, PC recheck pending).
