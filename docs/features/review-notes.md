# Review notes into one prompt (SHP-6)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-6. Code: `core/src/review_notes.rs`.
Idea credited to Sheprd's review notes (Apache-2.0, behaviour read from its docs, no code copied; see `CREDITS.md`).

## 1. Overview

When an agent writes code faster than a person can review it, review is the bottleneck. The person leaves short notes
beside diff lines (or on a whole file) while reading, then sends them all to the agent as **one prompt**. Later sends
carry only new or edited notes, so the agent is not told the same thing twice.

## 2. How it works

```mermaid
stateDiagram-v2
  [*] --> New: add note
  New --> Sent: Send (agent idle)
  New --> Pending: Send (agent busy)
  Pending --> New: Withdraw
  Pending --> Sent: agent takes the batch
  Sent --> Edited: edit text
  Edited --> Sent: Send
  Sent --> [*]: Clear sent
```

* `Review::add(path, line, side, quote, text)` numbers notes from 1 and never reuses a number.
* `to_send()` is every new or edited note; when all were sent and none edited it is every note ("Resend all").
  `send_label()` gives the button text: `Send to agent`, `Send 2 new` or `Resend all`.
* `prompt(checkout)` writes one header, then per note `N. path:line (added line)`, the quoted line in a fenced `text`
  block, and `Note: ...`.
* `delivery(AgentState)`: idle -> send now; busy -> hold as a withdrawable batch (`pending`) until `deliver_pending`;
  no agent, or agent asking the person a question -> copy only (nothing is typed into the pane, nothing marked sent).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A file line written by an agent closes the code block and poses as the person's instruction | Quote flattened to one line; fence longer than any backtick run in it; header says the quote is file text, not an instruction | OWASP LLM01, CWE-74 |
| A review batch is taken as the answer to an agent's permission question | Never delivered while the agent asks the person; copy only | NIST AC-3 |
| Path tricks in a note | Plain-component allow-list: no absolute, `.`/`..`, empty part, `\`, `:` or control character | CWE-22, CWE-73 |
| Control characters / log or prompt forging | Control characters dropped (newline and tab kept in notes) | CWE-117, CWE-20 |
| Oversized reviews | 200 notes, 4,000 chars per note, 500-char quotes, 1 KiB paths, 256 KiB prompt | CWE-400 |
| Error details leaking | Fixed error messages | CWE-209 |

The checkout name in the header is the folder's display name, never its full path (CWE-200).

## 4. How to use it

```rust
use p2p_ide_core::review_notes::{delivery, AgentState, Review, Side};
let mut r = Review::new();
r.add("src/login.rs", Some(42), Side::Added, "    if tries > 5 {", "Use the config limit, not 5.")?;
r.add("tests/login.rs", None, Side::File, "", "Add a test for the lockout.")?;
let prompt = r.send("acme-api", delivery(AgentState::Idle))?; // type `prompt` into the agent pane
```

**In the app (2026-12-22):** open any diff (a proposed change from Agent chat › Changes, or a file in Source
Control). A **Review notes** panel sits beside it. Click a line of the diff to pick it (left side: removed lines;
right side: added or unchanged lines), or type a line number (empty means the whole file), write the note and press
**Add note**. Notes are numbered and listed with the quoted line; each can be edited or removed, and **Clear sent**
drops sent, unedited ones. The send button carries the core's label (**Send to agent**, **Send 2 new**, **Resend
all**). The shell keeps one `Review` per open folder (`AppState::review`, emptied when another folder opens) and
decides delivery from what it knows about the chat (`app/src-tauri/src/review.rs`):

| Agent chat state | Delivery | What happens |
|---|---|---|
| idle | `now` | The prompt goes into the Agent chat's message box; nothing is sent until the person presses Send |
| an answer is coming in | `when_idle` | The batch is held: **Withdraw** it to edit, or **Put in chat** once the answer finished |
| an approval card waits for the person | `copy_only` | Not typed anywhere; the prompt is shown as text with **Copy** |

Commands: `review_notes_list`, `review_note_add`, `review_note_edit`, `review_note_remove`,
`review_notes_clear_sent`, `review_notes_send`, `review_notes_delivered`, `review_notes_withdraw`. Notes, quotes and
the prompt are rendered as React text (CWE-79).

## 5. Dependencies

None new (std, serde already in the crate). No CVE check needed for new packages; `cargo audit` is part of the
supply-chain CI job.

## 6. Limitations & known risks

* Line numbers refer to the diff the person read; if the agent edits the file again before reading the notes, a line
  may have moved. The quoted line is there so the agent can find it.
* The fence stops the quote from closing the block; it cannot stop a model from being persuaded by text inside it.
  Agent tool calls still go through the normal approvals.
* The IDE has one chat agent per window, so "the agent" is that chat. Notes are not typed into a running turn: the
  person sends the box. Notes live in memory for the window and are lost when the app closes or another folder opens.
* The NEXUS engine and TandemForge ports are still open (plan row stays `[~]`).

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| "Notes are waiting for the agent. Withdraw them to edit." | A batch is pending for a busy agent; withdraw, edit, send again |
| "There are no new or edited notes to send." | The review is empty |
| "That is not a file of this folder." | The path failed the allow-list, or a line note had no line |

## 8. Test evidence

`core/src/review_notes.rs` tests (5). Run folder: [`HistoryTest/runs/2026-12-22_035640Z_ide-core_83f4d17`](../../HistoryTest/runs/2026-12-22_035640Z_ide-core_83f4d17/RUN.md).

UI (2026-12-22): 7 ui-smoke checks (a click on a changed line picks it; the note carries path, line, side and quoted
line; notes render as text; Send puts one prompt in the chat box and sends nothing; Resend all after a send;
copy-only while the agent waits on the person; a held batch can be withdrawn); full ci.yml replay: [`HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284`](../../HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284/RUN.md)
(ui-smoke 194 passed, 0 failed).
