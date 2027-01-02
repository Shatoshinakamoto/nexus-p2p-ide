# ADE board and extension detail (hybrid IDE + ADE, batch 1)

* **Status:** HX-1 and HX-5 (core) built 2026-12-08; HX-3, HX-4 and HX-6 (window) built the same day. The Agent
  workspace is **off by default**: the person turns it on in its own view (activity bar, "Agent workspace (opt-in)").
  Requested by Pheonix 2026-12-08. Plan: [roadmap/HYBRID-IDE-ADE-PLAN.md](../roadmap/HYBRID-IDE-ADE-PLAN.md).
* **Added 2026-12-26:** files on cards that must be clean (OMS-I3, [sheets-and-checkers.md](sheets-and-checkers.md)) and
  spec-change cards (OMS-I4, section 4a).
* **2026-12-26:** board record `ade/v2` (FQK-42), secret check (FQK-13), hand-off folders
  ([project-handoff.md](project-handoff.md)).
* **Code:** `core/src/ade_spec.rs` and `app/src/components/SpecCard.tsx` (spec cards), `core/src/ade.rs` (board, ```ade reply blocks), `core/src/ext_detail.rs` (Open VSX detail record),
  `core/src/workspace.rs` (`Workspace::key`), `app/src-tauri/src/ade.rs` (commands), `app/src/components/AgentWorkspaceView.tsx`,
  `app/src/components/ExtDetailPanel.tsx`, the "Apply to Agent workspace" button in `ChatView.tsx`, `ipc.ts`. Both are separate files; remove
  the two `pub mod` lines in `core/src/lib.rs` to remove the features.

## 1. Overview
**ADE board.** A per-workspace board of goals, plans, todos and notes with validation checks, so agents' work is
planned and verified next to the code. A model may add and move items but cannot finish work without evidence or
approve anything. Schema `ade/v2` maps one-to-one onto NEXUS Develop's records ([develop-parity-contract.md](develop-parity-contract.md)).
A board saved as `ade/v1` loads as before and is written as `ade/v2` with its next change; an older IDE then refuses it.
**Extension detail.** One public extension's licence, categories, rating, publisher, links, dependencies and
proposed-API flag from Open VSX, as plain text, before the person installs it.

## 2. How it works
```mermaid
flowchart LR
  P[Person] -->|actor=person| A[ade::apply]
  M[Model reply / tool] -->|actor=model| A
  A -->|validate caps, enums, ids| S[(store: ade/ID.json, atomic, 0600)]
  A --> L[activity log]
  C[checkRecord by person] --> E{every linked check passed with the approved digest?}
  E -- yes --> D[done]
  E -- no --> R[review]
```
Actions: `itemAdd`, `itemMove`, `itemLinkCheck`, `itemRemove` (person), `checkRemove` (person), `noteAdd`,
`checkAdd`, `checkApprove` (person), `checkRecord` (person), `instructionsSet` (person), `developLink` (person: the NEXUS
project the board is shared with), `itemLinkFile`, `itemUnlinkFile` (person), `fileWritten` (person; puts a file on the one
card in focus), `specSet`, `specTaskAdd`, `specTaskSet`, `specDecide`, `specArchive` (person). Each action bumps `rev` and appends to a 200-entry log.

`ade/v2` adds to every item, check and note: `rev` (goes up with each change), `changed` (when, 0 = never), `origin`
(the file it was imported from) and `held` (NEXUS fields this board has no column for, at most 256 KiB). The board adds
`deleted` (what was removed: id, kind, time and revision, not the text; the newest 2,000) and `develop_project`.

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| A model marks unverified work done | `done` needs every linked check to have passed with the digest the person approved; else `review` | NIST SA-11 |
| A model marks a broken file as finished work | an item with linked files is `done` only when the saved files have no problems; the core reads them itself | NIST SA-11 |
| The record of a decision is rewritten later | decisions are numbered and only added; an archived card refuses every change; only the person can take it off the board, by hand, and no import can; "built" needs all tasks, checks and files | NIST AU-10, CWE-345 |
| An import brings approvals or hidden records | only the person imports; approvals and results never come in; the whole board is validated or nothing is taken | NIST AC-3, CWE-20, CWE-345 |
| A model swaps an approved command | Approval and result are bound to SHA-256 of argv (length-prefixed) + workdir; any change no longer matches | CWE-284, CWE-345 |
| A model vouches for a licence it guessed | model credits are unconfirmed until the person confirms; links https-only, shown as text | NIST SA-4, CWE-601 |
| A model plants standing instructions | `instructionsSet`, approve, record, remove (items and checks) are person-only; model summaries print ids, titles and states only | CWE-862, OWASP LLM01 |
| Injection through titles | one line, no control or bidi characters, capped; closed enums; ids 16 hex | CWE-20, CWE-117, ASVS V5.1 |
| Path traversal by workspace id | id must pass `store::id_ok` before it names a file | CWE-22 |
| A password or key in a title, text, note or command is stored and later sent to a model | the whole change is refused, for the person and for a model, with a fixed message that does not repeat it (known shapes only) | CWE-312, CWE-532 |
| Two windows change one board | load, change and save run under one file lock | CWE-362, CWE-367 |
| Disk and memory exhaustion | caps: 2,000 items, 500 checks, 2,000 notes, 16 MiB file; a board that could not be read back is not saved | CWE-400, CWE-770 |
| Tampered or damaged file | read with size cap, links refused, re-validated; damaged file is an error, never replaced | CWE-59, CWE-345 |
| Registry text attacks (detail) | name allow-list, https link filter (no credentials, no `javascript:`), text cleaned and capped | CWE-79, CWE-601, CWE-918 |
| Marketplace terms | only open-vsx.org is contacted; the Visual Studio Marketplace is never used | licence compliance |
Formal compliance with any framework needs an assessment; these are the controls this code applies.

## 4. How to use it
1. Open a folder, click **Agent workspace (opt-in)** in the activity bar, then **Turn on Agent workspace**.
2. Add goals, plans or todos; move them between **Today's focus**, **Queue**, **Needs your review** and **Done**.
3. Add a check (name + command, split on spaces exactly as shown, no shell). **Approve this command**, then click
   **Run (…)**: it runs on the runner chosen in Run and test (gateway sandbox, local sandbox or container) and records
   pass or fail with the digest of the command that ran (HX-10). **Record pass/fail** stays for checks you run
   elsewhere. Link the check to an item; the item can be done only after a pass.
4. In Agent chat, ask the assistant to plan with blocks like
   ` ```ade {"action":"itemAdd","kind":"todo","title":"fix parser"} ``` `. Under its reply, click **Apply to Agent
   workspace**; the blocks run as the model (at most 8 per reply, 8 KiB each), so approvals, recording, removal and
   instructions are refused.
5. **Credits** (HX-11): record what the work borrowed, its licence as the source states it and an optional https link.
   The assistant can add credits with ` ```ade {"action":"creditAdd","what":"…","licence":"MIT"} ``` `; its entries stay
   "not confirmed" until you click **Confirm** (a model cannot vouch for a licence). The project-wide list is
   [CREDITS.md](../../CREDITS.md).
6. Extensions: click the (i) button on a search result to see its licence, publisher, rating, dependencies and links
   before installing. Links are shown as text to copy, never opened by the view.

### 4a. Spec-change cards
Pick **Spec change** as the kind when you add a card. It holds the proposal (why), the change to the specification, tasks
and numbered decisions (D1, D2, ...). The assistant can propose such a card, and later changes to it by its id; you apply or drop them. It ends in one of two ways,
and then it can only be read:
- **Archive as built:** needs every task ticked, every linked check passed and every linked file clean.
- **Archive as superseded:** always possible, with the card that replaces it if there is one.

Limits: 100 tasks and 100 decisions per card, 16 KiB each for proposal and change, 2,000 characters per decision.

**Import:** cards and linked files travel with a hand-off folder and with an export file. No import changes or deletes an archived card, and one that the file calls built arrives open in Review: a file cannot vouch for finished work ([develop-parity-contract.md](develop-parity-contract.md)).

Tauri commands: `ade_get()`, `ade_act(action, payload)` (person), `ade_apply_reply(reply)` (model, reply ≤ 256 KiB),
`ade_check_run(id, runner, image)` (person; refuses an unapproved command), `ade_export_develop(project_id)`,
`ext_detail(namespace, name)`. Board file: `<app data>/ade/<16-hex folder key>.json`. Setting: browser storage key
`p2pide.agentWorkspace` = `on` (absent = off).

Core API:
```rust
let store = p2p_ide_core::ade::AdeStore::new(app_data.join("ade"));
let (out, rev) = store.act(&workspace_id, Actor::Model, "itemAdd", &json!({"kind":"todo","title":"fix parser"}))?;
let d = p2p_ide_core::ext_detail::fetch(&real_get(), "dracula-theme", "theme-dracula")?;
```
## 5. Dependencies
None new (serde, serde_json, sha2 already locked). CVE check: no dependency changed in this batch; lockfile audit of
2026-12-05 stands. Re-run `cargo audit` (HX-18).
## 6. Limitations and known risks
The titles of the board and the standing instructions go to the model with each message that has Tools on while the view is on.
A password or key of a known form in a board from before 2026-12-26 is masked there.
Removing an item or a check takes two clicks. An item with a check that has not passed says so when you press Done.

A check runs with Run and test's limits (10 to 300 s, no network, snapshot of the folder). The folder key is a hash
of the folder path, so moving a folder starts a new board. Review is only as good as the
person's review. Extension licences are shown, not interpreted.
## 7. Troubleshooting
`that looks like it holds a password or key, so it was not saved; leave it out`: name the place where the secret is kept instead,
for example `$TOKEN`. `another window is changing this board; try again`: it held the lock for more than 3 seconds.
`that value is not allowed`: a field failed validation (length, control character, bad id). `only the person can do that`:
the action is person-only. `this card has open tasks`: tick them, or archive the card as superseded. `this card is archived`: start a new one.
`a saved file is damaged`: the board file failed validation; move it aside to start fresh.
## 8. Test evidence
See the changelog entry of 2026-12-08 for the `HistoryTest/runs/...ade...` folder, and the entry of 2026-12-26 for
`ade/v2`, the secret check and the lock.
