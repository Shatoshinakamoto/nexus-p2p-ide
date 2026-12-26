# Project hand-off with NEXUS (folder format `nexus-handoff/v1`, board format `develop-export/v2`)

* **Status:** built 2026-12-26, plan rows FQK-6, FQK-8 and FQK-42 (IDE side). Off by default: it is part of the opt-in
  Agent workspace. **Not tested on Windows or macOS yet**, and not yet tried with a real NEXUS Desktop on the other
  side (section 6).
* **Code:** `core/src/develop_exchange.rs` (documents and merging), `core/src/handoff.rs` (the folder),
  `core/src/secret_redactor.rs` (`redact_export`), `app/src-tauri/src/exchange.rs` (commands),
  `app/src/components/HandoffPanel.tsx`.
* **Licence of this page:** Apache-2.0 like the repository, so any program may write a reader for the format.

## 1. Overview
The Agent workspace board and NEXUS Desktop's Develop tab hold the same kinds of records under the same ids. Before this,
the IDE could only show its board as text to copy ([develop-parity-contract.md](develop-parity-contract.md)). Now the
person can write the board as a folder of plain files and open one that NEXUS wrote. There is no server, no account
and no network. Nothing is written or changed before the person has seen it.

## 2. How it works
```mermaid
flowchart LR
  B[(board ade/v2)] -->|export_v2 + scrub| P[preview: every file, what was masked]
  P -->|person writes| F[/name.nexus-handoff/]
  G[/folder or .json from NEXUS/] -->|names, sizes, SHA-256, schema| D[document]
  D -->|import on a copy| Q[preview: new, different, deleted]
  Q -->|person picks and imports| B
```

### The folder
`<name>.nexus-handoff/`, where `<name>` is 1 to 64 of `a-z`, `0-9` and `-`:

| File | Content | Written by the IDE | Read by the IDE |
|---|---|---|---|
| `manifest.json` | `schema` (`nexus-handoff/v1`), `files` (`path`, `sha256`, `bytes` of every other file), `redactionCounts` (rule name to number) | yes | yes |
| `board.json` | the board as `develop-export/v2` | yes | yes |
| `HANDOFF.md` | one page for people: what this is, how many records, what is not in it | yes | checked only |
| `memory/<name>.md` | project memory: `README`, `PROJECT-INSTRUCTIONS`, `STANDING-RULES`, `MEMORY` or a lowercase name that is no Windows device name | no | checked, **not imported**; the count is shown |
| `plans/it_<16 hex>.md` | one plan for a task | no | checked, **not imported**; the count is shown |

Limits: 250 files, 256 KiB per file, 4 MiB together, 2,000 records. A larger board cannot be handed off as a folder.

### The board document
`{"schema": "develop-export/v2", "from", "projectId", "checks", "items", "notes", "tombstones"}`. The field mapping is in
[develop-parity-contract.md](develop-parity-contract.md). Three things are new against v1:
* **Revision** (`rev`): a number per record that goes up with every change.
* **Tombstones:** `{id, projectId, kind, deletedAt, rev}` for each deleted record, so an old copy cannot bring it back.
  The title is not kept. The newest 300 are written; the board remembers 2,000.
* **Held fields.** Each app has fields the other one cannot show. This board has no column for `triage`, `blocked` and
  `cancelled` and does not know priority, dependencies, checklist, milestone, parent, thread links or note sources. It
  keeps such fields with the record, exactly as they came, and sends them back unchanged. The card says so, for
  example "in NEXUS: blocked". Links to an item that was deleted go with it.

A held field that the format names must keep the format's limits: `priority` 0 to 3, `order` within plus or minus 10^12,
`timeoutSecs` 1 to 3,600, `source` one of four words, lists of at most 64, ids of two letters, `_` and 16 hex digits,
`milestone` one line of at most 120 characters, checklist lines of 1 to 200 characters, `sources` only `http` or `https` links.
Fields that the format does not name may take 64 KiB per record.

A board from an older version can hold text that the format does not allow. On the way out the characters that NEXUS refuses are
taken out (control characters, direction marks, Unicode line ends), `a//b` becomes `a/b`, and an empty title becomes `(no title)`.
The board itself stays as it is. New text on the board follows the same rules.

Text that is masked on the way out (section 3) stays within the format's limits: it is cut if the mask made it too long, a
source link with a masked part is left out, and a masked work folder becomes `masked-folder`. So does a work folder whose name
says that it holds keys (`.ssh`, `credentials` and the like), because NEXUS refuses the whole file for one.

### What an import does
| In the file | Here | Result |
|---|---|---|
| a new record | | added; its author is `imported` (or `model`), its origin the file name and the day |
| the same record | same | nothing |
| a different record | present | both versions are shown; it stays as it is until the person picks one |
| text that this computer masked when it wrote the hand-off | present | counts as unchanged; the real text stays |
| a field left out (never the title or the command) | present | stays as it is |
| deleted | present, not changed since | listed; deleted only when the person ticks it |
| deleted | changed here since | stays, and the preview says so |
| an old copy | deleted here | stays deleted |
| something that looks like a password or key | | masked before it is shown or saved; the preview names the records |
| an item marked `done` | new | arrives as `review` |
| a spec change archived as built | new | arrives open in `review`; the preview shows the whole card and says so |
| a spec change archived as superseded | new | stays archived |
| a deletion of an archived card | present | stays; only the person removes it, on the board |
| a changed title, detail or check list | `done` here | goes back to `review` when the person takes NEXUS's version |
| a changed command | approved here | loses its approval and its result; `done` items that use it go back to `review` |

A file is imported completely or not at all. Older `develop-export/v1` files still import; what they do not hold stays as
it is here.

## 3. How it is secure
Trust boundary: the picked folder or file is untrusted, whoever wrote it.

| Threat | Control | Standard |
|---|---|---|
| A folder that reaches outside itself: `..`, absolute paths, links, junctions | the folder is opened once and read through that handle; file names must be on a fixed list; links and Windows reparse points refuse the folder | CWE-22, CWE-59, CWE-367 |
| Unlisted, damaged or swapped files | every file must be in the manifest with its size and SHA-256. The manifest is not signed: this finds damage, not tampering | NIST SI-7 |
| Exhaustion: huge files, many records, deep nesting | caps on files, bytes, records (2,000), text, held size (256 KiB, 64 KiB of it for fields the format does not name) and depth (8) | CWE-400, CWE-770 |
| Imported text passes as the person's work, or as finished or approved | author, origin, `done`, approvals and results are never taken from the file | OWASP LLM01, NIST AC-6, CWE-345 |
| A silent overwrite or deletion | the person picks a version per record and ticks each deletion; the import is refused when the board changed since the preview | CWE-362, CWE-367 |
| Secrets or personal data leave with the export | known secret shapes, home and drive paths, e-mail addresses, private addresses and host names, and this computer's user and host name are masked and counted; the person reads the exact files first | CWE-200, CWE-201 |
| Secrets arrive with an import | a known secret shape is masked before the record is read, compared or shown, and the preview names the record | CWE-312, CWE-532 |
| Hidden or misleading text | control and direction-changing characters are refused; the window shows text only | CWE-117, CWE-79 |
| A command that runs by itself | an imported check is never approved; a model never sees or starts an import | CWE-862, NIST AC-3 |

Approvals, check results, instructions for agents, repository notes, credits, chats, keys and settings are not in the
folder. Following these controls is not a certification; formal compliance needs an assessment.

## 4. How to use it
**Give the board to NEXUS**
1. **Agent workspace** > **Hand-off folder**: type the NEXUS project id (`pj_` and 16 characters; NEXUS Desktop shows
   it). The board remembers it.
2. **Look at the hand-off.** Open each file and read it. The line above says what was masked.
3. Type a name, for example `sprint-12`, and choose **Write it to a folder…**. You get `sprint-12.nexus-handoff`.

**Take a board from NEXUS**
1. **Open a hand-off folder…** (or **Open an export file…** for a single `.json`).
2. Read what is new. For each different record choose **Keep mine** or **Take NEXUS's**. Tick the deletions you agree with.
3. **Import.** What you did not decide stays as it is and is asked again next time.

Commands for the window (only bound to clicks): `ade_handoff_preview(project_id)`, `ade_handoff_write(name)`,
`ade_import_open(folder)`, `ade_import_apply(choices)`.

## 5. Dependencies
No new package. `serde_json` got its own feature `float_roundtrip`, so numbers another app holds come back exactly. The
lockfiles did not change. `cargo audit` result: see the changelog entry of 2026-12-26.

## 6. Limitations and known risks
* **The scan finds known shapes only.** That is why the preview comes first. Read it.
* If NEXUS changes a text that holds a mask, the whole text shows as different, with the mask in it. Taking it puts the
  mask in place of the real word.
* The scan can also take an ordinary word for a password. In an import that word is masked, and the preview says in which
  record. If you give the board back, NEXUS shows the masked text as a difference; keep the version there.
* Memory and plan files from NEXUS are checked and counted, but not imported.
* On Windows the new folder has the access rules of the folder you pick; on Linux and macOS only you can open it.
* On 2026-12-26 the real library code of both programs exchanged hand-off folders on Linux in a test outside this repository:
  300 made-up NEXUS boards with 1,851 records went to this IDE and back, and all came back the same. The windows of the two
  programs were not used for this. A trip by hand with NEXUS Desktop, and any test on Windows, are still to do.
* The secret and path test files that all NEXUS programs are meant to share do not exist yet; this repository has its own.

## 7. Troubleshooting
| Message | Meaning |
|---|---|
| "this is not a hand-off folder: it has no manifest.json" | Pick the `….nexus-handoff` folder itself |
| "a file does not match its size or SHA-256 in manifest.json" | The folder was changed or damaged; ask for a new one. An editor that adds a final line break is enough |
| "the folder contains a file that does not belong there" | Remove what your file manager put there (`.DS_Store`, `desktop.ini`) |
| "this board is shared with another NEXUS project" | The id in the file is not the one this board remembers. **Look at the hand-off** with the right id changes it |
| "the board changed since you looked" | An agent or another window changed the board. Open the folder again |
| "the board is too large for a hand-off folder", "too many records" | Remove old records, or use **Export** for the text form |
| "links an item that is not in the file" | The file is not complete. Write it again in NEXUS |
| "items of the file wait for each other in a circle" | Item A needs B and B needs A. Take one link away where the file was made |
| "with these choices items would wait for each other in a circle" | Take **Keep mine** or **Take NEXUS's** for all of the items that belong together |
| "a file in the folder is not UTF-8 text" | A file was saved in another encoding. Write the hand-off again |
| "has a value outside the limits of the format" | Another program wrote a value NEXUS does not accept; correct it there |

## 8. Test evidence
`core/src/develop_exchange_tests.rs` (1,000 generated boards there and back, 500 two-sided edits, deletions, v1 files,
links, masks, refused documents), `core/src/handoff_tests.rs` (one case per refusal rule), `core/tests/secret_canaries.rs`, and the
FQK checks of `app/tests/ui-smoke.mjs`. Runs: [2026-12-26_150617Z_core_5a3fa31](../../HistoryTest/runs/2026-12-26_150617Z_core_5a3fa31/RUN.md), [2026-12-26_150125Z_ui_1bdfcfe](../../HistoryTest/runs/2026-12-26_150125Z_ui_1bdfcfe/RUN.md)
