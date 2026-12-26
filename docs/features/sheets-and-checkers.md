# Sheets, page previews and file checkers (OMS-I1 to I3)

* **Status:** built 2026-12-26. Always on; nothing leaves the computer. Spec-change cards (OMS-I4) are on the board's page:
  [ade-board.md](ade-board.md).
* **Code:** `core/nexus-sheet/` (unchanged copy of nexus-engine's reader), `core/src/sheets.rs`, `core/src/checkers.rs`,
  `core/src/agent.rs` (checker answers to the assistant), `core/src/ade.rs` (files on cards), `app/src-tauri/src/sheets.rs`,
  `app/src/nxs/`, `app/src/components/{FileSide,ProblemList}.tsx`, `app/src/lib/{sheetText,markdown}.ts`.
* **Plan:** [roadmap/OMASHEET-CONCEPTS.md](../roadmap/OMASHEET-CONCEPTS.md).

## 1. Overview
A `.nxs` file is a spreadsheet written as plain text: units, exact numbers, uncertainty, one formula per column. The IDE
colours it, marks mistakes while you type, shows calculated values, and opens it as a grid. A Markdown page can take its
numbers from a sheet, and the preview shows the finished page. The same checkers tell the assistant when it wrote a
broken file, and keep a board card open until its files are clean.

## 2. How it works
```mermaid
flowchart LR
  T[Text in the editor] -->|pause of 250 ms| C[Rust core: reader and checkers]
  C --> M[Squiggles, hints, values]
  C --> G[Grid]
  G -->|one cell or row| E[core: edit the text] --> T
  A[Assistant proposes a file] --> C
  C -->|problems in the tool answer| A
  C -->|problems| R[Changes to review] -->|Accept| B[Card in focus]
```
| Checker | Files | What it finds |
|---|---|---|
| sheet | `*.nxs` | everything `nexus-sheet lint` finds |
| model file | `*.nxm`, `*.gguf`, `*.safetensors`, `*.nexus` | that a program tried to write a binary model as text |
| JSON | `*.json` | syntax errors. Files where editors allow comments (`tsconfig*.json`, `settings.json`, ...) are left out |

The text is the only source. A grid edit becomes an edit of the text, so Ctrl+Z takes it back and Ctrl+S saves it. The
sheet format is specified once, in
[nexus-engine](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/nxs-sheet-format.md). The data that
the core gives to the window: [files/nxs-book-json.md](../files/nxs-book-json.md).

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| A formula runs code | formulas are parsed into data and calculated by the reader; there is no eval | CWE-94, CWE-95 |
| Text typed in the grid becomes a formula or a second line | the core refuses it; formulas are written in the file itself | CWE-94, CWE-116 |
| Markup in a sheet, message or page runs in the window | everything is React text; the preview makes no HTML and links can't be followed | CWE-79, CWE-601, ASVS V5.3 |
| A page reads a private file or one outside the folder | sheets are read only from the page's folder and below, through the guarded workspace | CWE-22, CWE-59, CWE-200 |
| A huge or hostile file stops the program | 4 MiB per file, 50 problems (also for an open sheet), the reader's own limits, 200 grid rows and 2,000 page blocks at a time, one check at a time | CWE-400, CWE-674 |
| A late answer changes newer text | an answer for older text is dropped, and an edit is refused while the sheet is read again | CWE-362 |
| A model closes a card over a broken file | the file on disk is checked by the core when a card is to be done; only the person takes a file off | NIST SA-11, CWE-862 |
| The copied reader is changed quietly | SHA-256 of every copied file, compared by a test | NIST SI-7, SR-4 |

Formal compliance with any framework needs an assessment; these are the controls this code applies.

## 4. How to use it
1. Open a `.nxs` file. Values stand in grey behind the cells they belong to. A red line marks a problem; press
   **Ctrl+.** on it to read the hint. The hint never changes the file.
2. Press **Grid** above the text. Type in a cell and press Enter. A calculated cell shows its formula and what it reads
   when you press it. **+** adds a row below, **−** removes one.
3. Open a Markdown page (`.md`, or a template `.md.in`) and press **Preview**. Name a sheet with
   `<!-- nxs: runs.nxs -->` and use `{{ Runs.Rate.mean() }}` or `{{ table Runs }}`. Unsaved numbers of open sheets count.
4. In Agent chat with Tools on, a proposed file with problems shows them under **Changes to review**.
5. With the Agent workspace on, an accepted sheet or JSON file joins the card in **Today's focus** if there is
   exactly one. **Link file…** does it by hand. A card with problems can't be done.

Tauri commands: `sheet_book(text)`, `sheet_edit(text, edit)`, `page_preview(rel, text, open)`, `file_check(rel, text)`,
`files_check(rels)`. None of them writes.

## 5. Dependencies
New in the core, for exact numbers: num-bigint 0.4.8, num-rational 0.4.2, num-traits 0.2.19, num-integer 0.1.47 (the versions of
nexus-engine). serde_json was there already. CVE check: `cargo audit` on both lock files, 2026-12-26, see the
[security log](../SECURITY-LOG.md). The webview got no new package.

## 6. Limitations and known risks
- The preview knows headings, paragraphs, lists, quotes, code, tables, rules, bold, italic, code and links. Images, HTML and
  footnotes stay as they are written.
- Columns and constants are changed in the text, not in the grid.
- A file that was deleted no longer holds its card open: there is nothing left to be wrong. The card says so, and the person
  still decides.
- Of an open sheet only the first 50 problems are marked. Correct some to see the next ones.
- The hint in the quick-fix menu is advice only; choosing it does nothing.

## 7. Troubleshooting
| Message | Meaning |
|---|---|
| `not checked: ...` on line 1 | The checker did not run, for example because the file is over 4 MiB. Files without a checker never get this mark |
| "The sheet is being read again. Try once more." | You edited the grid within a moment of typing in the text |
| "write formulas in the file itself, not in a cell of the grid" | Cell text can't start a formula |
| "can't be read" on a card | The file is there but is no text, is private or has no checker. The card can't be done until this is solved or the file is taken off |
| "a file of this item has problems or could not be read" | Open the file on the card, fix what is marked, save it |

## 8. Test evidence
Core tests `sheets`, `checkers`, `ade`, `agent`; `core/tests/{nexus_sheet_copy,sheet_fixture}.rs`; unit tests
`app/tests/{sheetText,markdown}.test.ts`; window checks "OMS-I1" to "OMS-I4" in `app/tests/ui-smoke.mjs`, which play back
answers recorded from the core. Runs: `HistoryTest/runs/2026-12-26_151429Z_ide-app_5e1be66`, `HistoryTest/runs/2026-12-26_201705Z_sheets_a0d53d4`.
