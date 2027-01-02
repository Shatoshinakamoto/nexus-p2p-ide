# `nxs-book-v1`: a calculated sheet as JSON

What the core gives to the window for one `.nxs` text (`sheet_book`). It is made by `core/nexus-sheet/src/inspect.rs`,
the same code as `nexus-sheet print --json` in nexus-engine. It is never saved. The window gets at most 50 `diagnostics`. Every text in it comes from the file:
**show it as text, never as HTML** (CWE-79).

| Key | Type | Meaning |
|---|---|---|
| `format` | text | always `nxs-book-v1` |
| `consts[]` | list | `name`, `line`, `formula` (as written), `value` (calculated text, `null` when it failed), `reads` (names it uses) |
| `sheets[].name` | text | name of the sheet |
| `sheets[].columns[]` | list | `name`, `type` (`Number`, `Text`, `Bool` or `null`), `unit`, `formula`, `line` of the formula, `reads` |
| `sheets[].rows[].line` | number | line in the file, from 1 |
| `sheets[].rows[].cells[]` | list | `text` (as written), `kind`, `value`, `reads` |
| `diagnostics[]` | list | `line`, `col` (from 1, in UTF-8 bytes), `message`, `help` (or `null`) |

`kind` is `input` (typed, can be edited), `calc` (filled by the column's formula) or `formula` (a formula in this cell).

```json
{"format": "nxs-book-v1",
 "consts": [{"name": "Target", "line": 1, "formula": "20tok/s", "value": "20 tok/s", "reads": []}],
 "sheets": [{"name": "Runs",
   "columns": [{"name": "Seconds", "type": "Number", "unit": "s", "formula": null, "line": null, "reads": []}],
   "rows": [{"line": 8, "cells": [{"text": "16", "kind": "input", "value": "16 s", "reads": []}]}]}],
 "diagnostics": []}
```

**Edits** (`sheet_edit`): `{"op": "setCell", "sheet", "row", "column", "text"}`, `{"op": "addRow", "sheet", "row"}` (below
that row) and `{"op": "removeRow", "sheet", "row"}`. Rows count from 0. Unknown keys are refused.

**Recorded answers:** `app/tests/fixtures/sheets.json` holds real answers for the window test. Core test `sheet_fixture`
fails when they no longer match; `SHEET_FIXTURE_WRITE=1 cargo test --test sheet_fixture` writes them again.
