# Develop parity contract: shared ids with NEXUS Develop (I8e, HX-2)

* **Status:** Closed 2026-12-08 (owner goals G-20, G-22). IDE side: the export below. NEXUS side: Develop's
  `boardImport` action and the "Import from the P2P-AI IDE" card (nexus-engine main 70935931; see nexus-engine
  `docs/commands/nexus-develop.md`, "boardImport"), tested there with a real IDE export. A top-level `projectId` in the
  import retargets the records to that Develop project. Private studio side done 2026-12-08: P2P-AI-Private Boards
  "Import from the P2P-AI IDE" (private main f8fed64, `master/web/src/boards/importIde.ts`) keeps the same `it_` ids
  as board item ids; IDE `done` arrives as `review` there (its done gate needs a verified agent run).
* **Code:** `core/src/ade.rs` (`export_develop`, `id_from_develop`), `app/src-tauri/src/ade.rs` (`ade_export_develop`),
  "Share with NEXUS Develop" in `AgentWorkspaceView.tsx`.

## 1. Overview
One agent loop, two windows: the IDE's Agent workspace and NEXUS Desktop's Develop tab keep the same kinds of records
(goals, plans, todos, checks, notes). This contract fixes how a record keeps its identity across both, so a run or
artifact that names an item in one app names the same item in the other. The IDE does not run a second agent loop
(agent loop contract: [agent-loop-contract.md](agent-loop-contract.md)).

## 2. Mapping (IDE `ade/v1` -> Develop export `develop-export/v1`)
| IDE | Develop | Rule |
|---|---|---|
| item id `0123…cdef` (16 hex) | `it_0123…cdef` | prefix only; the 16 hex are the shared identity |
| check id | `ck_` + same hex | |
| note id / item of kind `note` | `nt_` + same hex, Develop note kind `brainstorm` | |
| kind `spec` | `plan`, `detail` = the card as text, plus `spec` = `{schema: "ade-spec/v1", body, record}` | Develop ignores `spec`; an IDE that imports gets the card back |
| linked files | `files` (relative paths) | Develop ignores it |
| kind `goal`/`plan`/`todo` | same | Develop's `roadmap` has no IDE twin yet |
| state `queued`/`review`/`done` | same | |
| state `focus` | `now` | |
| `body` | `detail` (items) / `body` (notes) | |
| `checks` | `checkIds` | prefixed |
| `by` (`person`/`model`) | `author` | |
| `at` (seconds) | `createdAt`/`updatedAt` (ms) | |
| check `title` | `name` | |
| check approval / last result | **not exported** | `approvedDigest: null`, no `lastRun` |
| project | `projectId` = the Develop project id the person types (`pj_` + 16 hex) | |
`id_from_develop("it_…")` gives the IDE id back, so a Develop run id or artifact can be matched on this board.

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| An approval made for one command form is trusted for another | approvals and results never travel; the person approves again where the command runs (the apps hash commands differently) | NIST AC-6, CWE-345 |
| Bad ids used as paths or to address other projects | project id must be `pj_` + 16 lowercase hex; `id_from_develop` accepts only `it_`/`ck_`/`nt_` + 16 hex | CWE-20, CWE-22 |
| Silent data sharing | export is shown as text in the IDE; nothing is sent to another app or network | NIST AC-4 |

## 4. How to use it
Agent workspace → **Share with NEXUS Develop** → type the Develop project id → **Export** → copy the JSON. On the NEXUS
side, add the records with the Develop actions (or, once built, its import action).

**Import (since 2026-12-26):** paste an export under **Take in an export** and press **Import** (`import_develop`). Records whose id
is already on the board are left as they are, so importing twice changes nothing. Approvals and results never come in. An item
that was done elsewhere comes in for review; an archived spec card stays archived, because it is a record.

## 5. Dependencies
None new.

## 6. Limitations
Manual, in both directions; no merge of concurrent edits: a record that is already here wins. Develop's `triage`, `blocked` and `cancelled` states and
priorities have no IDE twin and are not produced.

## 7. Troubleshooting
`that value is not allowed`: the project id is not `pj_` + 16 lowercase hex.

## 8. Test evidence
Core test `develop_export_maps_and_drops_approvals`; UI smoke checks "Develop export shows it_/ck_ ids and no approvals"
and "an export from NEXUS Develop is taken into the board".
See the changelog entry for the HistoryTest runs.
