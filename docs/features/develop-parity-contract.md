# Develop parity contract: shared ids with NEXUS Develop (I8e, HX-2, FQK-42)

* **Version 2 (2026-12-26):** `develop-export/v2` in both directions, with revisions, deletions and fields that only one
  app shows. It travels as a [hand-off folder](project-handoff.md). Version 1 below stays for older NEXUS versions.
* **Status of version 1:** Closed 2026-12-08 (owner goals G-20, G-22). IDE side: the export below. NEXUS side: Develop's
  `boardImport` action and the "Import from the P2P-AI IDE" card (nexus-engine main 70935931; see nexus-engine
  `docs/commands/nexus-develop.md`, "boardImport"), tested there with a real IDE export. A top-level `projectId` in the
  import retargets the records to that Develop project. Private studio side done 2026-12-08: P2P-AI-Private Boards
  "Import from the P2P-AI IDE" (private main f8fed64, `master/web/src/boards/importIde.ts`) keeps the same `it_` ids
  as board item ids; IDE `done` arrives as `review` there (its done gate needs a verified agent run).
* **Code:** `core/src/ade.rs` (`export_develop`, `id_from_develop`), `core/src/develop_exchange.rs` (version 2, and the
  import of both), `app/src-tauri/src/ade.rs` (`ade_export_develop`), `app/src-tauri/src/exchange.rs`, "Share with NEXUS
  Develop" and "Hand-off folder" in the Agent workspace.

## 1. Overview
One agent loop, two windows: the IDE's Agent workspace and NEXUS Desktop's Develop tab keep the same kinds of records
(goals, plans, todos, checks, notes). This contract fixes how a record keeps its identity across both, so a run or
artifact that names an item in one app names the same item in the other. The IDE does not run a second agent loop
(agent loop contract: [agent-loop-contract.md](agent-loop-contract.md)).

## 2. Mapping (IDE board <-> Develop)
| IDE | Develop | Rule |
|---|---|---|
| item id `0123…cdef` (16 hex) | `it_0123…cdef` | prefix only; the 16 hex are the shared identity |
| check id | `ck_` + same hex | |
| note id / item of kind `note` | `nt_` + same hex, Develop note kind `brainstorm` | |
| kind `spec` | `plan`, `detail` = the card as text, plus `spec` = `{schema: "ade-spec/v1", body, record}` | an IDE that imports gets the card back; a decision by the person there arrives as `imported`; a card over 63 KiB goes as text only; an edit of `detail` in Develop does not change the card; `outcome` `built` arrives open in `review`, `superseded` stays archived |
| linked files | `files` (relative paths) | an import refuses a path outside the folder or of a private file |
| kind `goal`/`plan`/`todo` | same | v2: Develop's `roadmap` shows here as `plan` and goes back as `roadmap` |
| state `queued`/`review`/`done` | same | an imported `done` waits here as `review`; untouched it goes back as `done` |
| state `queued`, card says "in NEXUS: ..." | `triage`, `blocked`, `cancelled` | v2: kept; moving the card here ends it |
| state `focus` | `now` | |
| `body` | `detail` (items) / `body` (notes) | |
| `checks` | `checkIds` | prefixed |
| `by` (`person`/`model`/`imported`) | `author` | v1 says `model` for `imported`. An imported record is never `person` here |
| `at` (seconds) | `createdAt`/`updatedAt` (ms) | |
| check `title` | `name` | |
| check approval / last result | **not exported** | v1: `approvedDigest: null`, no `lastRun`; v2: neither field |
| `rev` | `rev` | v2: goes up by one with each change |
| deleted records | `tombstones` | v2: `{id, projectId, kind, deletedAt, rev}` |
| held fields | every other field: `priority`, `order`, `parentId`, `dependsOn`, `threadIds`, `checklist`, `milestone`, `timeoutSecs`, `sources`, `threadId`, `format`, and fields neither app knows | v2: kept as they came and sent back. A record made here gets Develop's defaults |
| project | `projectId` = the Develop project id the person types (`pj_` + 16 hex) | |
`id_from_develop("it_…")` gives the IDE id back, so a Develop run id or artifact can be matched on this board.

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| An approval made for one command form is trusted for another | approvals and results never travel; the person approves again where the command runs (the apps hash commands differently) | NIST AC-6, CWE-345 |
| Bad ids used as paths or to address other projects | project id must be `pj_` + 16 lowercase hex; `id_from_develop` accepts only `it_`/`ck_`/`nt_` + 16 hex | CWE-20, CWE-22 |
| Silent data sharing | export is shown as text in the IDE; nothing is sent to another app or network | NIST AC-4 |
| Secrets, personal paths, addresses and names in an export | masked in both versions ([transcript-secret-redactor.md](transcript-secret-redactor.md)); known shapes only | CWE-200, CWE-201 |

The controls of the import are in [project-handoff.md](project-handoff.md#3-how-it-is-secure).

## 4. How to use it
* **Version 2:** Agent workspace → **Hand-off folder** ([steps](project-handoff.md#4-how-to-use-it)).
* **Version 1:** Agent workspace → **Share with NEXUS Develop** → type the Develop project id → **Export** → copy the JSON.
  In NEXUS Desktop's Develop tab, paste it under "Import from the P2P-AI IDE". To take a version 1 file here, use **Open an
  export file…** in the hand-off section.

## 5. Dependencies
None new.

## 6. Limitations
Both versions are manual: the two apps do not keep each other up to date by themselves. Version 1 carries no revisions, no
deletions and none of the held fields. This board shows held fields only by name; change them in NEXUS.

## 7. Troubleshooting
`that value is not allowed`: the project id is not `pj_` + 16 lowercase hex. Messages of the import:
[project-handoff.md](project-handoff.md#7-troubleshooting).

## 8. Test evidence
Core tests `develop_export_maps_and_drops_approvals` and `develop_exchange_tests.rs` (cards and files: `spec_cards_and_files_travel`); UI smoke check "Develop export shows
it_/ck_ ids and no approvals". See the changelog entries for the HistoryTest runs.
