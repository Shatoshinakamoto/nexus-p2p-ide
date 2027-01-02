# Overlap reports (SHP-4)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-4. Code: `core/src/overlap.rs`,
`announce` in `core/src/agent_turn.rs`, shell `app/src-tauri/src/overlap.rs`, view
`app/src/components/OverlapSection.tsx`. Idea credited to Sheprd's "pods" (Apache-2.0, behaviour read from its docs, no
code copied; see `CREDITS.md`).

## 1. Overview

Agents in separate worktrees ([agent-worktrees.md](agent-worktrees.md)) do not share files, so path locks do not meet, but
their work collides at merge time. Here each agent, or the person, **announces** the paths it plans to touch, optionally
with a symbol (a function or type name). Everyone working in the same repository sees who else plans the same path or
symbol, and Source Control checks the staged files before a commit. It is a hint: it never blocks a write or a commit.

## 2. How it works

```mermaid
flowchart LR
  A[Chat agent in worktree 1: proposes src/x.rs] --> S[(plans of the repository)]
  B[Person in the main folder: announces src] --> S
  S --> V[Source Control: who plans what, overlaps marked]
  C[Staged files in worktree 2] --> K[staged check] --> W[note above the lists; Commit stays on]
  S --> K
```

* **Same path:** equal, or one is a component-prefix folder of the other, as in path locks (`src/foo` and
  `src/foo/a.rs`, not `src/foobar`). `.` is the whole checkout. **Same symbol:** the same name, also under another path.
* **Who counts as other:** every holder id except this window's own two, `person:<window id>` and `ide-chat:<window id>`.
* **Store:** `<data>/overlap-plans/<repository key>/<announcer key>.json`. The repository key comes from the common Git
  folder, so all worktrees share one store. Each announcer has its own file, so windows never overwrite each other.
* **End of a plan:** 4 hours after it was last announced, when it is withdrawn, or when the person drops the announcer's
  plans. The chat agent announces each path it is about to propose a change to; rejecting the change withdraws it.
  Accepting or committing keeps it, because the work is not merged yet.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile paths, symbols or ids from model output or other processes | Allow-lists on announcing and again on loading; one bad entry and the whole file is ignored | CWE-20, CWE-22, CWE-502 |
| A damaged or planted file hiding other plans | Files are read one by one; the name is bound to holder and worktree | CWE-345 |
| Markup in names | React text only | CWE-79 |
| Resource use | 256 plans per announcer, 128 announcers, 1 MiB per file, 200 overlaps | CWE-400 |
| Lost plans between windows | One file per announcer, atomic writes, one change at a time per process | CWE-362, CWE-367 |
| Path text in file names or logs | Hashed names, fixed audit words | CWE-532 |

**Not a security control.** Any program running as the same user can write or delete plans. Nothing may rely on a plan for
permission (NIST AC-3 stays with approvals and workspace confinement). Audit words: `overlap announced | withdrawn |
cleared | unavailable`.

## 4. How to use it

Source Control, below **Commit**:

* If someone else plans to touch a staged file, a note names the file, the agent, its folder and its plan.
* Open **Plans in this repository**, type a file or folder and optionally a symbol, press **Announce**. Plans that overlap
  yours are marked. **Withdraw** ends your own. **Drop**, then **Yes, drop all its plans**, ends those of an announcer that
  is gone, for example a closed window.

```rust
let p = Plans::open(&ws, &data_dir, "agent:builder")?;
p.announce("src/parser.rs", Some("Parser::next"))?;
let hits = overlap::staged(&ws, &p.all(), &["agent:builder".into()])?;   // before a commit
```

Shell commands: `overlap_list`, `overlap_announce(path, symbol?)`, `overlap_withdraw(path, symbol?)`,
`overlap_clear(holder, tree)`, `overlap_staged`.

## 5. Dependencies

`serde`, `serde_json`, `sha2`, already in `core/Cargo.lock`; the person's own `git` for the staged list. No new dependency.

## 6. Limitations and known risks

* **One computer.** Plans on another machine (over `nexus-swarm`) are not reported yet. A mission's files are announced when they come back for
  review, not while the mission still runs on the gateway.
* The chat agent announces paths, not symbols, and is not told about overlaps itself; the person sees them.
* The staged check compares paths only. Symbols of the staged lines are not worked out.
* A path match does not prove a conflict, and a common symbol name (`new`, `main`) can match by chance.
* After an IDE restart the window has a new id, so its old plans look like another agent's until they end or are dropped.
* Paths that differ only in upper or lower case count as different, also on Windows.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| "write a plain path inside this folder" | Use a path relative to the folder, without `..`, a drive or a leading `/` |
| "too many plans; withdraw some first" | Announce a folder instead of many files |
| An agent that no longer runs is still listed | **Drop** its plans, or wait 4 hours |
| No list at all | The folder is not a Git repository, or source control is off for it; the reason is shown |

## 8. Test evidence

`core/tests/agent_worktrees.rs`, 3 tests for this page: plans shared by the worktrees of one repository only, prefix and
symbol rules; the staged check reports and the commit still goes through; hostile and damaged files, caps and ended plans.
`core/tests/agent_turn.rs`: the proposed path is announced, one another agent has locked is not. ui-smoke: 5 checks. Full
ci.yml replay: [`HistoryTest/runs/2026-12-22_090521Z_ide-app_bdfc937`](../../HistoryTest/runs/2026-12-22_090521Z_ide-app_bdfc937/RUN.md)
(core 521 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 227 passed, 0 failed).
Not tested: the Tauri command wrappers (compiled and clippy-clean only), Windows, macOS.
