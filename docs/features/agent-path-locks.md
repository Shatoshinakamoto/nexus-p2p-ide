# Agent path locks (SHP-1)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-1. Code: `core/src/agent_locks.rs`,
`core/src/agent_turn.rs`.
Idea credited to Sheprd's `lock` command (Apache-2.0, behaviour read from its docs, no code copied; see `CREDITS.md`).

## 1. Overview

Several agents can work in one checkout at once (chat agents, missions, and NEXUS or TandemForge agents sharing the
same store). Without coordination two of them can rewrite the same file and one change is silently lost (CWE-362,
CWE-367). An agent **claims** the files or folders it is about to edit. Another agent that wants an overlapping path
learns who holds it and can wait. `workspace_lock.rs` already gives one *window* a lease on a whole folder
([workspace-lease.md](workspace-lease.md)); these locks work one level finer, between agents, per path.

## 2. How it works

```mermaid
flowchart LR
  A[agent a: claim src/x.rs] -->|granted| T[(lock table)]
  B[agent b: claim src, wait] -->|blocked by a, parked FIFO| T
  T -->|a releases or lease idles out| G[grant b]
  C[agent c: wait that closes a cycle] -->|refused: Deadlock a,b,c| T
```

* **Conflict rule:** two paths conflict when they are equal or one is a component-prefix ancestor of the other
  (`src/foo` conflicts with `src/foo/bar.rs`, not with `src/foobar`). `""` (or `.`) is the whole checkout.
* **Atomic claims:** every path of a claim is granted or none is. Claiming a path you hold renews it.
* **Idle expiry:** a lease not renewed for `idle_ttl_ms` (default 15 minutes) expires, so a crashed agent never blocks
  the others for long.
* **Turn-scoped leases:** a claim made with `turn_scoped = true` is released by `release_turn` at the end of the
  agent's turn; manual claims stay until released or idle.
* **FIFO waiters and starvation barrier:** with `wait = true` a blocked claim is parked. Waiters are granted in order;
  a newer claim that overlaps an older waiter waits behind it, so a wide claim is not starved by narrow ones.
* **Deadlock refusal:** before parking, the wait-for graph (waiter -> holders and earlier waiters that block it) is
  searched for a path back to the caller. If one exists the wait is refused at once with `LockError::Deadlock(cycle)`.
* **Person-only force unlock:** `force_unlock(Actor::Person, ..)` breaks any conflicting lease; an agent gets
  `NotOwner`.
* **Events:** every call returns `LockEvent`s (granted, released, expired, force-unlocked, deadlock) for the audit log.
* **Persistence:** `table_path(data_dir, root)` = `<data_dir>/agent-locks/<folder key>.json`; `load` / `save`
  (temporary file then rename).

### API

```rust
use p2p_ide_core::agent_locks::{load, save, table_path, Actor, Claim, LockTable};

let file = table_path(&data_dir, ws.root());
let mut t = load(&file)?;                                   // empty table if none yet
let (claim, events) = t.claim("agent:chat-1", &["src/x.rs"], true, "fix parser", false, now_ms)?;
if t.may_write("agent:chat-1", "src/x.rs", now_ms)? { /* write through Workspace */ }
t.release_turn("agent:chat-1", now_ms)?;                   // end of the turn
save(&file, &t)?;
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Lost update between agents | Claims + `may_write` before each write | CWE-362, CWE-367 |
| Two agents waiting on each other forever | Exact cycle check before parking | CWE-833 |
| Path tricks from model output (`../`, absolute, drive, NUL) | `norm_path` allow-list | CWE-22, CWE-20 |
| Forged holder ids or log lines | `holder_ok` allow-list; reasons flattened to one line, 120 chars | CWE-20, CWE-117 |
| Resource exhaustion | 64 paths per claim, 4,096 leases, 256 waiters, 4 MiB table file | CWE-400 |
| Agent breaking another's lock | `force_unlock` needs `Actor::Person` | NIST AC-3 |
| Tampered table file | Refused unless schema, ids and every path re-validate; symlink / oversized file refused | CWE-502, CWE-59 |
| Path text leaking into file names | File named by folder hash only | CWE-532 |

Audit events cover grants, releases, expiries, force unlocks and refused deadlocks (NIST AU-2). These are **advisory
locks for cooperating agents, not a security boundary**: every write still goes through `Workspace` confinement and
the person's approvals.

## 4. How to use it

1. The shell loads the table for the open folder with `table_path` + `load`.
2. Before an agent edits, call `claim(holder, paths, turn_scoped = true, reason, wait, now)`.
3. Agent write tools call `may_write(holder, path, now)` and refuse with the holder list when it is false.
4. At turn end call `release_turn(holder, now)`; call `expire(now)` on a timer; `save` after every change.
5. The person can break a stuck lock with `force_unlock(Actor::Person, paths, now)`.

**In the app (2026-12-22):** Agent workspace › **Path locks** (shown whether or not the board is on). Each held path
lists its holder, the time since it was granted (hover: time since last use), whether it ends with the agent's turn,
and the agent's reason; agents waiting for a path are listed under **Waiting** in queue order. The unlock button
beside a path asks again (**Yes, force unlock**) before it breaks every lease on that path and below it. Shell
commands `agent_locks_list` and `agent_lock_force_unlock` (`app/src-tauri/src/locks.rs`) load the open folder's table
with `table_path` + `load` (expiring idle leases), and the force unlock passes `Actor::Person` because only the
person's panel calls it; no agent tool maps to it. One read-modify-write at a time per process (`locks_io`). All
holder ids, paths and reasons are rendered as React text (CWE-79).

**The IDE's own chat agent (2026-12-22)** takes locks at two points, because its tools never write to disk:

1. **During the turn**, `edit_file` and `create_file` claim the path (turn-scoped, holder `ide-chat:<window id>`) before
   the change is proposed. If another agent holds the path, or waits for it in front, no change is proposed and the
   model gets `error: another agent (<id>) is working on this file ...`. Bad arguments, hidden files and paths outside
   the folder are refused first and never reach the table.
2. **When the person presses Accept**, which is the only moment the change reaches the disk and is often after the turn,
   the path is claimed again (holder `ide-review:<window id>`) for that one write. If another agent holds it, the change
   stays pending and the message says to wait or unlock the file here.

`TurnLocks` releases the turn's leases when the turn ends: success, error, Stop, a budget refusal or an unwinding panic
(it releases on drop). It holds the shared `locks_io` mutex only while it reads, changes and saves the table, never
across an await, a model step or an approval card, and never waits for another agent, so it cannot deadlock (CWE-833).
A damaged or full table never stops the person's work: the agent goes on without a lock and the audit log says
`agent-lock unavailable`. A table file that cannot be read as a table (cut short, not JSON, wrong ids) is moved aside to
`<table>.json.bad` and an empty table takes its place (audit line `agent-lock table_reset`), so it never needs deleting
by hand; nothing from the damaged file is used. Each save writes its own uniquely named temporary file before the
rename. Refusals are logged as `agent-lock write_refused`.

## 5. Dependencies

std, `serde` 1.0 and `serde_json` 1.0.157 (already in `core/Cargo.lock`; cargo audit clean on 2026-12-21). No new
dependency.

## 6. Limitations and known risks

* Advisory only; a process that ignores the table can still write. Pair with `workspace_lock.rs` and approvals.
* One machine. Locks on another machine's checkout need the SHP-N rows (network) or a lock per host.
* `save` is atomic per file but concurrent IDE *processes* must serialise through the workspace lease.
* A path match is a hint, not proof two edits collide (two agents may edit different functions of one file).
* Between the end of a turn and Accept, the proposed files are not locked. Another agent may change them; Accept then
  refuses because the file's version changed.
* A path claimed early in a turn longer than 15 minutes can expire. The next edit of it claims it again or is refused.
* Two IDE windows are two processes. Since 2026-12-22 every read-change-save of the table also holds an operating
  system file lock on `<table>.json.lock` (`agent_locks::guard`), so two windows can no longer both be granted the same
  path or damage the file (found by PC check SHP-PC-2). If the lock stays busy for three seconds the agent goes on
  without a lock, as with any unavailable table.
* A killed IDE leaves its leases until they idle out (15 minutes) or the person unlocks them.
* Applying an agent's commit (Agent commits), mission pulls and the editor's own save do not claim paths. Pulled files
  do when they are accepted. Paths that differ only in upper or lower case count as different, also on Windows.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "another agent (...) is working on this file" on Accept | That agent holds the path | Wait, or unlock it in Path locks, then accept again |
| `Deadlock([..])` | Waiting would form a cycle | Release your own locks, then claim again |
| `Blocked { by }` with a holder that is gone | Lease not yet idle | Wait for the TTL or ask the person to force unlock |
| `BadPath` | Absolute path, `..`, `:` or control character | Send a path relative to the checkout |
| `Full` on `load` | Table file corrupt, tampered or too large | Delete `<data_dir>/agent-locks/<key>.json` (only lock state is lost) |

## 8. Test evidence

`core/src/agent_locks.rs` tests (9): path rules, atomic claims and renewal, FIFO grants, starvation barrier, two- and
three-way deadlock refusal, idle expiry and turn scope, person-only force unlock, hostile inputs, persistence and
tampered tables. Run: [2026-12-21_100002Z_ide-core_e87b7a9](../../HistoryTest/runs/2026-12-21_100002Z_ide-core_e87b7a9/RUN.md) (449 passed, 0 failed).

UI (2026-12-22): 3 ui-smoke checks (holder, path, age and waiters as text with a hostile path; force unlock needs a
second click; only that path is sent and the lease is gone); full ci.yml replay: [`HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284`](../../HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284/RUN.md) (core 465 passed, ui-smoke
194 passed, 0 failed).

Chat agent (2026-12-22): `core/tests/agent_turn.rs` (10) runs whole turns with the real client against an HTTP fake
gateway: refusal text the model sees, parent-folder locks, release on success, error and Stop, no claims for refused
paths, Accept refused and then allowed after an unlock, damaged table. Full ci.yml replay: [`HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d`](../../HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d/RUN.md)
(core 492 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 206 passed, 0 failed). Not tested: the Tauri command wrappers themselves (compiled and clippy-clean only).

Windows fixes of 2026-12-22 (PC checks SHP-PC-1 and SHP-PC-2), full ci.yml replay on Linux: [`HistoryTest/runs/2026-12-22_093539Z_ide-app_5dfdf32`](../../HistoryTest/runs/2026-12-22_093539Z_ide-app_5dfdf32/RUN.md). The second recheck on a Windows PC at 8e9cdf3 (2026-12-22) passed: [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), section 7.
