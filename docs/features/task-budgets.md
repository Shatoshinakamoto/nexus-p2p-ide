# Task budgets with one root ledger (SHP-14)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-14. Code: `core/src/budgets.rs`,
`core/src/agent_turn.rs`.
Idea credited to Sheprd's budgets (Apache-2.0, behaviour read from its docs, no code copied; see `CREDITS.md`).

## 1. Overview

The person gives an agent task a budget of **turns**, **tokens** and/or **seconds**. When a limit is reached the task
pauses and asks to extend or stop. Helper agents the task starts spend from the **same** ledger, so delegation cannot
multiply the spend.

## 2. How it works

```mermaid
sequenceDiagram
  participant Shell
  participant Ledger
  Shell->>Ledger: reserve(agent)   (before the prompt is sent)
  alt limit already reached
    Ledger-->>Shell: Exhausted(axis), task paused
  else delivery refused (busy, asking person, pane closed)
    Shell->>Ledger: release(agent)  (turn given back)
  else turn ran
    Shell->>Ledger: settle(agent, tokens, seconds)
    Ledger-->>Shell: Some(axis) if a limit is now reached -> paused
  end
```

* Open reservations count as spent turns, so parallel helpers cannot overshoot the turn limit.
* `extend(Person, more)` adds to limited axes (unlimited stays unlimited) and does not resume by itself;
  `resume(Person)` is refused while a limit is still reached. `pause()` is open to anyone.
* `add_child(parent, child)` registers a helper; depth at most 4, at most 64 helpers per root.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Runaway agent spend | Limits checked before dispatch; pause on reach | CWE-400, CWE-770 |
| Agent raises its own limit | `extend`/`resume` need `Actor::Person` (the shell sets it only for the person's own clicks) | NIST AC-6, AC-3 |
| Fan-out through helpers | One shared ledger; depth and helper caps | CWE-770 |
| Counter overflow | Saturating arithmetic | CWE-190 |
| Bad helper ids | `[A-Za-z0-9._:-]{1,64}` allow-list | CWE-20 |

## 4. How to use it

```rust
use p2p_ide_core::budgets::{Actor, Ledger, Limits};
let mut l = Ledger::new(Limits { turns: Some(20), tokens: Some(200_000), seconds: None });
l.reserve("root")?;               // before sending a prompt
l.settle("root", 1_850, 12)?;     // after the turn: tokens, seconds
l.add_child("root", "helper-1")?; // helpers share the ledger
l.extend(Actor::Person, Limits { turns: Some(10), ..Default::default() })?;
```

**In the app (2026-12-22):** Agent chat › **Budget** (the bar above the message box; shown with a folder open). Type
any of turns, tokens and seconds (empty = no limit) and press **Set budget**; the bar then shows `spent of limit` on
each axis. The budget counts Agent turns (Tools on). The shell (`app/src-tauri/src/budget.rs`, one `Ledger` per
window, emptied when another folder opens) holds the ledger; `agent::agent_send` runs each turn through
`agent_turn::BudgetTurn` in the core:

1. **Reserve** one turn after the one-turn-at-a-time flag is taken and BEFORE anything is dispatched; a paused or
   spent budget refuses the turn with the core's message.
2. **Release** the turn when the gateway refuses it before any step was answered (also on every early return: an
   unused reservation is given back on drop).
3. **Settle** after the turn (also when the person pressed Stop): tokens = an estimate, added up over
   **every model step**, of everything sent (system prompt, conversation, tool results so far) plus the answer text and
   tool calls received (`context::estimate`, about 4 characters per token); seconds = the turn's wall-clock time.

At a limit the bar shows **Paused** with why; the person types how much to add and presses **Extend**, then
**Resume** (resume is refused while a limit is still reached). **Pause** stops further turns at once. Commands:
`budget_get`, `budget_set`, `budget_extend`, `budget_resume`, `budget_pause`; extend and resume pass
`Actor::Person` because only this person UI calls them. Limits are range-checked in the shell (up to 10 000 turns,
1 000 000 000 tokens, 604 800 seconds).

## 5. Dependencies

None new (std, serde).

## 6. Limitations & known risks

* Token counts come from the model client; a backend that reports none only counts turns and seconds.
* A turn already running is not cut off when it crosses a limit; the task pauses after it.
* In the IDE, token counts are an estimate (gateways do not report usage to this client yet) and seconds include
  time the turn waited on the person's approval cards. Plain chat (Tools off) and Missions are not counted yet.
* Child agents (`add_child`) are not used by the IDE chat; the NEXUS engine and TandemForge ports are still open
  (plan row stays `[~]`).

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| "The task used all its turns. Extend the budget or stop." | Extend, then resume |
| "Only you can change a budget." | An agent tried to extend or resume |
| "That agent already has a turn waiting." | Settle or release the open reservation first |

## 8. Test evidence

`core/src/budgets.rs` tests (5). Run folder: [`HistoryTest/runs/2026-12-22_035640Z_ide-core_83f4d17`](../../HistoryTest/runs/2026-12-22_035640Z_ide-core_83f4d17/RUN.md).

UI (2026-12-22): 6 ui-smoke checks (Set budget sends the limits; the limit pauses the task and says why; a turn over
budget is refused; Resume is refused while the limit is reached; extend then resume; Clear budget). The fake core in
ui-smoke stands in for the shell; the reserve/release/settle hook is compiled and clippy-clean in the shell job and
the ledger rules are covered by the core tests. Full ci.yml replay: [`HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284`](../../HistoryTest/runs/2026-12-22_073833Z_ide-app_87f9284/RUN.md) (ui-smoke 194 passed, 0 failed).

Hook (2026-12-22): `core/tests/agent_turn.rs` runs whole turns with the real client against an HTTP fake gateway: reserved
while running, settled, nothing sent over budget, released on a refused turn, spent on Stop, extend and resume. Writing
them found two faults, now fixed with regression tests: a turn whose first step answered with tool calls only and whose
later step was refused was given back for free, and only the first request's messages were counted, so text read by tools
was free. Token figures are therefore higher than before for the same work. Reading the code also found a small race in
`budget_set` (a turn starting at that moment could lose its reservation), fixed by order of locking.
Full ci.yml replay: [`HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d`](../../HistoryTest/runs/2026-12-22_080837Z_ide-app_f10731d/RUN.md) (core 492 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 206 passed, 0 failed).

Replacing the budget (2026-12-22): the step moved from the shell to `agent_turn::replace_budget` and has 2 tests; one starts a
turn at the exact moment the running check is made, and fails when the check is put before the lock again. The neighbouring
fix, dropping a turn's proposals when another folder was opened meanwhile, moved to `agent_turn::switch_folder` and
`return_pending` with 2 tests, which fail without the folder check or when the lock is let go early. Run: [`HistoryTest/runs/2026-12-22_085955Z_ide-app_2d05cb1`](../../HistoryTest/runs/2026-12-22_085955Z_ide-app_2d05cb1/RUN.md) (core 509 passed, 0 failed, 6 ignored; webview unit 19 passed; ui-smoke 214 passed, 0 failed).
