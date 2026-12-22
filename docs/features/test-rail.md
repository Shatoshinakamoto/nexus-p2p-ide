# Test rail (SHP-8)

Plan: [roadmap/SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md) row SHP-8. Code: `core/src/test_rail.rs`,
`core/src/testparse.rs`, `app/src-tauri/src/run.rs`, `app/src/components/TestRail.tsx`, `app/src/lib/testRail.ts`.
Idea credited to Sheprd's test rail (Apache-2.0, behaviour read from its docs, no code copied; see `CREDITS.md`).

## 1. Overview

While a run from **Run and test** is going on, a panel on the right lists each test as it passes, fails or is skipped,
with the counts so far. Before, the person saw nothing until the whole run was over.

The rail only informs. **The command's exit status is the verdict**, also when no test was recognised and also when the
rail shows only green tests but the command failed.

## 2. How it works

```mermaid
sequenceDiagram
  participant P as Program in the sandbox
  participant R as Runner (reader threads)
  participant T as RailParser (core)
  participant S as run_start (shell)
  participant V as TestRail.tsx
  P->>R: output, in pieces
  R->>T: feed(stream, piece)
  T->>T: cut into lines, one result per line
  loop every 100 ms, if something changed
    T->>S: RailUpdate (changed tests, counts)
    S->>V: onRail channel
  end
  P-->>R: exit status
  R-->>V: RunResult (the verdict)
```

* The parser is incremental: it keeps the unfinished line of each stream and the list of tests, never the whole output.
* It shares its failure rules with the summary parser (`testparse.rs`) and reads pytest, unittest, go and cargo output by
  the chosen framework. For `npm`, `make` and commands it tries all of these, TAP, and the marks of jest, vitest, mocha
  and node's own reporter (`✓`, `✕`, `○`).
* These frameworks print test names only when asked, so runs started by the person use `pytest -v`,
  `unittest discover -v` and `go test -v ./...`, with Python output unbuffered. cargo prints names already.
* Verbose output is long, so these runs keep the start and the end of each stream (64 KiB in all) with a note between.
* For a command, the panel opens only once a test is recognised.
* A test that passed and then fails in its clean-up turns to failed. It never turns back.

| Interface | Meaning |
|---|---|
| `run_start` argument `onRail` | channel of `RailUpdate {tests: [{id, name, state}], passed, failed, skipped, more}`; `state` is `passed`, `failed` or `skipped`; `more` is true when a limit was reached |

## 3. How it is secure

Trust boundary: the output is written by the program under test, which may be hostile.

| Threat | Control | Reference |
|---|---|---|
| Markup or scripts in a test name | shown only as React text; ui-smoke feeds an `<img onerror>` name and checks nothing ran | CWE-79 |
| Terminal escapes and control characters | removed before a name leaves the core | CWE-150 |
| Endless output, lines or tests | 16 KiB per line, 64 MiB and 5000 tests per run, 200 characters per name, 10 updates a second; the runner's own limits stay | CWE-400, CWE-770 |
| Slow parsing on crafted text | one pass per line, no regular expressions | CWE-1333 |
| A program prints fake results | the verdict comes from the exit status only; nothing in the rail is run or followed, and the chat model does not get it | OWASP LLM01 |
| A slow window holds up the program | updates go out on a thread of their own; the readers never wait for the window | CWE-400 |
| Output in the audit log | nothing new is logged; the fixed words "run started" stay | CWE-117, CWE-532 |

The commands stay fixed words per framework and run in the same sandbox as before. No formal compliance is claimed; that
needs an assessment.

## 4. How to use it

1. Open a folder and choose the flask icon (**Run and test**).
2. Choose where to run, **Tests** and a framework, and press the run button.
3. Watch the panel on the right. Failed tests stand first; the full list follows in the order of the run.
4. Read the verdict when the run ends. Close the panel with **x**; the next run opens it again.

## 5. Dependencies

None new (std, serde, React and lucide-react as already pinned), so no new CVE check was needed.

## 6. Limitations & known risks

* The **gateway sandbox** sends its output only when the run is over, so its tests all appear at the end. The local
  sandbox, container and Codex sandbox show them live.
* Runs asked for by the chat agent or the Agent workspace have no rail.
* `npm` and `make` show what the project's own test tool prints. jest prints single tests only for one file or with
  `--verbose`.
* go prints a package's tests when that package is done. The result card counts go **packages**, the rail counts tests.
* unittest: a test with a doc string is listed by the doc string's first line; if it fails, it is listed a second time by
  its name when the summary is printed. Expected failures count as skipped, so counts can differ from the result card.
* A program can print fake lines; see section 3.
* There is no Stop button for a run; the time limit ends it.
* Checked live on Linux only. The Windows code was type-checked for `x86_64-pc-windows-gnu`, not run. Containers and the
  Codex sandbox were not run with a rail.

## 7. Troubleshooting

| What you see | Meaning |
|---|---|
| "No test results were recognised in the output" | the tool prints no line per test; turn on its verbose output |
| All green, but the verdict is failed | the command failed outside a test (coverage limit, collection error); read the output |
| All tests appear at once at the end | gateway sandbox, or a tool that buffers its output |
| "There is more output than the rail reads" | a limit from section 3 was reached |

## 8. Test evidence

* Core: 10 tests in `core/src/test_rail.rs` (each format, output cut at any byte, hostile text, limits, updates during a run)
  and one real run in the Linux sandbox (`a_test_rail_follows_a_run_in_the_sandbox`).
* Webview: 4 unit tests (`app/tests/testRail.test.ts`) and 9 ui-smoke checks, with the fake core standing in for the shell.
* By hand on 2026-12-22: real pytest, unittest, go, cargo and node test projects through the local sandbox.
* Full ci.yml replay: [`HistoryTest/runs/2026-12-22_091627Z_ide-app_8badb87`](../../HistoryTest/runs/2026-12-22_091627Z_ide-app_8badb87/RUN.md) (core 532 passed, 0 failed, 6 ignored; webview unit 23 passed; ui-smoke 236 passed, 0 failed).
