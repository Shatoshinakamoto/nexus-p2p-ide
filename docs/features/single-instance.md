# One window per start, and the running marker

* **Status:** built 2026-12-26, plan row FQK-41. Checked on Linux with the real program. **Not tested on Windows or
  macOS yet.**
* **Code:** `core/src/instance.rs` (rules, lock, marker), `app/src-tauri/src/instance.rs` (command line, window),
  `scripts/single_instance_e2e.py` (check with the real program).

## 1. Overview
Starting the IDE a second time brings the window that is already open to the front. `--version` prints the version. And
another program of the same person, NEXUS Desktop for example, can see from a small file whether the IDE runs and in
which version. The IDE opens no port for this.

## 2. How it works
```mermaid
flowchart TD
  S[start] --> A{command line}
  A -->|--version| V[print, end]
  A -->|anything unknown| X[message, exit code 2]
  A -->|nothing| L{lock free?}
  A -->|--new-window| N{lock free?}
  L -->|yes| F[first instance: write marker, open window]
  L -->|no| R[write ide.show, end]
  R -.-> F
  N -->|yes| F
  N -->|no| W[open an extra window, no marker]
```
Three files in the app data folder ([files/app-data.md](../files/app-data.md)):

| File | Content | Life |
|---|---|---|
| `ide.lock` | empty | The first instance holds an operating system lock on it. The system frees the lock when the process ends, whatever the reason |
| `ide.running.json` | `{"schema":"p2p-ide-running/v1","version":"0.1.0","startedAt":1798243200}` (seconds since 1970) | Written at the start, removed at a normal end |
| `ide.show` | the word `show`; never read | Written by a second start; the first instance looks for it about twice a second and removes it |

**The rule for a reader**, which must look at both files:

| `ide.lock` | `ide.running.json` | Meaning |
|---|---|---|
| held by a process | there and readable | running, in that version |
| not held | there | **unknown**: the last run was cut off |
| not held | missing | not running |

To test the lock, ask for a shared lock without waiting (`flock(LOCK_SH \| LOCK_NB)`, on Windows `LockFileEx` with
`LOCKFILE_FAIL_IMMEDIATELY`) and give it back at once. The marker alone says nothing, and it holds no process id on
purpose: a process id is given to another program after a while.

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| Text on the command line that opens a path, a link or a prompt | exact match against two constants; anything else ends the program before a window, a file or the network is touched, and is not repeated | CWE-88, CWE-20 |
| Another program talks to the IDE | no port and no message: the most it can do is to bring the window to the front | CWE-306, NIST CM-7 |
| A marker left by a killed IDE is taken for a running one | the lock decides, not the file | CWE-345 |
| Other accounts read or replace the files | 0600 in a 0700 folder (Windows: the user's profile); a link in place of a file is refused | CWE-276, CWE-59 |
| The marker gives something away | version and start time only: no path, name, project or process id | CWE-200 |

This is a convenience and not a protection. Another program of the same person can hold the lock or delete the files. Two
windows on one folder stay safe because of the file locks of the features themselves, not because of this.

## 4. How to use it
Start the IDE as usual. For two agents in two folders at the same time, open an extra window with `--new-window`
([agent-worktrees.md](agent-worktrees.md)). Options, exit codes and examples: [commands/p2p-ide.md](../commands/p2p-ide.md).

## 5. Dependencies
None new: file locks of the Rust standard library.

## 6. Limitations and known risks
* The system may let the window blink in the task bar instead of putting it in front. That is its protection against
  programs that steal the keyboard.
* An extra window has no marker. When the first window is closed and an extra one stays open, a reader sees "not
  running", and the next plain start opens a window as the first instance.
* If the data folder cannot be used, the IDE starts without lock and marker and writes an audit line.
* NEXUS Desktop does not read the marker yet.

## 7. Troubleshooting
| Problem | What to do |
|---|---|
| A second start does nothing visible | The first window may be on another desktop or minimised by the system; look in the task bar |
| No window opens at all and the program ends | Another IDE process still holds the lock, perhaps one that hangs. End it; the lock is free at once |
| `p2p-ide: the only options are --version and --new-window` | Opening a folder from the command line is not built |

## 8. Test evidence
Unit tests in `core/src/instance.rs`; the real program with 20 second starts and 20 kills:
[commands/single-instance-e2e.md](../commands/single-instance-e2e.md). Runs: [2026-12-26_150617Z_core_5a3fa31](../../HistoryTest/runs/2026-12-26_150617Z_core_5a3fa31/RUN.md), [2026-12-26_150120Z_shell_1bdfcfe](../../HistoryTest/runs/2026-12-26_150120Z_shell_1bdfcfe/RUN.md)
