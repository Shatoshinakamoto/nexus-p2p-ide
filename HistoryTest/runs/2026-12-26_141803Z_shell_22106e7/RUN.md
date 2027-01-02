# 2026-12-26_141803Z_shell_22106e7 — One window per start on today's main: 20 second starts and 20 kills of the real program (FQK-41)

- **Date (UTC) / duration:** 2026-12-26T14:18:03Z / 19.1 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 22106e71e6f15220ab167e4ab4be2ba959dbce66 / not recorded
- **Area / components under test:** shell (e2e test)
- **Machine:** cloud container

## What was tested and why

The same 16 checks as the run of 13:54 UTC, on the program that also has main's changes of 2026-12-26 (window lease, records, question before closing).

## How it was run

The debug build of this commit on a virtual X11 screen; a fresh temporary data folder; needs xvfb and xdotool. Linux only; Windows and macOS were not tested.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped not counted; exit code 0; duration 19.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `22106e71e6f1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141803Z_shell_22106e7`
