# 2026-12-26_141802Z_shell_22106e7 — Desktop shell after joining today's main: format, lint, unit tests (FQK-6/8/41/42)

- **Date (UTC) / duration:** 2026-12-26T14:18:02Z / 0.9 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 22106e71e6f15220ab167e4ab4be2ba959dbce66 / not recorded
- **Area / components under test:** shell (unit test)
- **Machine:** cloud container

## What was tested and why

The Tauri shell with exchange.rs and instance.rs, together with main's new lease.rs and records.rs, the question before closing and the new board action checkRemove. The CI job checks format and lint; the unit tests were run as well.

## How it was run

Replay of the ci.yml job shell, then cargo test.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0; exit code 0; duration 0.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141802Z_shell_22106e7`
