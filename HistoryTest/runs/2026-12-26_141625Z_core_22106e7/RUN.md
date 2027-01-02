# 2026-12-26_141625Z_core_22106e7 — IDE core after joining today's main: format, lint, all tests (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T14:16:25Z / 54.9 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 22106e71e6f15220ab167e4ab4be2ba959dbce66 / not recorded
- **Area / components under test:** core (integration test)
- **Machine:** cloud container

## What was tested and why

The hand-off, the secret check, the running marker and everything else in the core, together with the changes that reached main on 2026-12-26. New since the run of 13:59 UTC: one scanner for name = value secrets, a removed check leaves a deletion mark, the board text of a turn is masked when an old board holds a key.

## How it was run

Replay of the ci.yml job core.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 54.9 s.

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
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141625Z_core_22106e7`
