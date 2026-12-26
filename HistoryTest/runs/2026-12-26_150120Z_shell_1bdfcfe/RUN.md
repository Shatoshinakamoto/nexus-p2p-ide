# 2026-12-26_150120Z_shell_1bdfcfe — One window per start on the final code: 20 second starts and 20 kills of the real program (FQK-41)

- **Date (UTC) / duration:** 2026-12-26T15:01:20Z / 24.9 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 1bdfcfe17678af0f3cdf35baecdb59c27298b6a3 / not recorded
- **Area / components under test:** shell (e2e test)
- **Machine:** cloud container

## What was tested and why

The same 16 checks as before, on the program with the corrected core.

## How it was run

The debug build of this commit on a virtual X11 screen; a fresh temporary data folder. Linux only; Windows and macOS were not tested.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 24.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1bdfcfe17678` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150120Z_shell_1bdfcfe`
