# 2026-12-26_132042Z_ide-app_644e31b — Finished protections connected to the window, and smaller faults: core, shell and webview jobs

- **Date (UTC) / duration:** 2026-12-26T13:20:42Z / 155.2 s
- **Requested by / task or thread:** Claude (Sheprd thread)
- **Commit / branch / PR:** 644e31b271e9d29acd319b0f635e91abdca6d5f9 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The three CI jobs on the second stack: parts of a change, undo, key check before a commit, risk mark, records, putting mission files back, outline, folder notice, Stop at once, files only in the project

## How it was run

The commands of the CI jobs core, shell and webview, on Linux in the cloud

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 32, failed 0, skipped 0 (packages); exit code 0; duration 155.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `644e31b271e9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_132042Z_ide-app_644e31b`
