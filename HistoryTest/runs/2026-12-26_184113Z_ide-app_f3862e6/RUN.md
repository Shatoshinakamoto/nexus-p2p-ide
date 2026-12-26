# 2026-12-26_184113Z_ide-app_f3862e6 — IDE findings joined with main (#71): local replay of the GitHub jobs

- **Date (UTC) / duration:** 2026-12-26T18:41:13Z / 1241.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f3862e6efdf3e1f1cb6573b3daf9a2ce8c58b4af (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 114, failed 0, skipped 0 (packages); exit code 1; duration 1241.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `f3862e6efdf3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_184113Z_ide-app_f3862e6`
