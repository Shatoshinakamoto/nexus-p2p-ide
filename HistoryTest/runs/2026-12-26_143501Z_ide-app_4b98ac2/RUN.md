# 2026-12-26_143501Z_ide-app_4b98ac2 — IDE checks with the easy-to-use window (UIX-31)

- **Date (UTC) / duration:** 2026-12-26T14:35:01Z / 146.4 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 4b98ac249b86ef7ce01833dd69d09a7e7b9e5eea (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (other test)
- **Machine:** cloud container

## What was tested and why

Core, Tauri shell, webview unit tests, build, browser test and npm audit gate, as in CI

## How it was run

The steps of ci.yml in one script, in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 39, failed 0, skipped 0 (packages); exit code 0; duration 146.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4b98ac249b86` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143501Z_ide-app_4b98ac2`
