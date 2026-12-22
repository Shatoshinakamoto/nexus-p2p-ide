# 2026-12-22_041814Z_ide-app_3da371a — Shell + webview CI replay after SHP-2 checkpoints UI

- **Date (UTC) / duration:** 2026-12-22T04:18:14Z / 49.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 3da371a / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Tauri shell (new checkpoints.rs commands) and webview (CheckpointsSection in Source Control), incl. ui-smoke in headless Chromium

## How it was run

CI shell job (cargo fmt --check, clippy -D warnings) and webview job (npm ci --ignore-scripts, npm test, npm run build, npm run ui-smoke)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (packages); exit code 0; duration 49.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3da371a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_041814Z_ide-app_3da371a`
