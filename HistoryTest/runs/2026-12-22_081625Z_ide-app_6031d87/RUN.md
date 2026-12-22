# 2026-12-22_081625Z_ide-app_6031d87 — Webview job after the checkpoint label fix

- **Date (UTC) / duration:** 2026-12-22T08:16:25Z / 39.1 s
- **Requested by / task or thread:** Community sharing hub (CSH-23 publish)
- **Commit / branch / PR:** 6031d87eab4b7b6dacff0414c62f881dde55cdd4 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Label layout in CheckpointsSection.tsx; the UI smoke test failed on GitHub because the label had zero width with the runner's fonts

## How it was run

npm test, npm run build, npm run ui-smoke

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (packages); exit code 0; duration 39.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6031d87eab4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/csh23-ui.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_081625Z_ide-app_6031d87`
