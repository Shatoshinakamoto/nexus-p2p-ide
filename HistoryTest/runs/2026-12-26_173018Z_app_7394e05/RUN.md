# 2026-12-26_173018Z_app_7394e05 — IDE window: unit tests and type check

- **Date (UTC) / duration:** 2026-12-26T17:30:18Z / 3.3 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 7394e050281a84ecd8bff1b358efc8ba6c66d443 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** app (unit test)
- **Machine:** cloud container

## What was tested and why

CommunityPanel.tsx, kind collection (CSH-53)

## How it was run

tsc and node --test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 32, failed 0, skipped 0 (packages); exit code 0; duration 3.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd app && npx tsc --noEmit && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173018Z_app_7394e05`
