# 2026-12-26_174805Z_app_6ca8f6e — Shell, window, real browser and script checks

- **Date (UTC) / duration:** 2026-12-26T17:48:05Z / 120.2 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 6ca8f6ef1131427d91fada810fd303458621902f (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** app (other test)
- **Machine:** cloud container

## What was tested and why

CSH-33 and CSH-53

## How it was run

the commands of ci.yml, without cargo audit (no dependency changed)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 72, failed 0, skipped 0 (tests); exit code 0; duration 120.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see .github/workflows/ci.yml

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174805Z_app_6ca8f6e`
