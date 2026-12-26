# 2026-12-26_225214Z_sheets_6054a92 — PR 76 with main through 79: the workflow's commands

- **Date (UTC) / duration:** 2026-12-26T22:52:14Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 6054a92ac9debe42bab06f0b24e0da2b8949a05d / 76
- **Area / components under test:** sheets (integration test)
- **Machine:** cloud container

## What was tested and why

The whole workflow before merging, because GitHub's run has not finished.

## How it was run

Cloud container: cargo fmt, clippy and tests of core, clippy of the shell, npm test, build, window check in headless Chromium, npm audit gate, cargo audit, script tests.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

core 721, unit 49, window 363 passed.

passed 1133, failed 0, skipped 8.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `6054a92ac9de` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ide-core.log`: log of the run
- `logs/ide-smoke.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225214Z_sheets_6054a92`
