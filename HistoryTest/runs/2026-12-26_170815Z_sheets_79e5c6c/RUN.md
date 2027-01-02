# 2026-12-26_170815Z_sheets_79e5c6c — Sheets, checkers and spec cards after merging main

- **Date (UTC) / duration:** 2026-12-26T17:08:15Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 79e5c6c79ef81d45a669b46793e29c49d611698d / not recorded
- **Area / components under test:** sheets (integration test)
- **Machine:** cloud container

## What was tested and why

The branch of PR 71 after joining it with the hand-off import of main.

## How it was run

The commands of ci.yml, in the cloud container; cargo audit not repeated, no lockfile change of our own in this merge.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Core 695 passed, 8 ignored; page test 349 passed; type check, unit tests, build, clippy and format of core and shell clean; npm audit gate passed.

passed 1044, failed 0, skipped 8.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `79e5c6c79ef8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/i-ct.log`: log of the run
- `logs/i-n.log`: log of the run
- `logs/i-sc.log`: log of the run
- `logs/i-ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_170815Z_sheets_79e5c6c`
