# 2026-12-26_201705Z_sheets_a0d53d4 — Corrections for sheets, merged with main (73)

- **Date (UTC) / duration:** 2026-12-26T20:17:05Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** a0d53d4204b58d9e57b3626ca08044cd84f8f7c0 / not recorded
- **Area / components under test:** sheets (integration test)
- **Machine:** cloud container

## What was tested and why

Click on a preview problem in a subfolder, 50 marks per sheet, large files without a checker, deleted files on cards, the copy script.

## How it was run

Cloud container: core tests, interface unit tests, window check in headless Chromium.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

core 707, unit 43, window 357 passed. Clippy and fmt of core and shell clean, npm audit gate and script tests pass. The 8 skipped core tests need a gateway or a sandbox.

passed 1107, failed 0, skipped 8.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a0d53d4204b5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201705Z_sheets_a0d53d4`
