# 2026-12-26_151429Z_ide-app_5e1be66 — OMS-I1..I4: sheets, file checkers and specification cards

- **Date (UTC) / duration:** 2026-12-26T15:14:29Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 5e1be66426e8076b2871a027ddd66681f7ccc907 / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The CI jobs core, shell, webview and supply chain for the four spreadsheet rows OMS-I1 to OMS-I4. The page test opens a sheet, sees live problems and calculated values, saves an agent's file with an error, refuses 'done' while a checker fails, and walks a specification card from goal to archive.

## How it was run

The commands of ci.yml on Linux in the cloud. The page test drives the built page in headless Chromium with a stand-in for the desktop shell, so the real window on Windows is not covered. cargo audit 0.23.0 was used instead of 0.22.1.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Core: 644 passed, 0 failed, 8 ignored. Page unit tests: 43 passed. Page test: 341 passed, 0 failed. Format and Clippy clean for core and shell. npm audit gate passed, no conflict markers.

passed 1028, failed 0, skipped 8.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `5e1be66426e8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ui-smoke-run.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ide-core2.log`: log of the run
- `logs/ide-npm2.log`: log of the run
- `logs/ui-smoke.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151429Z_ide-app_5e1be66`
