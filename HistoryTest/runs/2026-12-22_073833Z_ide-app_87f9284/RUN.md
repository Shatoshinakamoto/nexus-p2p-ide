# 2026-12-22_073833Z_ide-app_87f9284 — Full ci.yml replay after SHP-1/6/14 UI (path locks, review notes, task budget)

- **Date (UTC) / duration:** 2026-12-22T07:38:33Z / 146.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 87f9284 / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Core job (unchanged core rebased onto CSH-23), Tauri shell (new locks.rs, review.rs, budget.rs commands and the budget hook in agent_send) and webview (PathLocksPanel, ReviewNotesPanel in DiffReview, BudgetBar in Agent chat), incl. ui-smoke in headless Chromium

## How it was run

ci.yml core job (cargo fmt --check, clippy -D warnings, cargo test --locked), shell job (cargo fmt --check, clippy -D warnings) and webview job (npm ci --ignore-scripts, npm test, npm run build, npm run ui-smoke)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (packages); exit code 0; duration 146.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `87f9284` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_073833Z_ide-app_87f9284`
