# 2026-12-22_174035Z_docs-shots_562eb95 — IDE documentation screenshots (10) from the built webview with the ui-smoke fake bridge

- **Date (UTC) / duration:** 2026-12-22T17:40:35Z / 29.1 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 562eb958d38b1b06ead6a3af8b5314919c99e834 / not recorded
- **Area / components under test:** docs-shots (e2e test)
- **Machine:** cloud container

## What was tested and why

Builds the interface and retakes the ten pictures for README.md, docs/user-guide.md and the public site. Each step must find its page and buttons; a failure stops the run. The pictures show sample data, not a live model.

## How it was run

npm run build in app/, then node tests/docs-shots.mjs into a scratch folder (headless Chromium, 1400x860, the review of a change at 1760x1081, CSP from tauri.conf.json). The sample project's four tests were run with pytest 9.1.1 before; their output is what the pictures show.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0; exit code 0; duration 29.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd app && npm ci --ignore-scripts && npm run build && node tests/docs-shots.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_174035Z_docs-shots_562eb95`
