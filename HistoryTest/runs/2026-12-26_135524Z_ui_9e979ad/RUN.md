# 2026-12-26_135524Z_ui_9e979ad — IDE window: type check, unit tests, build and browser smoke test with the hand-off panel (FQK-6/8/42)

- **Date (UTC) / duration:** 2026-12-26T13:55:24Z / 51.7 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 9e979ad16055aa5b407652c205e50fc0dbab804a (plus uncommitted changes) / not recorded
- **Area / components under test:** ui (integration test)
- **Machine:** cloud container

## What was tested and why

The hand-off panel (preview, what was masked, conflicts, deletions, import), the held state on a card, and everything the window did before. The Tauri side is a mock here; the real commands are covered by the core tests.

## How it was run

Replay of the ci.yml job webview with the packages of the lock file already installed, playwright 1.63.0, headless Chromium.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 0 (packages); exit code 0; duration 51.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd app && npm ci --ignore-scripts && npm test && npm run build && npm install --no-save --ignore-scripts playwright@1.63.0 && npx playwright install chromium && npm run ui-smoke

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135524Z_ui_9e979ad`
