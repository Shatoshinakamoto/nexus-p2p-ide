# 2026-12-22_181445Z_ui_f0afe60 — IDE window: unit tests, build, window checks, pictures (NBS-51)

- **Date (UTC) / duration:** 2026-12-22T18:14:45Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** f0afe60 / not recorded
- **Area / components under test:** ui (integration test)
- **Machine:** cloud container

## What was tested and why

The score panel, the scores in the model lists and the minimum per kind of work in the built window.

## How it was run

Replay of the ci.yml job webview (npm test, npm run build, npm run ui-smoke in headless Chromium against the fake shell), then app/tests/docs-shots.mjs for the pictures of the guide.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

30 unit tests and 290 window checks passed; type check and build ok; the two benchmark pictures came out byte-identical to the committed ones.

passed 320, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd app && npm ci --ignore-scripts && npm test && npm run build && npm run ui-smoke

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/benchmark-minimum.png`: other evidence
- `artifacts/benchmark-scores.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec-shots.log`: log of the run
- `logs/rec-web.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181445Z_ui_f0afe60`
