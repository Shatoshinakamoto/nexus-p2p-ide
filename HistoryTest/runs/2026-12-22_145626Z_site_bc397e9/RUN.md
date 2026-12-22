# 2026-12-22_145626Z_site_bc397e9 — Documentation site: every visual checked against the code, strict mode

- **Date (UTC) / duration:** 2026-12-22T14:56:26Z / 1.3 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** bc397e9003f8ea52a348e7336fb6967bb16e0878 / not recorded
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The 56 visuals of the documentation site. Every step names a source file and names in it; the check opens each file and looks for each name, and now also refuses an illustration without that. Also the site's other checks and its tests.

## How it was run

Node.js test runner and the site's own checkers in a Linux container. No network, no app build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0 (packages); exit code 0; duration 1.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check-flows.mjs --strict && node site/tools/check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_145626Z_site_bc397e9`
