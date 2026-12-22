# 2026-12-22_120925Z_site_9a20216 — site-live workflow script tests and site checks

- **Date (UTC) / duration:** 2026-12-22T12:09:25Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9a20216bc65ac3909c5d3808ce83b4b7830839ab / claude/project-thread-y2fgpw
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The shell step of .github/workflows/site-live.yml (8 cases against a stand-in for gh), the site page and link check, the cross-site link check and the conflict-marker check.

## How it was run

node --test site/tools/site-live.test.mjs, then site/tools/check.mjs, check-ecosystem.mjs --site ide and scripts/mend_conflicts.py --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (packages); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out the commit and run the command in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120925Z_site_9a20216`
