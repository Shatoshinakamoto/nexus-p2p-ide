# 2026-12-22_145828Z_site_17f6b35 — Documentation site: checks after rewording nine visuals

- **Date (UTC) / duration:** 2026-12-22T14:58:28Z / 0.8 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** 17f6b35b54e248bde943832d7677f351a66a82a6 / not recorded
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The site checks and tests after nine visuals were reworded.

## How it was run

Node.js test runner and the site's own checkers in a Linux container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0 (packages); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_145828Z_site_17f6b35`
