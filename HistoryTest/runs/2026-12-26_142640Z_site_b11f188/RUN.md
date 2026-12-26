# 2026-12-26_142640Z_site_b11f188 — Public site after the changes of 26 December: tools, pages, step pictures and a browser check of every page

- **Date (UTC) / duration:** 2026-12-26T14:26:40Z / 36.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** b11f188968192e34213a9f8e81be364b70c28fc4 (plus uncommitted changes) / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

All pages of the public site, the 56 step-by-step pictures against the code, the links to the other NEXUS sites, old addresses, the site map, and every page in a real browser at desktop and phone size.

## How it was run

Node.js tests and checkers of site/tools, then browse.mjs (Chromium), one process for each size.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 0 (packages); exit code 0; duration 36.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b11f18896819` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142640Z_site_b11f188`
