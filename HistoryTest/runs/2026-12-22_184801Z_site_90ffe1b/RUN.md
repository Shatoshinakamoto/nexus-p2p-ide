# 2026-12-22_184801Z_site_90ffe1b — Documentation site: every page opened in a real browser, page checks, site tools

- **Date (UTC) / duration:** 2026-12-22T18:48:01Z / 52.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 90ffe1b55ecb73be077ff85ed429c935b60b661b / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

All 167 pages of the documentation site at desktop (1440 x 900) and phone size (390 x 664, touch): console errors, files that do not load, requests to other addresses, pages wider than the screen, pictures, layout marks, the 56 step pictures, search, menu and theme button. Also the unit tests of the site tools and the page checker, after the guide to benchmark scores and browse.mjs were added.

## How it was run

node --test on the site tools, check.mjs and check-ecosystem.mjs on the committed pages, then browse.mjs: Chromium through Playwright, pages served on 127.0.0.1 with the headers of site/vercel.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 54, failed 0, skipped 0 (packages); exit code 0; duration 52.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check.mjs && node site/tools/check-ecosystem.mjs --site ide && node site/tools/browse.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_184801Z_site_90ffe1b`
