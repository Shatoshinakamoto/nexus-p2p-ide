# 2026-12-26_125240Z_site_496a72b — Documentation site: every page opened in a real browser, page checks, site tools

- **Date (UTC) / duration:** 2026-12-26T12:52:40Z / 54.6 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 496a72b68e5d0eaef63c83fd870b1edfc64a3eea / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

All 168 pages at desktop and phone size after four guides were brought in line with main of 26 December, the unit tests of the site tools, the link check and the check of links to the other sites.

## How it was run

node --test on the site tools, check.mjs, check-pages.mjs and check-ecosystem.mjs on the committed pages, then browse.mjs: Chromium through Playwright, pages served on 127.0.0.1 with the headers of site/vercel.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 56, failed 0, skipped 0 (packages); exit code 0; duration 54.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check.mjs && node site/tools/check-pages.mjs && node site/tools/check-ecosystem.mjs --site ide && node site/tools/browse.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125240Z_site_496a72b`
