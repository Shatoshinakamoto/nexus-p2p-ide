# 2026-12-22_175141Z_site_1ba38af — Documentation site: page, link, flow and diagram checks after the guides were rewritten

- **Date (UTC) / duration:** 2026-12-22T17:51:41Z / 4.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 1ba38affe3b43c194c7a8d316925091a1fd27292 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

All 163 pages of the documentation site after 40 guides, tutorials and examples were rewritten from the code: unit tests of the site tools, the page checker (commands, options, labels, files and variables named on a page must exist), internal links, visuals, diagrams, and the links between the four sites.

## How it was run

node --test on the site tools, then site/tools/check.mjs on the committed pages and check-ecosystem.mjs for the shared cross-site file.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 48, failed 0, skipped 0 (packages); exit code 0; duration 4.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check.mjs && node site/tools/check-ecosystem.mjs --site ide

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_175141Z_site_1ba38af`
