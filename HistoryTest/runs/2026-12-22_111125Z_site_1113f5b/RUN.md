# 2026-12-22_111125Z_site_1113f5b — Site checks after linking the NEXUS sites from one list

- **Date (UTC) / duration:** 2026-12-22T11:11:25Z / 0.1 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** 1113f5bfae64567e9026a4af97b925959531281f / claude/project-thread-y2fgpw
- **Area / components under test:** site (build test)
- **Machine:** cloud container

## What was tested and why

The built documentation site in site/ after the shared list of NEXUS sites (site/tools/ecosystem.json) replaced the hand-written project lists, and after vercel.json was limited to main and site-preview branches. Checked: internal links and assets, no inline script or style, the Content-Security-Policy in vercel.json, and the three cross-site rules (promised pages exist, links only to promised pages of the other sites, repository links only to the public allow-list).

## How it was run

node site/tools/check.mjs, then node site/tools/check-ecosystem.mjs --site ide, on the committed site. No network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

check.mjs: 8 pages, 225 internal links and assets, no problems. check-ecosystem: 95 links to other NEXUS sites (15 different pages), 0 problems.

passed 2, failed 0, skipped 0; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node site/tools/check.mjs && node site/tools/check-ecosystem.mjs --site ide

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_111125Z_site_1113f5b`
