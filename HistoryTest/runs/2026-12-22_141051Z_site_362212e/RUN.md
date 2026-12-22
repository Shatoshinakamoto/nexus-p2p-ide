# 2026-12-22_141051Z_site_362212e — Site: roadmap page from the plan files, goal totals removed, private name rule (36 tests) plus site checks

- **Date (UTC) / duration:** 2026-12-22T14:10:51Z / 0.7 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** 362212e5b4fbea67fb04bab4ca5aba873da7d76c / claude/project-thread-y2fgpw
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The public IDE site after the hand-typed roadmap with totals of generated idea lists was replaced by a page written from docs/ROADMAP.md, the hybrid plan and the test index, and after every page was written through the shared rule hidePrivate().

## How it was run

Node.js built-in test runner on all site/tools tests: ecosystem (8), roadmap (7), flows and site-live (21). Then the site checker, the flow checker and the cross-site link checker. The site was built before the run with node site/tools/build.mjs (8 pages). No network, no model, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0; exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node site/tools/build.mjs, then the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_141051Z_site_362212e`
