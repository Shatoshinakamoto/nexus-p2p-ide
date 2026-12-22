# 2026-12-22_133045Z_site_92d0f97 — Visuals page rules: flow files checked against the code (13 tests) plus site checks

- **Date (UTC) / duration:** 2026-12-22T13:30:45Z / 1.1 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** 92d0f97333185c9a1990997e9f85365c216e3ffd / claude/project-thread-y2fgpw
- **Area / components under test:** site (unit test)
- **Machine:** cloud container

## What was tested and why

The new rules for the Visuals page of the documentation site: a flow file is validated, every source file and name it cites must be in the repository, flow text is escaped on output. Run because the page script used to hold 60 panels whose text nothing compared with the code.

## How it was run

Node.js built-in test runner on site/tools/flows.test.mjs (13 tests, hostile inputs: path traversal, a link out of the repository, markup in flow text, unknown keys, overclaiming words) and site/tools/site-live.test.mjs (8 tests); then the flow checker, the whole-site checker, the cross-site link checker and the conflict-marker check. No network, no model, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

21 tests pass, 0 fail. check-flows: 1 flow checked against the code, 59 older illustrations left, 0 problems. check.mjs: 8 pages, no problems. check-ecosystem: 0 problems. mend --check: 0 files with conflict markers.

passed 21, failed 0, skipped 0; exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/flows.test.mjs site/tools/site-live.test.mjs && node site/tools/check-flows.mjs && node site/tools/check.mjs && node site/tools/check-ecosystem.mjs --site ide && python3 -I scripts/mend_conflicts.py --check

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133045Z_site_92d0f97`
