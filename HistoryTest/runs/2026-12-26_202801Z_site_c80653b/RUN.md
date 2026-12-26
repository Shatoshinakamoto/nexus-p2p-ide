# 2026-12-26_202801Z_site_c80653b — Whole IDE site after the comparison with main of 26 December, 20:30 UTC

- **Date (UTC) / duration:** 2026-12-26T20:28:01Z / 42.5 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** c80653bb475207ce0fec09532f90e1c197c8beed / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Tool tests, links, page rules, labs or flows, links to the other sites, and every page in Chromium at desktop and phone size, with the document and script checks of the workflow.

## How it was run

Built site served locally with its production headers; Chromium.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 58, failed 0, skipped 0 (tests); exit code 0; duration 42.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c80653bb4752` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_202801Z_site_c80653b`
