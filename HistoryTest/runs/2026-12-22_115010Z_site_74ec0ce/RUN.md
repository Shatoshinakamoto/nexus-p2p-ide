# 2026-12-22_115010Z_site_74ec0ce — Site checks after merging main into the site branch

- **Date (UTC) / duration:** 2026-12-22T11:50:10Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74ec0ce39f9def799e2e7ab2a9cc20fe9900798f / PR-50
- **Area / components under test:** site (integration test)
- **Machine:** cloud container

## What was tested and why

The site's own checks (links, CSP rules, links to the other NEXUS sites) after main was merged into the site branch and the site was rebuilt.

## How it was run

Cloud container, branch claude/project-thread-y2fgpw.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the command in command.txt from the repository root after node site/tools/build.mjs.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115010Z_site_74ec0ce`
