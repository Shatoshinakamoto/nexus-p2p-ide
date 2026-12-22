# 2026-12-22_140359Z_docs_785480e — Docs checks after the FocusQueue row correction and the licence decision (FQK)

- **Date (UTC) / duration:** 2026-12-22T14:03:59Z / 0.7 s
- **Requested by / task or thread:** thread: Bring FocusQueue and Kairos IDE ideas in
- **Commit / branch / PR:** 785480e37f04614fd83080083f351bd511ae7109 (plus uncommitted changes) / not recorded
- **Area / components under test:** docs (other test)
- **Machine:** cloud container

## What was tested and why

The generated wave-2 table no longer lists FocusQueue rows as verified, and the ideas plan holds the owner's licence decision. This run checks the table, the roadmap census, conflict markers and the site rules.

## How it was run

Table assertion in Python, scripts/universal_roadmap_inventory.py --check with its tests, scripts/mend_conflicts.py --check, site/tools/check.mjs, in the cloud checkout with the uncommitted docs change.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `785480e37f04` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_140359Z_docs_785480e`
