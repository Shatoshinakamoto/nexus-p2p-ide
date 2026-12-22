# 2026-12-22_184813Z_docs_8990f23 — Site check repeated with the build packages installed (FocusQueue and Kairos-IDE plan refresh)

- **Date (UTC) / duration:** 2026-12-22T18:48:13Z / 0.8 s
- **Requested by / task or thread:** FocusQueue and Kairos concepts thread (cloud)
- **Commit / branch / PR:** 8990f23a1b087261da271a979abbae1dbbe1e8f7 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

Run 2026-12-22_184741Z_docs_12d9a4e stopped at the site checker because this container did not have the new package markdown-it that the checker needs. The other checks had passed. Same commit content, packages installed from the lock file with npm ci.

## How it was run

npm ci in site/tools, then the site checker. Docs only: no code was built or run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8990f23a1b08` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_184813Z_docs_8990f23`
