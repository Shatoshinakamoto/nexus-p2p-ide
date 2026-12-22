# 2026-12-22_093539Z_ide-app_5dfdf32 — Full ci.yml replay after the fix of one outdated test: checkpoint and lock table fixes

- **Date (UTC) / duration:** 2026-12-22T09:35:39Z / 89.9 s
- **Requested by / task or thread:** coordinator task: fix PC check findings SHP-PC-1 and SHP-PC-2
- **Commit / branch / PR:** 5dfdf32d01c2a7bfaf1c6a654ae3b35158061864 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Same fixes as run 2026-12-22_093327Z_ide-app_eba6e6d (which failed on one integration test that still expected a damaged table to be left in place); that test now expects it set aside as .bad.

## How it was run

ci.yml jobs core and shell, then webview; CARGO_BUILD_JOBS=2; supply-chain job not run: no dependency or lockfile changed. Linux only: Windows behaviour is rechecked on the PC (SHP-PC-1, SHP-PC-2).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (packages); exit code 0; duration 89.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5dfdf32d01c2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_093539Z_ide-app_5dfdf32`
