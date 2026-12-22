# 2026-12-22_093327Z_ide-app_eba6e6d — Full ci.yml replay: checkpoint line-ending/long-path fix and cross-process lock table fix

- **Date (UTC) / duration:** 2026-12-22T09:33:27Z / 107.3 s
- **Requested by / task or thread:** coordinator task: fix PC check findings SHP-PC-1 and SHP-PC-2
- **Commit / branch / PR:** eba6e6dfaeb75d3d6e07aa3b44febbe55a94edd2 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Tree at eba6e6d: checkpoints pin core.autocrlf/safecrlf/longpaths per git call; lock table uses unique temp files, an OS file lock and sets a damaged table aside. Four new tests.

## How it was run

ci.yml jobs core and shell, then webview; CARGO_BUILD_JOBS=2; supply-chain job not run: no dependency or lockfile changed. Linux only: the Windows behaviour itself is rechecked on the PC (SHP-PC-1, SHP-PC-2).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (packages); exit code 1; duration 107.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `eba6e6dfaeb7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_093327Z_ide-app_eba6e6d`
