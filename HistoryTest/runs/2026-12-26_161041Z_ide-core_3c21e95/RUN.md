# 2026-12-26_161041Z_ide-core_3c21e95 — IDE core tests on Windows

- **Date (UTC) / duration:** 2026-12-26T16:10:41Z / not recorded
- **Requested by / task or thread:** PC test pass
- **Commit / branch / PR:** 3c21e9517f86491dbbeb4a7e5298ff35053616c4 / not recorded
- **Area / components under test:** ide-core (other test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-p2p-ide 3c21e95. IDE core tests on Windows

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. cargo test of the core. Filed by the thread Audit and finish all roadmaps. The PC pass recorded this run as `2026-12-26_161041Z_ide-core_0bc2a85`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

532 passed, 1 failed, 3 ignored.

passed 532, failed 1, skipped 3.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The failure (container.rs:529) needs a colon in a file name, which Windows does not allow.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ide-core-3c21e95.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161041Z_ide-core_3c21e95`
