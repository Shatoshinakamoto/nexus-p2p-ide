# 2026-12-26_173018Z_core_7394e05 — Community hub reader accepts collections

- **Date (UTC) / duration:** 2026-12-26T17:30:18Z / 0.2 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 7394e050281a84ecd8bff1b358efc8ba6c66d443 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** core (unit test)
- **Machine:** cloud container

## What was tested and why

core/src/community.rs, kind collection (CSH-53)

## How it was run

cargo test, debug build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --locked community

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173018Z_core_7394e05`
