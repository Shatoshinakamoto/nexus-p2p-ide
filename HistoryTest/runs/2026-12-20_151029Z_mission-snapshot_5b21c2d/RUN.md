# 2026-12-20_151029Z_mission-snapshot_5b21c2d — mission snapshot rollback unit tests

- **Date (UTC) / duration:** 2026-12-20T15:10:29Z / 0.4 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** 5b21c2d / not recorded
- **Area / components under test:** mission-snapshot (unit test)
- **Machine:** cloud container

## What was tested and why

core::mission_snapshot capture_paths/capture_tree/restore/created_files: capture then restore reverts mission edits, unchanged not rewritten, deleted file recreated, created files reported not deleted, tree scan, non-text skipped, mixed restored+unchanged is clean

## How it was run

cargo test --lib mission_snapshot in core/ (p2p-ide-core)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7 passed; 0 failed

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --lib mission_snapshot

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_151029Z_mission-snapshot_5b21c2d`
