# 2026-12-20_145434Z_perhunk_1318ca5 — per-hunk accept & undo-after-accept unit tests

- **Date (UTC) / duration:** 2026-12-20T14:54:34Z / 0.4 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** 1318ca5 / not recorded
- **Area / components under test:** perhunk (unit test)
- **Machine:** cloud container

## What was tested and why

core::edit_hunks compute_hunks/apply_selected/accept_hunks/SnapshotStore: lossless split, hunk separation, accept-all=after & accept-none=before over insertion/deletion/mid-deletion/no-eof-newline, partial accept, large-middle degradation, accept writes merge + undo restores, undo refuses after later edit, snapshot count bound

## How it was run

cargo test --lib edit_hunks in core/ (p2p-ide-core)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9 passed; 0 failed

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --lib edit_hunks

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_145434Z_perhunk_1318ca5`
