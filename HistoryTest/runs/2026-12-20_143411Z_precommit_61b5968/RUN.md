# 2026-12-20_143411Z_precommit_61b5968 — pre-commit secret & private-key gate unit + e2e tests

- **Date (UTC) / duration:** 2026-12-20T14:34:11Z / 0.5 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** 61b5968 / not recorded
- **Area / components under test:** precommit (unit test)
- **Machine:** cloud container

## What was tested and why

core::precommit_secret_scan scan_diff/guarded_commit: added-line secret detection, multi-line PEM block, findings cap, and end-to-end Block-refuses-then-override-commits against real git

## How it was run

cargo test --lib precommit_secret_scan in core/ (p2p-ide-core)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9 passed; 0 failed

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --lib precommit_secret_scan

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_143411Z_precommit_61b5968`
