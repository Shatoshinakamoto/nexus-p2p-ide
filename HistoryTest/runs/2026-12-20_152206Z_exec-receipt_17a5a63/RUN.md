# 2026-12-20_152206Z_exec-receipt_17a5a63 — core exec_receipt: signed execution receipt archival (D04, audit #10)

- **Date (UTC) / duration:** 2026-12-20T15:22:06Z / 0.0 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** 17a5a63 / not recorded
- **Area / components under test:** exec-receipt (unit test)
- **Machine:** cloud container

## What was tested and why

Ed25519-signed, SHA-256 hash-chained, append-only execution receipt archive in p2p-ide-core; non-repudiation + tamper evidence; command redacted, output only digested; key file owner-only/atomic/symlink-refused.

## How it was run

cd core && cargo test --lib exec_receipt; cargo test --doc -p p2p-ide-core; cargo fmt -p p2p-ide-core -- --check; cargo clippy --lib --all-targets -- -D warnings

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib exec_receipt: 14 passed, 0 failed. doctests: 0 (flat-prose header). fmt --check clean. clippy -D warnings clean.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --lib exec_receipt && cargo test --doc -p p2p-ide-core && cargo fmt -p p2p-ide-core -- --check && cargo clippy --lib --all-targets -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_152206Z_exec-receipt_17a5a63`
