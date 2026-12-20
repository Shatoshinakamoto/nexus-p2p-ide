# 2026-12-20_154805Z_startup-integrity_a08c8bd — core startup_integrity: zero-trust startup integrity self-check (D08, audit #15)

- **Date (UTC) / duration:** 2026-12-20T15:48:05Z / 0.0 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** a08c8bd / not recorded
- **Area / components under test:** startup-integrity (unit test)
- **Machine:** cloud container

## What was tested and why

Ed25519-signed baseline manifest of critical files + fail-closed startup verify (re-hash, report missing/changed/unreadable); regenerated-baseline rejection; path-confined symlink-safe bounded reads.

## How it was run

cd core && cargo test --lib startup_integrity; cargo test --doc -p p2p-ide-core; cargo fmt -p p2p-ide-core -- --check; cargo clippy --lib --all-targets -- -D warnings

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib startup_integrity: 11 passed, 0 failed. doctests: 0. fmt --check clean. clippy -D warnings clean.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --lib startup_integrity && cargo test --doc -p p2p-ide-core && cargo fmt -p p2p-ide-core -- --check && cargo clippy --lib --all-targets -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_154805Z_startup-integrity_a08c8bd`
