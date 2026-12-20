# 2026-12-20_140510Z_workspace-lock_f86f049 — core workspace_lock unit tests (cross-window lease)

- **Date (UTC) / duration:** 2026-12-20T14:05:10Z / 7.7 s
- **Requested by / task or thread:** roadmap-audit thread: D01 per-workspace lock & multi-window lease (audit #12)
- **Commit / branch / PR:** f86f049 / not recorded
- **Area / components under test:** workspace-lock (unit test)
- **Machine:** cloud container

## What was tested and why

The new core/src/workspace_lock.rs: acquire/renew/release of a per-workspace advisory lease. Verifies O_EXCL claim + Busy, same-window re-acquire, stale takeover after TTL, renew blocking takeover, release, fail-closed renew-after-takeover, independent per-folder leases, corrupt-file-as-stale, clock-backwards safety, and 128-bit window id.

## How it was run

cargo test workspace_lock in core/ (CARGO_INCREMENTAL=0). p2p-ide-core crate, Rust stable, headless cloud container. 10 tests in workspace_lock::tests.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

10 passed, 0 failed, 0 ignored. cargo fmt --check clean; cargo clippy --lib --all-targets -- -D warnings clean.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.7 s.

## Failures and analysis

None.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test workspace_lock

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_140510Z_workspace-lock_f86f049`
