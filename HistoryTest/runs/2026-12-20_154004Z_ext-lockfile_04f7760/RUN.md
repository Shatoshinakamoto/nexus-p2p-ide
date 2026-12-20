# 2026-12-20_154004Z_ext-lockfile_04f7760 — core extension_lockfile: reproducible extension lockfiles (D08, audit #19)

- **Date (UTC) / duration:** 2026-12-20T15:40:04Z / 0.0 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** 04f7760 / not recorded
- **Area / components under test:** ext-lockfile (unit test)
- **Machine:** cloud container

## What was tested and why

Lockfile pinning each installed Open VSX extension's version + verified-.vsix SHA-256; reproducible install plan (never latest); verify/diff with drift + same-version hash-mismatch (integrity) findings; local side-loads recorded as non-reproducible.

## How it was run

cd core && cargo test --lib extension_lockfile; cargo test --doc -p p2p-ide-core; cargo fmt -p p2p-ide-core -- --check; cargo clippy --lib --all-targets -- -D warnings

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib extension_lockfile: 10 passed, 0 failed. doctests: 0. fmt --check clean. clippy -D warnings clean.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --lib extension_lockfile && cargo test --doc -p p2p-ide-core && cargo fmt -p p2p-ide-core -- --check && cargo clippy --lib --all-targets -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_154004Z_ext-lockfile_04f7760`
