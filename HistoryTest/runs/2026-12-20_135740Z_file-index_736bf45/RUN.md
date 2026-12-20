# 2026-12-20_135740Z_file-index_736bf45 — core file_index unit tests (gitignore matcher + confined walk)

- **Date (UTC) / duration:** 2026-12-20T13:57:40Z / 13.7 s
- **Requested by / task or thread:** roadmap-audit thread: D02 gitignore-aware file indexing (audit #13)
- **Commit / branch / PR:** 736bf45 / not recorded
- **Area / components under test:** file-index (unit test)
- **Machine:** cloud container

## What was tested and why

The new core/src/file_index.rs: the regex-free .gitignore pattern matcher (Gitignore/is_ignored) and the bounded, cap-std-confined workspace walk (build). Verifies gitignore(5) subset semantics, the ReDoS guard, the ** compile cap, and that the walk prunes .git + ignored subtrees, honours nested .gitignore, respects the file cap, and does not leak a nested rule to a sibling.

## How it was run

cargo test file_index in core/ (CARGO_INCREMENTAL=0). p2p-ide-core crate, Rust stable, headless cloud container. 16 tests in the file_index::tests module.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

16 passed, 0 failed, 0 ignored. cargo fmt --check clean; cargo clippy --lib --all-targets -- -D warnings clean.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 13.7 s.

## Failures and analysis

None.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test file_index

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_135740Z_file-index_736bf45`
