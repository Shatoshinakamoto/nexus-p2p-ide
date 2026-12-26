# 2026-12-22_181426Z_core_f0afe60 — IDE core: format, lint, all tests with minimum benchmark scores (NBS-51)

- **Date (UTC) / duration:** 2026-12-22T18:14:26Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** f0afe60 / not recorded
- **Area / components under test:** core (unit test)
- **Machine:** cloud container

## What was tested and why

The whole core on the newest main with the benchmark score store, the minimum rules and the refusals of a gateway in words.

## How it was run

Replay of the ci.yml job core: cargo fmt --check, cargo clippy --all-targets --locked -- -D warnings, cargo test --locked.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

595 passed, 0 failed, 7 ignored (they need a real server; the one for this feature ran in its own check).

passed 595, failed 0, skipped 7.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd core && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec-core.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181426Z_core_f0afe60`
