# 2026-12-26_125239Z_core_496a72b — Rust core library tests, for the guide pages on licences, the orchestrator and the parts that are not connected yet

- **Date (UTC) / duration:** 2026-12-26T12:52:39Z / not recorded
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 496a72b68e5d0eaef63c83fd870b1edfc64a3eea / not recorded
- **Area / components under test:** core (unit test)
- **Machine:** cloud container

## What was tested and why

All library tests of the Rust core at the state of main of 26 December, among them licence detection (licence::), the orchestrator (dev_orch::) and the 21 modules listed on the site page 'Parts that are built but not used yet' (151 tests).

## How it was run

cargo test --locked -j 2 --lib in core/, with CARGO_INCREMENTAL=0 and CARGO_PROFILE_TEST_DEBUG=0, on Linux.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 528, failed 0, skipped 2.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd core && cargo test --locked --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core-lib.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125239Z_core_496a72b`
