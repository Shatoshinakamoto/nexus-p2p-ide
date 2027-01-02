# 2026-12-26_135918Z_core_8f41244 — IDE core on the final code: format, lint, all tests (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T13:59:18Z / 77.4 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 8f41244a8861a068023749323a5bceadae706442 / not recorded
- **Area / components under test:** core (integration test)
- **Machine:** cloud container

## What was tested and why

The same as the run of 13:48 UTC, after one test sentence was split so that secret scanners do not stop on it.

## How it was run

Replay of the ci.yml job core.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 642, failed 0, skipped 7; exit code 0; duration 77.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135918Z_core_8f41244`
