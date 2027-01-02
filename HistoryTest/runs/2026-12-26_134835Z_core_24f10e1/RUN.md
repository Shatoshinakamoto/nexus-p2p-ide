# 2026-12-26_134835Z_core_24f10e1 — IDE core: format, lint, all tests with hand-off folders, secret check and one window per start (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T13:48:35Z / 129.9 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 24f10e15fa2532567b25fce3aa7e67c0ee94b2d3 / not recorded
- **Area / components under test:** core (integration test)
- **Machine:** cloud container

## What was tested and why

The whole Rust core with the board record ade/v2, develop-export/v2, the nexus-handoff/v1 folder, the secret detector and its 352 canaries, the instance lock and marker, and the check that every file names one version.

## How it was run

Replay of the ci.yml job core.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 129.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_134835Z_core_24f10e1`
