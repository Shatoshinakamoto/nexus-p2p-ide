# 2026-12-21_100002Z_ide-core_e87b7a9 — Core CI replay after agent path locks and turn checkpoints

- **Date (UTC) / duration:** 2026-12-21T10:00:02Z / 16.0 s
- **Requested by / task or thread:** thread: Brainstorm Sheprd ideas (SHP-1, SHP-2)
- **Commit / branch / PR:** e87b7a902694a41b7a46aa99fefe04af0e84c7de / not recorded
- **Area / components under test:** ide-core (unit test)
- **Machine:** cloud container

## What was tested and why

GitHub Actions core job replayed locally (fmt --check, clippy -D warnings, test --locked) after adding core::agent_locks (SHP-1) and core::checkpoints (SHP-2), 16 new tests including hostile inputs, deadlock cycles, restore refusals and planted refs.

## How it was run

cd core && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked (CARGO_INCREMENTAL=0, debug info off)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 16.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash -c 'cd core && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked'

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_100002Z_ide-core_e87b7a9`
