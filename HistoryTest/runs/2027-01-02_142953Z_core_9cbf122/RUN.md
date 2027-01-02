# 2027-01-02_142953Z_core_9cbf122 — IDE core tests with the used-approval-card import test

- **Date (UTC) / duration:** 2027-01-02T14:29:53Z / 84.0 s
- **Requested by / task or thread:** LTX thread
- **Commit / branch / PR:** 9cbf1226e71d085d0d92cdee07f28b9e0db03d87 (plus uncommitted changes) / claude/project-thread-uc50h4
- **Area / components under test:** core (unit test)
- **Machine:** cloud container

## What was tested and why

All core tests, including a new one: importing a saved wait-graph session never brings a used approval card back

## How it was run

cargo test --locked in core/, Rust 1.100.1, CPU only

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 84.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --locked

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_142953Z_core_9cbf122`
