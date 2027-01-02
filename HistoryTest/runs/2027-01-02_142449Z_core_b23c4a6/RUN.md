# 2027-01-02_142449Z_core_b23c4a6 — IDE core tests after the pre-download verdict fix

- **Date (UTC) / duration:** 2027-01-02T14:24:49Z / 111.5 s
- **Requested by / task or thread:** LTX thread (audit of PR 111)
- **Commit / branch / PR:** b23c4a6d78fb0fcf74d4cece763a1ed6fc516a50 (plus uncommitted changes) / claude/project-thread-uc50h4
- **Area / components under test:** core (unit test)
- **Machine:** cloud container

## What was tested and why

All core tests, including a new one: a model that fits in RAM needs one copy on disk and is limited by RAM bandwidth

## How it was run

cargo test --locked in core/, Rust 1.100.1, CPU only, with the fix applied on top of main b23c4a6 (uncommitted at run time)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 111.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --locked

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_142449Z_core_b23c4a6`
