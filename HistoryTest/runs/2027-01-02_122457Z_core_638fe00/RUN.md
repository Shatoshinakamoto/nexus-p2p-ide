# 2027-01-02_122457Z_core_638fe00 — IDE core tests with Mend log conflicts (LTX-I1)

- **Date (UTC) / duration:** 2027-01-02T12:24:57Z / 76.5 s
- **Requested by / task or thread:** LTX thread
- **Commit / branch / PR:** 638fe00a83587c4a7b8af4459ca8bff03fc74129 (plus uncommitted changes) / claude/project-thread-uc50h4
- **Area / components under test:** core (unit test)
- **Machine:** cloud container

## What was tested and why

All core tests, including the new log_mend module: a real merge conflict mended and staged in a temporary repository

## How it was run

cargo test --locked in core/, Rust 1.100.1, CPU only

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 76.5 s.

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

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122457Z_core_638fe00`
