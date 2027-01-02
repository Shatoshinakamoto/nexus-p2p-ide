# 2027-01-02_154533Z_core_da9c876 — IDE core tests with PR 113 and the nonce-list byte limit

- **Date (UTC) / duration:** 2027-01-02T15:45:33Z / 98.2 s
- **Requested by / task or thread:** LTX thread (audit of PR 113)
- **Commit / branch / PR:** da9c876f29893affb9a27d55ce5e17edd64948b6 (plus uncommitted changes) / claude/project-thread-uc50h4
- **Area / components under test:** core (unit test)
- **Machine:** cloud container

## What was tested and why

All core tests with PR 113 on main plus the byte limit for the used-nonce list

## How it was run

cargo test --locked in core/, Rust 1.100.1, CPU only (fix uncommitted at run time)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 98.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_154533Z_core_da9c876`
