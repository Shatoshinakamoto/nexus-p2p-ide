# 2026-12-22_035640Z_ide-core_83f4d17 — Core CI replay after SHP-6 review notes and SHP-14 task budgets

- **Date (UTC) / duration:** 2026-12-22T03:56:40Z / 16.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 83f4d17 / not recorded
- **Area / components under test:** ide-core (unit test)
- **Machine:** cloud container

## What was tested and why

IDE core: new review_notes and budgets modules plus whole core suite

## How it was run

core CI job replayed: cargo fmt --check, clippy -D warnings, test --locked

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 447, failed 0, skipped 2; exit code 0; duration 16.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `83f4d17` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_035640Z_ide-core_83f4d17`
