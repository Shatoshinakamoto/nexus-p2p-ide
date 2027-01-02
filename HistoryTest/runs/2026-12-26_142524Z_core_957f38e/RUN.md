# 2026-12-26_142524Z_core_957f38e — IDE core, final code: format, lint, all tests (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T14:25:24Z / 67.4 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 957f38e147648d00d591d32a97d2d6352ab70783 / not recorded
- **Area / components under test:** core (integration test)
- **Machine:** cloud container

## What was tested and why

The same as the run of 14:16 UTC, with the rules that a hand-off NEXUS would refuse is refused here too: circles, a record that is also a deletion, values outside the format, too many unnamed fields.

## How it was run

Replay of the ci.yml job core.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 671, failed 0, skipped 8; exit code 0; duration 67.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `957f38e14764` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142524Z_core_957f38e`
