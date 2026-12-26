# 2026-12-26_145724Z_core_1bdfcfe — IDE core after the second review: format, lint, all tests (FQK-6/8/13/42)

- **Date (UTC) / duration:** 2026-12-26T14:57:24Z / 287.0 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 1bdfcfe17678af0f3cdf35baecdb59c27298b6a3 / not recorded
- **Area / components under test:** core (integration test)
- **Machine:** cloud container

## What was tested and why

The secret check that judges whole values, masked instead of refused imports, exports within the format, stricter field checks, UTF-8 rule for hand-off folders. Two of the new tests were run against the code before the fix and failed there, as they should (not archived).

## How it was run

Replay of the ci.yml job core.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 287.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1bdfcfe17678` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_145724Z_core_1bdfcfe`
