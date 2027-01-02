# 2026-12-26_150617Z_core_5a3fa31 — IDE core, final code: format, lint, all tests (FQK-6/8/13/42)

- **Date (UTC) / duration:** 2026-12-26T15:06:17Z / 141.2 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 5a3fa31febde60567653ed8763499407525e23e3 / not recorded
- **Area / components under test:** core (integration test)
- **Machine:** cloud container

## What was tested and why

The same as the run of 14:57 UTC; one ordinary sentence in a test was replaced because gitleaks stopped on it.

## How it was run

Replay of the ci.yml job core.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 683, failed 0, skipped 8; exit code 0; duration 141.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5a3fa31febde` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150617Z_core_5a3fa31`
