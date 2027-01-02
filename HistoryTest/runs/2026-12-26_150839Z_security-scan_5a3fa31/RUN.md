# 2026-12-26_150839Z_security-scan_5a3fa31 — Supply chain, secret scan and website check, final code (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T15:08:39Z / 24.1 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 5a3fa31febde60567653ed8763499407525e23e3 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

npm audit gate, merge markers, cargo audit of both lock files (unchanged here), the plan census, the website check and its tests, and gitleaks over every line this branch adds to main. Repeats the invalid runs of 15:03 and 15:05 UTC.

## How it was run

Replay of the ci.yml job supply-chain, plus the census, the site check and gitleaks.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 24.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150839Z_security-scan_5a3fa31`
