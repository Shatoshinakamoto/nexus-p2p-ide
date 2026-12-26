# 2026-12-26_142006Z_security-scan_22106e7 — Supply chain and secret scan after joining today's main (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T14:20:06Z / 9.5 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 22106e71e6f15220ab167e4ab4be2ba959dbce66 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

npm audit gate, merge markers, cargo audit of both lock files (unchanged here), the plan census, the website check, and gitleaks over every line this branch adds to main.

## How it was run

Replay of the ci.yml job supply-chain, plus the census, the site check and gitleaks.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

npm audit gate passed. cargo audit: 0 vulnerabilities; the warnings about packages that Tauri and the keyring need are the ones known since 2026-12-05 (AUD-IDE-02). gitleaks: nothing in the added lines.

passed 42, failed 0, skipped 0; exit code 127; duration 9.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 127.

## How to reproduce

Check out commit `22106e71e6f1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142006Z_security-scan_22106e7`
