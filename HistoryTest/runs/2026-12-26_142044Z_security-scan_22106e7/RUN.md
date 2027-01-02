# 2026-12-26_142044Z_security-scan_22106e7 — Supply chain and secret scan after joining today's main (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T14:20:44Z / 9.6 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 22106e71e6f15220ab167e4ab4be2ba959dbce66 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

npm audit gate, merge markers, cargo audit of both lock files (unchanged here), the plan census, the website check, and gitleaks over every line this branch adds to main. Repeats the invalid run of 14:20 UTC, in which gitleaks was not found.

## How it was run

Replay of the ci.yml job supply-chain, plus the census, the site check and gitleaks.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

npm audit gate passed. cargo audit: 0 vulnerabilities; 6 warnings about packages that Tauri and the keyring need, known since 2026-12-05 (AUD-IDE-02). gitleaks: nothing in the added lines.

passed 42, failed 0, skipped 0; exit code 0; duration 9.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `22106e71e6f1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142044Z_security-scan_22106e7`
