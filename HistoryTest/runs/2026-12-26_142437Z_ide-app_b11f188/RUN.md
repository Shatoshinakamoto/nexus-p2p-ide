# 2026-12-26_142437Z_ide-app_b11f188 — Webview and supply chain jobs after the label change and the new pictures

- **Date (UTC) / duration:** 2026-12-26T14:24:37Z / 113.4 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** b11f188968192e34213a9f8e81be364b70c28fc4 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The CI jobs webview and supply chain on the branch that brings the public site in line with the program. The core and the shell are the same files as on main (git diff is empty), which were tested in 2026-12-26_132042Z_ide-app_644e31b.

## How it was run

The commands of the CI jobs on Linux in the cloud; the page test uses the installed Chromium.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 113.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b11f18896819` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142437Z_ide-app_b11f188`
