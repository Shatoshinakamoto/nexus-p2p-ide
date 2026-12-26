# 2026-12-26_125045Z_ide-app_3291fb7 — IDE safety faults: full CI replay

- **Date (UTC) / duration:** 2026-12-26T12:50:45Z / 165.1 s
- **Requested by / task or thread:** Claude (Sheprd thread)
- **Commit / branch / PR:** 3291fb78dd93029ff8d69bd82950974b25406b88 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The GitHub CI jobs core, shell and webview after the twelve safety fixes of 2026-12-26, with a new test for each fault.

## How it was run

The commands of .github/workflows/ci.yml in the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 0 (packages); exit code 0; duration 165.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3291fb78dd93` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125045Z_ide-app_3291fb7`
