# 2027-01-02_152050Z_ide_9afd8b2 — IDE checks after merging main again

- **Date (UTC) / duration:** 2027-01-02T15:20:50Z / 239.4 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 9afd8b2c30e6aa319beee105a88de907baaca021 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide (other test)
- **Machine:** cloud container

## What was tested and why

ci.yml core, shell and webview jobs

## How it was run

ide-checks.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 79, failed 0, skipped 0 (packages); exit code 0; duration 239.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9afd8b2c30e6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_152050Z_ide_9afd8b2`
