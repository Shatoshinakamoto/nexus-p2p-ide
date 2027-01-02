# 2027-01-02_152452Z_ide-supply_9afd8b2 — IDE supply-chain job after merging main again

- **Date (UTC) / duration:** 2027-01-02T15:24:52Z / 21.8 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 9afd8b2c30e6aa319beee105a88de907baaca021 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-supply (other test)
- **Machine:** cloud container

## What was tested and why

ci.yml supply-chain job

## How it was run

ide-sc.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 76, failed 0, skipped 0 (tests); exit code 0; duration 21.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_152452Z_ide-supply_9afd8b2`
