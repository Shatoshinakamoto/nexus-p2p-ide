# 2026-12-26_231318Z_ci_60b7c78 — Workflow replay: check list named among steering files

- **Date (UTC) / duration:** 2026-12-26T23:13:18Z / 359.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 60b7c788a169cf2afddc41469dd54e13963f147b (plus uncommitted changes) / not recorded
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 72, failed 0, skipped 0 (tests); exit code 0; duration 359.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `60b7c788a169` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ide-all.sh`: other evidence
- `artifacts/ide6.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_231318Z_ci_60b7c78`
