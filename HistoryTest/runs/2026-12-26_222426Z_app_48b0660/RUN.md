# 2026-12-26_222426Z_app_48b0660 — Window: lineage of a community adapter

- **Date (UTC) / duration:** 2026-12-26T22:24:26Z / 125.1 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 48b06608160d9d834ea8066081fffc8ba18e6365 (plus uncommitted changes) / not recorded
- **Area / components under test:** app (unit test)
- **Machine:** cloud container

## What was tested and why

The lineage part of the Community page and the whole window.

## How it was run

The web jobs of CI: npm test, build, the UI smoke test in Chromium, and the script tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0 (tests); exit code 0; duration 125.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `48b06608160d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222426Z_app_48b0660`
