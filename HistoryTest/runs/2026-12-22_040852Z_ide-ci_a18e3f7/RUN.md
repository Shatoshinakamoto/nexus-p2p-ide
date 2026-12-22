# 2026-12-22_040852Z_ide-ci_a18e3f7 — Full CI replay for A2A-4a adopt-from-directory in the IDE

- **Date (UTC) / duration:** 2026-12-22T04:08:52Z / 136.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** a18e3f757a32879a0f10211828c29e8fe169b1f1 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-ci (unit test)
- **Machine:** cloud container

## What was tested and why

ci.yml jobs core, shell, webview (npm test, build, ui-smoke) and supply-chain (npm audit gate, cargo audit) after adding hub directory adoption

## How it was run

bash /tmp/idejob.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 136.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a18e3f757a32` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_040852Z_ide-ci_a18e3f7`
