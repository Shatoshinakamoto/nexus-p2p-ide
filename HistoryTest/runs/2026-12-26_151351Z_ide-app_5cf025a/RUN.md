# 2026-12-26_151351Z_ide-app_5cf025a — Full replay: second fault list and the question before steering files change

- **Date (UTC) / duration:** 2026-12-26T15:13:51Z / 181.1 s
- **Requested by / task or thread:** Claude (Sheprd thread)
- **Commit / branch / PR:** 5cf025aff2d4ea995dd96778c37cd1bd7b59913e (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Core, shell, window and VS Code extension after the fixes for items 21 to 43 of the fault list, and the new question before files change that steer later runs

## How it was run

The commands of the three CI jobs, plus the tests of the VS Code extension with its two window checks and the tests of the shell

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 103, failed 0, skipped 0 (packages); exit code 0; duration 181.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5cf025aff2d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151351Z_ide-app_5cf025a`
