# 2026-12-26_151814Z_vscode-extension_5cf025a — VS Code extension with minimatch 11.0.10

- **Date (UTC) / duration:** 2026-12-26T15:18:14Z / 10.8 s
- **Requested by / task or thread:** Claude (Sheprd thread)
- **Commit / branch / PR:** 5cf025aff2d4ea995dd96778c37cd1bd7b59913e (plus uncommitted changes) / not recorded
- **Area / components under test:** vscode-extension (e2e test)
- **Machine:** cloud container

## What was tested and why

Clean install, npm audit, types, unit tests, both window checks and packing after the change of one packer dependency

## How it was run

npm ci, npm audit, npm run check, npm test, the two smoke checks, npm run package

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 71, failed 0, skipped 0 (packages); exit code 0; duration 10.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151814Z_vscode-extension_5cf025a`
