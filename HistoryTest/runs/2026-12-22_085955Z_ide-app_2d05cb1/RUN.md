# 2026-12-22_085955Z_ide-app_2d05cb1 — Full ci.yml replay: checkpoints leave likely secrets out, restore keeps unsaved files, budget and folder-switch tests (S

- **Date (UTC) / duration:** 2026-12-22T08:59:55Z / 112.8 s
- **Requested by / task or thread:** coordinator task: SHP-2 secrets, budget and folder tests
- **Commit / branch / PR:** 2d05cb1231fecd7278875334f350ebd27125cae1 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The tree as pushed: likely_secret, the new restore, replace_budget/switch_folder/return_pending and the question before a checkpoint by hand

## How it was run

ci.yml jobs core and shell, then webview; CARGO_BUILD_JOBS=2; supply-chain job not run: no dependency or lockfile changed

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (packages); exit code 0; duration 112.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2d05cb1231fe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_085955Z_ide-app_2d05cb1`
