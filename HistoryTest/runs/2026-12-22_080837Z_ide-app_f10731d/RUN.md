# 2026-12-22_080837Z_ide-app_f10731d — Full ci.yml replay of the merged tree: chat-agent path locks, automatic checkpoints, budget hook tests (SHP-1/2/14) with

- **Date (UTC) / duration:** 2026-12-22T08:08:37Z / 66.0 s
- **Requested by / task or thread:** coordinator task: SHP-1/2/14 gaps
- **Commit / branch / PR:** f10731dbb1d45d3ff52a05bd397cef4ce0338f4a (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The tree as pushed: agent_turn.rs, TurnLocks, automatic checkpoints, shell hooks and the Checkpoints switch, rebased onto the community publishing work

## How it was run

ci.yml jobs core, shell and webview run at the same time (separate target folders); supply-chain job not run: this change alters no dependency or lockfile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (packages); exit code 0; duration 66.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f10731dbb1d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_080837Z_ide-app_f10731d`
