# 2026-12-22_080624Z_ide-app_9dafff9 — Full ci.yml replay after chat-agent path locks, automatic checkpoints and budget hook tests (SHP-1/2/14)

- **Date (UTC) / duration:** 2026-12-22T08:06:24Z / 53.0 s
- **Requested by / task or thread:** coordinator task: SHP-1/2/14 gaps
- **Commit / branch / PR:** 9dafff945f985cd82b540df53b8b31c4b9043648 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Core (new agent_turn.rs, TurnLocks, automatic checkpoints; integration tests against an HTTP fake gateway), Tauri shell hooks, webview switch in Checkpoints incl. ui-smoke

## How it was run

ci.yml jobs core, shell and webview run at the same time (separate target folders); supply-chain job not run: no dependency or lockfile changed

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (packages); exit code 0; duration 53.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9dafff945f98` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_080624Z_ide-app_9dafff9`
