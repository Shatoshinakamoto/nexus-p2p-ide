# 2026-12-22_181427Z_shell_f0afe60 — IDE shell: format and lint with the nine bench commands (NBS-51)

- **Date (UTC) / duration:** 2026-12-22T18:14:27Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** f0afe60 / not recorded
- **Area / components under test:** shell (build test)
- **Machine:** cloud container

## What was tested and why

The Tauri shell with the new commands.

## How it was run

Replay of the ci.yml job shell: cargo fmt --check, cargo clippy --all-targets --locked -- -D warnings.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both steps ok.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd app/src-tauri && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec-shell.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181427Z_shell_f0afe60`
