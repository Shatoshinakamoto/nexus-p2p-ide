# 2026-12-22_095936Z_ide-app_d59a3d8 — Full ci.yml replay: repository memory shared by all worktrees (SHP-5)

- **Date (UTC) / duration:** 2026-12-22T09:59:36Z / 150.4 s
- **Requested by / task or thread:** worker ide-repo-memory: plan row SHP-5, IDE half
- **Commit / branch / PR:** d59a3d864f11c2ee4ad569b1a98269769d336692 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

New core module repo_memory.rs (Markdown notes per repository shared by all worktrees, scoped reads, in-memory keyword index, two separate prompt budgets, propose-then-accept), the shell commands in memory.rs, the notes hook in agent_send, and the Repository memory panel. 15 unit tests, 2 git integration tests, 2 fake-gateway turn tests and 12 ui-smoke checks are new.

## How it was run

ci.yml jobs core and shell, then webview; CARGO_BUILD_JOBS=2; supply-chain job not run: no dependency or lockfile changed. Linux only: Windows behaviour is a PC check (SHP-PC-4).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (packages); exit code 0; duration 150.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d59a3d864f11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_095936Z_ide-app_d59a3d8`
