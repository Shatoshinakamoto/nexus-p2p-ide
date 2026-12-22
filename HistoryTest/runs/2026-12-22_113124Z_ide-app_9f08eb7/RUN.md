# 2026-12-22_113124Z_ide-app_9f08eb7 — Full ci.yml replay: worktree removal safety, long paths, empty-commit checkpoint, A2A panel width

- **Date (UTC) / duration:** 2026-12-22T11:31:24Z / 120.5 s
- **Requested by / task or thread:** coordinator task: fix second Windows PC pass findings (SHP-PC-1..3) and the A2A panel width
- **Commit / branch / PR:** 9f08eb74118e6e8b93f45da8b1ee83ded089293d (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Worktree removal moves the folder aside and back first and can finish a half-removed folder; core.longpaths pinned for worktrees; checkpoint add -u without pathspec; index path without the Windows long-path prefix; 15 s lock wait; A2A panel wraps. Three new core tests and four ui-smoke width checks (the width checks fail on the old panel).

## How it was run

ci.yml jobs core and shell, then webview; CARGO_BUILD_JOBS=2; supply-chain job not run: no dependency or lockfile changed. Local git is 2.43, so the git 2.56 empty-commit failure seen on GitHub and on the PC cannot be reproduced here; GitHub's core job and the PC recheck show it. Linux only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (packages); exit code 0; duration 120.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9f08eb74118e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113124Z_ide-app_9f08eb7`
