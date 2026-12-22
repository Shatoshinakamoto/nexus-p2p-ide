# 2026-12-22_090521Z_ide-app_bdfc937 — Full ci.yml replay of the merged tree: agent worktrees and overlap reports (SHP-3, SHP-4)

- **Date (UTC) / duration:** 2026-12-22T09:05:21Z / 90.2 s
- **Requested by / task or thread:** coordinator task: SHP-3 and SHP-4
- **Commit / branch / PR:** bdfc9373b5150de5949bfc055a95859009a55d8c (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The code as pushed, rebased onto the checkpoint fixes of 2d05cb1: agent_worktrees.rs, overlap.rs, linked worktrees and the commondir refusal in scm.rs, shell commands, Source Control sections

## How it was run

ci.yml jobs core, shell and webview one after another; supply-chain job not run: no dependency or lockfile changed

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

core cargo test: 521 passed, 0 failed, 6 ignored. Webview unit tests: 19 passed, 0 failed. ui-smoke: 227 passed, 0 failed. Total 767 passed, 0 failed, 6 ignored. fmt and clippy clean in core and shell; type check and build passed.

passed 767, failed 0, skipped 6; exit code 0; duration 90.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bdfc9373b515` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_090521Z_ide-app_bdfc937`
