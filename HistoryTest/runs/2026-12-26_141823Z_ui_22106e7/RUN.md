# 2026-12-26_141823Z_ui_22106e7 — IDE window after joining today's main: type check, unit tests, build and browser smoke test (FQK-6/8/42)

- **Date (UTC) / duration:** 2026-12-26T14:18:23Z / 93.7 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 22106e71e6f15220ab167e4ab4be2ba959dbce66 (plus uncommitted changes) / not recorded
- **Area / components under test:** ui (integration test)
- **Machine:** cloud container

## What was tested and why

The hand-off panel, the held state on a card, and everything the window did before, together with main's changes of 2026-12-26. The Tauri side is a mock here; the real commands are covered by the core tests. 32 unit tests and 328 checks in the built window.

## How it was run

Replay of the ci.yml job webview with the packages of the lock file already installed, playwright 1.63.0, headless Chromium.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 360, failed 0, skipped 0; exit code 0; duration 93.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `22106e71e6f1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141823Z_ui_22106e7`
