# 2026-12-22_100426Z_ide-app_c3bb91d — Full ci.yml replay after the rebase onto repository memory (SHP-5): rewind and fork (SHP-9, IDE half)

- **Date (UTC) / duration:** 2026-12-22T10:04:26Z / 159.5 s
- **Requested by / task or thread:** coordinator task: Sheprd concepts plan row SHP-9 (worker ide-rewind-fork)
- **Commit / branch / PR:** c3bb91de81d5f6734cf952d37c3de181d7fd017f (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Same change as run 2026-12-22_100056Z_ide-app_8fac7e8 (rewind and fork in Agent chat: core rewind_fork.rs, shell rewind.rs, RewindFork panels, the turn-to-checkpoint link), now rebased onto main with the repository memory feature (SHP-5) that another worker pushed meanwhile. Both features touch agent.rs, main.rs, ipc.ts, lib.rs and ui-smoke.mjs, so the whole workflow was replayed on the merged tree before the push.

## How it was run

ci.yml jobs core (fmt, clippy -D warnings, tests) and shell (fmt, clippy), then webview (npm ci --ignore-scripts, unit tests, build, ui-smoke in headless Chromium with every Tauri command faked); CARGO_BUILD_JOBS=2; supply-chain job not run: no dependency or lockfile changed. Linux only: Windows behaviour is PC check SHP-PC-5.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (packages); exit code 0; duration 159.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c3bb91de81d5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_100426Z_ide-app_c3bb91d`
