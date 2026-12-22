# 2026-12-22_091303Z_ide-app_6dddb3a — Full ci.yml replay: test rail (SHP-8)

- **Date (UTC) / duration:** 2026-12-22T09:13:03Z / 128.8 s
- **Requested by / task or thread:** coordinator task: SHP-8 test rail
- **Commit / branch / PR:** 6dddb3a47e0315780ac3b960a2cd92b44a6021d7 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

The merged tree as pushed: core::test_rail, the runners that feed it, run_start onRail and the side panel

## How it was run

ci.yml jobs core and shell, then webview; CARGO_BUILD_JOBS=2; supply-chain job not run: no dependency or lockfile changed

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (packages); exit code 0; duration 128.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6dddb3a47e03` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_091303Z_ide-app_6dddb3a`
