# 2026-12-22_133044Z_ide-app_8f42aef — Third PC pass fixes: window scrolling, dark scroll bars, unsent text and forks, repo_memory test

- **Date (UTC) / duration:** 2026-12-22T13:30:44Z / 99.0 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud)
- **Commit / branch / PR:** 8f42aefd781868df35c34fc1dd1627a0499981e3 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-app (e2e test)
- **Machine:** cloud container

## What was tested and why

Full replay of ci.yml (core fmt, clippy, tests; shell fmt, clippy; webview unit tests, build, ui-smoke) on the fixes for the finds of the PC pass at 8e9cdf3: the window can no longer scroll (new check over all 13 views at two heights), scroll bars follow the dark theme, unsent message text stays out of a fork's chat, and core/tests/repo_memory.rs no longer hands git a verbatim Windows path.

## How it was run

The three CI jobs run as in .github/workflows/ci.yml, core and shell side by side, then the webview job. Linux cloud container; the Windows window itself is checked on the PC (SHP-PC-6).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (packages); exit code 0; duration 99.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8f42aefd7818` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133044Z_ide-app_8f42aef`
