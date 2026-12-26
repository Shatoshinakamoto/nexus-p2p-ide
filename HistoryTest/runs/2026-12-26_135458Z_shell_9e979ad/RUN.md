# 2026-12-26_135458Z_shell_9e979ad — One window per start: the real program with 20 second starts and 20 kills (FQK-41)

- **Date (UTC) / duration:** 2026-12-26T13:54:58Z / 20.4 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 9e979ad16055aa5b407652c205e50fc0dbab804a / not recorded
- **Area / components under test:** shell (e2e test)
- **Machine:** cloud container

## What was tested and why

Plan row FQK-41: a second start opens no window and brings the first to the front, a killed program leaves a marker that reads unknown, --version equals tauri.conf.json, an unknown option is refused before any file is made, and the script leaves nothing behind. Repeats the run of 13:52 UTC, whose script failed while cleaning up.

## How it was run

The debug build of the commit before this one, which differs in the test script only, on a virtual X11 screen; a fresh temporary data folder; needs xvfb and xdotool. Linux only; Windows and macOS were not tested.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped not counted; exit code 0; duration 20.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd app && npm ci --ignore-scripts && npm run build && cd src-tauri && cargo build --locked && cd ../.. && xvfb-run -a python3 -I scripts/single_instance_e2e.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135458Z_shell_9e979ad`
