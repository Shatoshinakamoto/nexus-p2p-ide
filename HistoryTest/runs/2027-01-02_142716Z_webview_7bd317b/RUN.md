# 2027-01-02_142716Z_webview_7bd317b — Webview tests covering PR 111 and the verdict fix

- **Date (UTC) / duration:** 2027-01-02T14:27:16Z / 0.8 s
- **Requested by / task or thread:** LTX thread (audit of PR 111)
- **Commit / branch / PR:** 7bd317b81f92575ecb4356f6d2d5da26beba4483 / claude/project-thread-uc50h4
- **Area / components under test:** webview (unit test)
- **Machine:** cloud container

## What was tested and why

All webview unit tests, including the Wave N11 tests added by PR 111 (pre-download physics, KV2 anchor, NTI-69 window and nonce ledger) and the new RAM-fit test

## How it was run

node --test through npm test in app/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 72, failed 0, skipped 0 (packages); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd app && npm ci --ignore-scripts && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_142716Z_webview_7bd317b`
