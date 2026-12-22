# 2026-12-22_080450Z_community_9d5970f — CSH-23 publish after merging the SHP app views: ci.yml replay, real nexus-share and Go hub

- **Date (UTC) / duration:** 2026-12-22T08:04:50Z / not recorded
- **Requested by / task or thread:** Community sharing hub (CSH-23 publish)
- **Commit / branch / PR:** 9d5970f6df8e9bf28bd8c1aca1f77a2246929a81 / not recorded
- **Area / components under test:** community (integration test)
- **Machine:** cloud container

## What was tested and why

The merge of the CSH-23 publish commit with the SHP-1/6/14 app views on origin/main; same script as run 2026-12-22_080046Z_community_62e10d9.

## How it was run

bash replay.sh on the merged tree just before the merge commit.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

core 480 passed, 6 ignored; shell 5; webview 19 and ui-smoke 203 of 203; audits clean; real publish tests 9 of 9.

passed 716, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

artifacts/replay.sh of run 2026-12-22_080046Z_community_62e10d9

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/replay2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_080450Z_community_9d5970f`
