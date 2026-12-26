# 2026-12-26_174637Z_community_6ca8f6e — Publish, list, vote and read scores with the real nexus-share and a real gateway hub

- **Date (UTC) / duration:** 2026-12-26T17:46:37Z / 9.3 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 6ca8f6ef1131427d91fada810fd303458621902f / claude/project-thread-1v2ag8
- **Area / components under test:** community (e2e test)
- **Machine:** cloud container

## What was tested and why

CSH-23 and CSH-33 against nexus-engine and nexus-p2p-network of this day

## How it was run

ignored test real_nexus_share_end_to_end, gateway on loopback

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 9.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_SHARE_BIN=... HUB_PORT=... HUB_KEY=... cargo test --test community_publish -- --ignored

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174637Z_community_6ca8f6e`
