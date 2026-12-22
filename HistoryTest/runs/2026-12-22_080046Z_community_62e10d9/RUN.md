# 2026-12-22_080046Z_community_62e10d9 — CSH-23 publish from the workspace: ci.yml replay, real nexus-share and real Go hub

- **Date (UTC) / duration:** 2026-12-22T08:00:46Z / 103.0 s
- **Requested by / task or thread:** Community sharing hub (CSH-23 publish)
- **Commit / branch / PR:** 62e10d9080949a1732cc8b235964d93edd7ee89e (plus uncommitted changes) / not recorded
- **Area / components under test:** community (integration test)
- **Machine:** cloud container

## What was tested and why

Publishing from the workspace: form checks, source confinement, running nexus-share with limits, redaction review, confirm, listing (core/tests/community_publish.rs, lib tests, nine ui-smoke checks). Replays all four ci.yml jobs (core, shell, webview, supply-chain), then runs the publish tests including the ignored real test against a built nexus-share and a Go gateway with GATEWAY_HUB=on on 127.0.0.1.

## How it was run

replay.sh runs the ci.yml commands in order; real.sh starts the gateway with a random admin key and temporary state, then cargo test --test community_publish -- --include-ignored with NEXUS_SHARE_BIN, HUB_PORT and HUB_KEY set. Both scripts are in artifacts/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

core 480 passed, 0 failed, 5 ignored; shell 5 passed; webview 19 unit tests and 187 of 187 ui-smoke checks; npm audit gate and cargo audit without vulnerabilities; publish tests with the real program and hub 9 of 9, two packages accepted by the hub.

passed 700, failed 0, skipped 0; exit code 0; duration 103.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Build nexus-share (nexus-engine) and the gateway (nexus-p2p-network P2P-AI-Gateways/Go/cmd/gateway), put them where real.sh expects them, run artifacts/replay.sh from the repository.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/real.sh`: other evidence
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_080046Z_community_62e10d9`
