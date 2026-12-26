# 2026-12-22_181446Z_core_f0afe60 — Minimum scores behind two real gateways, a real node and a real model (NBS-51)

- **Date (UTC) / duration:** 2026-12-22T18:14:46Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** f0afe60 / not recorded
- **Area / components under test:** core (e2e test)
- **Machine:** cloud container

## What was tested and why

The IDE's own code asks a real nexus-p2p-network gateway for a minimum GSM8K score; the node shows a signed card for a really measured result (0.51 on 100 questions, Qwen2.5-0.5B-Instruct Q4_K_M).

## How it was run

scripts/min_score_e2e.sh as a normal user: gateway and node of nexus-p2p-network 95d455b80, nexus-runtime of nexus-engine with NBS-57, loopback only, keys made for this run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

A chat message and an agent step with a minimum the model meets are answered; a minimum of 90 % and a gateway with the feature off are refused in the IDE's words; the node's counters show exactly the two jobs.

passed 6, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

see docs/commands/settings-share-checks.md, scripts/min_score_e2e.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e-5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181446Z_core_f0afe60`
