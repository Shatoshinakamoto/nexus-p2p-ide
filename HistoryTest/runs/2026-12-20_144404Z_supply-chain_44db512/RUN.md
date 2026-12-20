# 2026-12-20_144404Z_supply-chain_44db512 — supply-chain & CVE diff gate unit tests

- **Date (UTC) / duration:** 2026-12-20T14:44:04Z / 0.2 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** 44db512 / not recorded
- **Area / components under test:** supply-chain (unit test)
- **Machine:** cloud container

## What was tested and why

core::supply_chain_gate hardened download-pipe detection (all audit bypasses + local-pipe negatives), PEM variants, SemVer parse/order, range semantics, Cargo/npm CVE matching, fail-closed unverifiable versions, ecosystem isolation, SHA-256 DB integrity accept/reject/tamper, advisory-text control-char stripping

## How it was run

cargo test --lib supply_chain_gate in core/ (p2p-ide-core)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

10 passed; 0 failed

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test --lib supply_chain_gate

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_144404Z_supply-chain_44db512`
