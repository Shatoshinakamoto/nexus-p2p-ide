# 2026-12-20_133125Z_audit-chain_3fa4324 — core::audit_chain unit tests (SHA-256 activity audit hash chain, D02)

- **Date (UTC) / duration:** 2026-12-20T13:31:25Z / 0.1 s
- **Requested by / task or thread:** thread: Audit and finish all roadmaps
- **Commit / branch / PR:** 3fa4324cb68193dd74fb61220a7e458bc64a928e / claude/ide-audit-chain-1797773460
- **Area / components under test:** audit-chain (unit test)
- **Machine:** cloud container

## What was tested and why

Verify the new tamper-evident activity audit hash chain in core: chain verification, detection of field edits, tamper+rehash, reorder, middle-delete, label validation, file round-trip+reopen, and open() fail-closed refusal on head- and tail-tampered files.

## How it was run

cargo test audit_chain in core/ (p2p-ide-core), container stable toolchain, CARGO_INCREMENTAL=0.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test audit_chain

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_133125Z_audit-chain_3fa4324`
