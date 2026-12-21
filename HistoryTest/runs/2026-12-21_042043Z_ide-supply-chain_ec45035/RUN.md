# 2026-12-21_042043Z_ide-supply-chain_ec45035 — A2A-3 supply-chain job: npm audit gate + cargo audit 0.22.1 on both lock files

- **Date (UTC) / duration:** 2026-12-21T04:20:43Z / 5.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ec4503588dfa8018b93fc31e2e552e040b876b88 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-supply-chain (scan test)
- **Machine:** cloud container

## What was tested and why

supply-chain job of ci.yml replayed after A2A-3 (no lockfile changed)

## How it was run

npm_audit_gate unit tests + gate on app; cargo audit --file core/Cargo.lock and app/src-tauri/Cargo.lock

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 5.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I -m unittest discover -s scripts -p test_npm_audit_gate.py && python3 -I scripts/npm_audit_gate.py app && cargo audit --file core/Cargo.lock && cargo audit --file app/src-tauri/Cargo.lock

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_042043Z_ide-supply-chain_ec45035`
