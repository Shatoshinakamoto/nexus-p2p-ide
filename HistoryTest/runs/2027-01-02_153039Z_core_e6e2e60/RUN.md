# 2027-01-02_153039Z_core_e6e2e60 — IDE core tests with decide_approval 900s TTL and nonce ledger

- **Date (UTC) / duration:** 2027-01-02T15:30:39Z / 120.1 s
- **Requested by / task or thread:** Wave N12 Subagent D (NXH-ENT-03)
- **Commit / branch / PR:** e6e2e60dab44b6834700aec82f1dc0283ae1e9cc (plus uncommitted changes) / not recorded
- **Area / components under test:** core (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

All core tests after enforcing 900 s max approval lifetime and persisted bounded single-use nonce ledger directly in wait_dag_live::decide_approval.

## How it was run

cargo test --locked --manifest-path core/Cargo.toml on Windows PC (CPU only).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 120.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked --manifest-path core/Cargo.toml

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_153039Z_core_e6e2e60`
