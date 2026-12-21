# 2026-12-21_041833Z_ide-core_ec45035 — A2A-3 core: fmt, clippy -D warnings, full cargo test (incl. 5 A2A tests)

- **Date (UTC) / duration:** 2026-12-21T04:18:33Z / 13.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ec4503588dfa8018b93fc31e2e552e040b876b88 (plus uncommitted changes) / not recorded
- **Area / components under test:** ide-core (unit test)
- **Machine:** cloud container

## What was tested and why

IDE core crate CI job replay after adding core/src/a2a.rs (A2A 1.0 dispatch) and tests/a2a.rs (Go-signed card fixture, mock loopback agent, fail-closed gates)

## How it was run

core job of .github/workflows/ci.yml replayed locally

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 13.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_041833Z_ide-core_ec45035`
