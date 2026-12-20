# 2026-12-20_163005Z_sbom-cli_6735625 — nexus-sbom CLI unit tests + end-to-end attest/verify smoke

- **Date (UTC) / duration:** 2026-12-20T16:30:05Z / 0.3 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** 6735625 / not recorded
- **Area / components under test:** sbom-cli (unit test)
- **Machine:** cloud container

## What was tested and why

The nexus-sbom CLI (core/src/sbom_cli.rs): attest builds a CycloneDX SBOM + Ed25519-signed SLSA provenance over named artifacts; verify checks it against a pinned public key and re-hashes subjects, failing closed. Verifies argument validation, roundtrip, tamper detection, wrong-key rejection, traversal rejection and exit codes.

## How it was run

cargo test -p p2p-ide-core --lib sbom_cli (from core/), plus a manual binary smoke run recorded in NOTES.md.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

8 unit tests passed, 0 failed.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo build --bin nexus-sbom && cargo test -p p2p-ide-core --lib sbom_cli

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_163005Z_sbom-cli_6735625`
