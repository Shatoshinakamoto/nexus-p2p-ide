# 2026-12-20_160032Z_sbom_b8d309f — SLSA provenance + CycloneDX SBOM (core::sbom)

- **Date (UTC) / duration:** 2026-12-20T16:00:32Z / 0.2 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** b8d309f / not recorded
- **Area / components under test:** sbom (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests for core/src/sbom.rs: CycloneDX SBOM generation (sorting, hash pinning, local-vsix honesty, latest/bad-digest/bad-purl rejection), SLSA/in-toto provenance build, Ed25519 sign/verify, embedded-key pinning, subject re-hash tamper/missing detection, path-traversal rejection, owner-only key persistence.

## How it was run

cargo test -p p2p-ide-core --lib sbom

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

16 passed; 0 failed

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

none

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd core && cargo test -p p2p-ide-core --lib sbom

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_160032Z_sbom_b8d309f`
