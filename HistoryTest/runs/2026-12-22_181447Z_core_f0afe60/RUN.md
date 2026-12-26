# 2026-12-22_181447Z_core_f0afe60 — Do the tests notice a missing check of the minimum scores (NBS-51)?

- **Date (UTC) / duration:** 2026-12-22T18:14:47Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** f0afe60 / not recorded
- **Area / components under test:** core (other test)
- **Machine:** cloud container

## What was tested and why

Ten checks of bench_scores.rs and client.rs, each taken out in its own copy of the core.

## How it was run

One untouched copy must pass; every changed copy must fail its tests. The run was made on the same source text as this commit, before it was committed and merged (the merge changed no file it uses).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Each of the ten missing checks was noticed by a test that names it.

passed 10, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 mutants.py REPO WORKDIR (artifacts/mutants.py)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/mutants.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mut.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181447Z_core_f0afe60`
