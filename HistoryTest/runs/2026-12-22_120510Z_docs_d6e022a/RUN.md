# 2026-12-22_120510Z_docs_d6e022a — Docs checks after merging main into the FocusQueue and Kairos-IDE plan branch (FQK)

- **Date (UTC) / duration:** 2026-12-22T12:05:10Z / 0.7 s
- **Requested by / task or thread:** project thread: Bring FocusQueue and Kairos IDE ideas in
- **Commit / branch / PR:** d6e022a11ac4ae5e57224dbb18c0958ed2cd7751 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

The conflict-marker check, the roadmap census check and its unit tests, on the tree after main (the shared site list) was merged into the branch that adds the FocusQueue and Kairos-IDE concepts plan. Docs only: no code changed.

## How it was run

python3 scripts/mend_conflicts.py --check, python3 scripts/universal_roadmap_inventory.py --check, python3 scripts/test_universal_roadmap_inventory.py, in the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/mend_conflicts.py --check && python3 scripts/universal_roadmap_inventory.py --check && python3 scripts/test_universal_roadmap_inventory.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120510Z_docs_d6e022a`
