# 2026-12-22_113959Z_tools-mender_dbbf92f — Conflict mender: the new CI step (25 tests, then the marker check)

- **Date (UTC) / duration:** 2026-12-22T11:39:59Z / 12.1 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-X1, LTX-I1)
- **Commit / branch / PR:** dbbf92fa8b46e9bd7a6876ccd3b5bbce3b15fb86 (plus uncommitted changes) / not recorded
- **Area / components under test:** tools-mender (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/mend_conflicts.py and scripts/test_mend_conflicts.py, copied from nexus-engine (plan row LTX-X1). The tool must keep every entry both sides added to the append-only logs, refuse what it is not sure about, and --check must find no conflict marker in this tree. Tested because conflict markers were committed to docs/CHANGELOG.md here on 2026-12-21 (fixed in 97971ac).

## How it was run

The two commands of the new ci.yml step 'No merge conflict markers in tracked files' (job supply-chain), run from the repository root. Script text in logs/mender-copy.sh. The real two-sided merge of large logs was measured in nexus-engine (its HistoryTest run 2026-12-22_113601Z_tools-mender_b080736), not here.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

25 of 25 tests pass; --check finds 0 files with conflict markers.

passed 26, failed 0, skipped 0; exit code 0; duration 12.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script saved in logs/mender-copy.sh from the repository root (needs git and python3 only).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mender-copy.sh`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113959Z_tools-mender_dbbf92f`
