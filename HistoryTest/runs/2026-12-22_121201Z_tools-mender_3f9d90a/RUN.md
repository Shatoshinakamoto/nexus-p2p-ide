# 2026-12-22_121201Z_tools-mender_3f9d90a — Conflict mender fix: an old entry that only gained a blank line is edited, not removed (28 tests, marker check, replay o

- **Date (UTC) / duration:** 2026-12-22T12:12:01Z / 3.8 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-X1)
- **Commit / branch / PR:** 3f9d90aac32e159bd4f50f83073985ba6d726492 / not recorded
- **Area / components under test:** tools-mender (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/mend_conflicts.py after the fix of 2026-12-22. On the merge of main at 061a43e the other side had added a changelog entry and one blank line after an old entry; the merged file was right but the report said '1 removed'. Entries in a replaced run are now paired by their heading line. The run checks the 28 tests (3 new), the marker check, and replays that real merge from the three commits.

## How it was run

The script saved in logs/mender-fix.sh, from the repository root: unittest discover for scripts/test_mend_conflicts.py, mend_conflicts.py --check, then mend_log() on docs/CHANGELOG.md of the base, our and their commits, compared with the file of the pushed merge commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

28 of 28 tests pass; --check finds 0 files with conflict markers; the replay gives counts ours 1, theirs 1, edited 1, removed 0 and the same file as the merge that was pushed.

passed 30, failed 0, skipped 0; exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script saved in logs/mender-fix.sh from the repository root (needs git and python3 only; the replay needs commits 2eace01, 98c2ee4, d657a0b and 061a43e).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mender-fix.sh`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121201Z_tools-mender_3f9d90a`
