# 2026-12-26_144152Z_release-tools_01a0366 — Release steps, test recorder and VS Code companion

- **Date (UTC) / duration:** 2026-12-26T14:41:52Z / not recorded
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 01a036650e1623a9ffb69cd252a0941516c31826 / not recorded
- **Area / components under test:** release-tools (integration test)
- **Machine:** cloud container

## What was tested and why

The packing and attestation steps of release.yml, taken from the YAML file; the tests of the test recorder; the tests of the VS Code companion with minimatch 11.0.13.

## How it was run

Ubuntu 24.04 cloud container. gh was replaced by a stand-in that prints its arguments, so nothing was published. The signing seed was made for this run and thrown away.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All release steps ended with 0, nexus-sbom verify accepted the files, no key file was left, and the unpacked archive builds with its tests. Recorder 30 of 30, companion 64 of 64, npm audit 0.

passed 94, failed 0, skipped 0.

## Failures and analysis

None. A first version of the bounded rules let an over-long name in front of an @ pass; the new test found it and the rules were corrected before this run.

## Verdict: pass

Every step and test passed.

## How to reproduce

Run the steps of the jobs source and attach-release by hand with a stand-in for gh; python3 -I scripts/test_history_test.py; npm test in vscode-extension.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/companion-tests.log`: log of the run
- `logs/ide-release.log`: log of the run
- `logs/npm-audit.log`: log of the run
- `logs/recorder-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_144152Z_release-tools_01a0366`
