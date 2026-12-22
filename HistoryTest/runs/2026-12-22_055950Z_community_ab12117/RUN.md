# 2026-12-22_055950Z_community_ab12117 — CSH-23 Community hub view: ci.yml replay (core, shell, webview, UI smoke)

- **Date (UTC) / duration:** 2026-12-22T05:59:50Z / 51.7 s
- **Requested by / task or thread:** Plan decentralized community sharing hub (CSH-23)
- **Commit / branch / PR:** ab121174aedf5648af4fae8101de89cf05d01e8c / not recorded
- **Area / components under test:** community (integration test)
- **Machine:** cloud container

## What was tested and why

Community hub view in the IDE: core manifest verification and workspace installs (core/tests/community.rs + lib tests), Tauri commands, CommunityPanel. Replays ci.yml core, shell and webview jobs.

## How it was run

bash /tmp/csh23/replay.sh from the repo root (cargo fmt --check, clippy -D warnings, cargo test --locked in core; fmt+clippy in app/src-tauri; npm test, npm run build, ui-smoke in app).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 51.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the three ci.yml jobs locally as in the script.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core-test.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_055950Z_community_ab12117`
