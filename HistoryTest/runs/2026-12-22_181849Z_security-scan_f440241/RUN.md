# 2026-12-22_181849Z_security-scan_f440241 — Dependency audits, marker check, census and site checks for the benchmark score panel (NBS-51)

- **Date (UTC) / duration:** 2026-12-22T18:18:49Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** f440241 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

The ci.yml job supply-chain, plus the roadmap census and the website checks, on the merged tree with NBS-51.

## How it was run

npm audit gate and its tests, conflict marker check and its tests, cargo audit 0.22.1 on both Cargo.lock files with the RustSec database of 2026-12-22, universal_roadmap_inventory.py --check, then the site checks.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

No known vulnerability in the npm packages or in either Cargo.lock. cargo audit warns without failing: serde, serde_core and serde_derive 1.0.229 were yanked on 2026-12-08 (1.0.230 is out), and the Tauri shell has the known unmaintained or unsound packages of its GTK stack. Census current; 163 site pages without a broken link; 48 site tool tests passed.

passed 90, failed 0, skipped 0.

## Failures and analysis

In the first log the two site steps could not start: the packages of site/tools were not installed in this container (test setup, not the product). After npm ci --ignore-scripts both passed; that is the second log.

## Verdict: pass

No reason recorded.

## How to reproduce

the commands stand in the logs after each + sign

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec-sec.log`: log of the run
- `logs/rec-site.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181849Z_security-scan_f440241`
