# 2026-12-26_163454Z_site_3cf1f65 — IDE site after a second reading of the new texts, desktop and phone

- **Date (UTC) / duration:** 2026-12-26T16:34:54Z / 26.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 3cf1f656d6c2c1f23f5fbcde1c1e037ad7993790 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The whole public site after 14 corrected sentences and the example checker with new key forms: tool tests, links, page rules, step pictures, and every page in Chromium at both sizes.

## How it was run

Built site served locally with its production headers.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 63, failed 0, skipped 0 (packages); exit code 0; duration 26.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3cf1f656d6c2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163454Z_site_3cf1f65`
