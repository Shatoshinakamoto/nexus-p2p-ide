# 2026-12-26_140417Z_security-scan_36eab10 — Supply chain and secret scan of the hand-off, secret check and one-window change (FQK-6/8/13/41/42)

- **Date (UTC) / duration:** 2026-12-26T14:04:17Z / 10.2 s
- **Requested by / task or thread:** thread: FocusQueue and Kairos-IDE concepts plan (FQK)
- **Commit / branch / PR:** 36eab10a607277c6f98475042e15a8d43d5e6065 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

npm audit gate, merge markers, cargo audit of both lock files (unchanged here), the plan census, the website check, and gitleaks over every line this change adds.

## How it was run

Replay of the ci.yml job supply-chain, plus the census, the site check and gitleaks.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

npm audit gate passed. cargo audit: 0 vulnerabilities; 6 warnings (5 unmaintained, 1 unsound) in packages that Tauri and the keyring need, all known since 2026-12-05 (AUD-IDE-02). gitleaks: nothing in the added lines.

passed 42, failed 0, skipped 0; exit code 0; duration 10.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the steps of the ci.yml job supply-chain, then: python3 -I scripts/universal_roadmap_inventory.py --check; node site/tools/check.mjs; git diff origin/main..HEAD | grep '^+' | gitleaks stdin

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140417Z_security-scan_36eab10`
