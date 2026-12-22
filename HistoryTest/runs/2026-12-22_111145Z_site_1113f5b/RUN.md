# 2026-12-22_111145Z_site_1113f5b — Audit of the 60 visuals on the site: all draw, 31 named source files do not exist

- **Date (UTC) / duration:** 2026-12-22T11:11:45Z / 0.1 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** 1113f5bfae64567e9026a4af97b925959531281f / claude/project-thread-y2fgpw
- **Area / components under test:** site (manual test)
- **Machine:** cloud container

## What was tested and why

The visuals page of the documentation site (site/visuals/, data in site/assets/ide-visuals.js), before any rewrite. Two questions: does every visual draw and answer its buttons at desktop and phone size, and do the source files each stage names exist in this repository.

## How it was run

Static part (the recorded command): artifacts/ide-static.mjs reads the FLOWS table and looks for every file path named in a stage under the repository root, app/, core/ and app/src-tauri/. Browser part (run separately, report in artifacts/browser-report.json): artifacts/ide-audit.cjs opens the page in headless Chromium at 1366x900 and 390x844, clicks every stage button of every visual and every category filter, and measures text against its box.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Browser: 60 of 60 visuals draw an SVG with 4 stages at both sizes, every stage button changes the text, 5 filters work, no console error, no failed request, no page-wide overflow. On the phone the diagram is 620 pixels wide inside a 390 pixel screen and scrolls sideways. Static: 60 visuals, 240 stages, 295 file references; 210 references (31 different paths, for example core/src/fs.rs, core/src/sandbox.rs, core/src/vault.rs, core/src/tls.rs) name files that do not exist; 88 stage labels are longer than the diagram shows and are cut.

passed 60, failed 31, skipped 0; exit code 0; duration 0.1 s.

## Failures and analysis

Content fault, not a test fault: most visuals describe source files this repository does not have, so the page is not a true picture of the code. The real files have other names (for example core/src/workspace.rs, core/src/localbox.rs, core/src/secret_redactor.rs).

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

node HistoryTest/runs/<this run>/artifacts/ide-static.mjs <repository root>; for the browser part serve site/ on loopback and run ide-audit.cjs <base address> <output folder> with Playwright installed.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/browser-report.json`: other evidence
- `artifacts/ide-audit.cjs`: other evidence
- `artifacts/ide-static.mjs`: other evidence
- `artifacts/ide-visuals-first-desktop.png`: other evidence
- `artifacts/ide-visuals-first-phone.png`: other evidence
- `artifacts/static-report.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_111145Z_site_1113f5b`
