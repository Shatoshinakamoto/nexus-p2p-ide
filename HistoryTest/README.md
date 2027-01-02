# HistoryTest: the record of every test run

This folder is the test history of the P2P-AI IDE repository (the recorder and these rules are copied from the P2P-AI repository). Every test run made while working on the project is kept
here with its description, commands, environment, results, full logs, the test project it started from and the
finished project it ended with, so that anyone can later go back, read it, check it and run it again.

It covers **all** testing: unit, integration, end-to-end, evals and scorecards, smoke tests, security scans (SAST,
SCA, secret, container), performance, PC/Windows batch runs, cloud runs and manual checks, whether they passed,
failed, were aborted, were flaky or turned out invalid.

**This is a development record, not a product feature.** Nothing in the IDE app, its core or its installers reads
this folder, and it is kept out of shipped code, packages, container images and installers (the app bundles only `app/dist` and the Rust binaries).
`CLAUDE.md` Section 9 makes archiving part of every task; this page is the full rule set it points to.

## How to read it

- The table at the end of this page lists every run, newest first. `INDEX.csv` holds the same list for spreadsheets
  and scripts.
- Each run has one folder: `runs/<date>_<time>Z_<area>_<commit>/`. Open its `RUN.md` first.
- The commit in a run is the one the test ran on. Pull requests are squash-merged, so a run made on a work branch
  names a branch commit: find it through the branch or pull request named in `RUN.md`, not in the history of `main`.

| In a run folder | What it is |
|---|---|
| `RUN.md` | Plain-language description: what was tested and why, how it was run, results, failures and analysis, verdict, how to reproduce, and one line per file |
| `manifest.json` | The run facts in machine-readable form, the SHA-256 and size of every file in the folder, and the link to the run recorded before it |
| `command.txt` | The exact commands that were run (names of environment variables only, never their values) |
| `environment.md` | Machine type, OS, hardware, tool versions, model names, settings |
| `results/` | Machine-readable results; `summary.txt` always has the verdict, counts, exit code and duration |
| `logs/` | Full output and logs of the run (secrets and personal details blanked) |
| `projects/input/` | The test project exactly as it was given to the test |
| `projects/output/` | The finished project after the run |
| `projects/diff.patch` | Unified diff from input to output |
| `artifacts/` | Other evidence: screenshots, scan reports, SBOMs, timings |
| `NOTES.md` | Optional dated notes, follow-ups and corrections, added to and never rewritten |
| `INVALID.md` | Present only when the run was later found unreliable; says why. The run itself stays as recorded |

`<area>` in the folder name is a short tag such as `gateway`, `node-go`, `node-python`, `web`, `autopilot`,
`toolkits`, `sandbox`, `discovery`, `release`, `security-scan`.

`INDEX.csv` columns: `run_id,date_utc,area,commit,branch_or_pr,machine,verdict,passed,failed,skipped,summary`.

Verdicts: `pass`, `fail`, `partial` (some checks failed or part of the run is missing) and `invalid` (the result is
kept but must not be relied on, for example a run against a stale image).

Record types in `RUN.md`: **captured** (the recorder ran the command and saved its output), **imported** (raw logs of
a run made on another machine were copied in), **reported** (only a written report is available; the raw logs are
not in the folder, and `RUN.md` says so).

## How to check it

```
python3 scripts/history_test.py verify                    # every run, the index files and the chain
python3 scripts/history_test.py verify <run id>           # one run
python3 scripts/history_test.py verify --base origin/main # also: no earlier run was changed (append-only)
```

`verify` recomputes the SHA-256 of every file and compares it with `manifest.json`, reports missing and added files,
checks that `INDEX.csv` and the table below match the run folders, scans every stored file again for things that
look like secrets, and runs `gitleaks` when it is installed. Each manifest also names the run recorded before it
together with the checksum of that run's manifest, so rewriting an old run breaks the link kept by the next one. Two
branches may continue from the same earlier run, as Git commits do.

What this does and does not prove: the checksums and links show accidental or partial changes, and the Git history
of the repository shows who changed what and when. The records are not signed, so someone with write access to the
repository could rewrite a run together with every later manifest; compare against an older clone or a release tag
when that matters. To reproduce a result, follow "How to reproduce" in the run's `RUN.md`.

## How to add a run

Use the recorder; do not build folders by hand. Full reference: `docs/commands/history-test.md`.

```
# run a test and record it (output, exit code, counts, duration are captured)
python3 scripts/history_test.py run --area gateway --kind unit --title "Go gateway unit tests" \
    --what "..." --by "<task or thread>" --cwd P2P-AI-Gateways/Go -- go test ./...

# record a run made on another machine from its logs
python3 scripts/history_test.py add --area autopilot --kind e2e --machine pc --verdict pass --commit <sha> \
    --when 2026-11-11T08:45:00Z --title "..." --log <log file or folder> --source-path "<where the logs were>" \
    --input <test project> --output <finished project> --env model=<name>

# later: a note, or mark a run as unreliable (the run is kept)
python3 scripts/history_test.py note <run id> --text "..."
python3 scripts/history_test.py invalidate <run id> --reason "..."
```

## `RUN.md` template (required in every run folder)

The recorder writes it from the options you pass (`--title`, `--by`, `--what`, `--how`, `--results-text`,
`--failures`, `--reason`, `--reproduce`); fill them in so the description stands on its own.

```
# <run id> — <short title>

- **Date (UTC) / duration:**
- **Requested by / task or thread:**
- **Commit / branch / PR:**  (and the commit of the test harness if different)
- **Area / components under test:**
- **Machine:** cloud container | user PC (Windows) | CI runner | ...

## What was tested and why
## How it was run          (steps, commands, configuration, models, data)
## Results                 (passed / failed / skipped counts, scores, timings, resource use)
## Failures and analysis   (root cause; product fault vs. test-setup fault)
## Verdict: pass | fail | partial | invalid   — and the reason
## How to reproduce
## Files in this snapshot  (one line per file: what it is)
```

## Rules

- **Capture everything possible**, then redact. Full logs, inputs, outputs, configs, versions and timings are kept;
  nothing is summarized away.
- **Redact before committing** (CWE-532, CWE-200, NIST AU-9, SI-11): no secrets, tokens, API keys, private keys,
  passwords, enrollment tokens, cookies, personal data, private IPs/hostnames, or usernames in paths. They are
  replaced with `[REDACTED:<type>]`. The recorder does this for private keys, tokens, `NAME=value` secrets, cookies,
  passwords in URLs, e-mail addresses, user names in home folder paths and private IP addresses; pass
  `--redact <machine name>` for host names. Redaction is best effort: read what you commit and run
  `gitleaks detect --no-git --source HistoryTest/runs/<run>` before every commit. A run that cannot be safely
  redacted is stored as `RUN.md` + results only, with a note saying why.
- **Append-only:** never delete or rewrite past runs. Corrections go in `NOTES.md` (dated, `history_test.py note`)
  or a new run that links the old one.
- **Honesty:** results that are copied, stale, from a mismatched build, or otherwise unreliable are kept but marked
  `invalid`, with the reason: record them with `--verdict invalid --reason ...`, or mark an existing run with
  `history_test.py invalidate <run> --reason ...`, which adds `INVALID.md` and leaves every recorded file untouched.
  A run known only from a written report is recorded as **reported** and says that its raw logs are missing.
- **Integrity** (NIST AU-10): `manifest.json` lists the SHA-256 of every file recorded with the run; `NOTES.md` and
  `INVALID.md` are the two dated additions allowed afterwards. Each new manifest records the id and manifest SHA-256
  of the newest run present when it was packed, so the history forms a tamper-evident chain. Because many branches
  add runs at the same time, two runs may name the same earlier run, as Git commits do.
- **Index:** every run appears in `INDEX.csv` and in the table below. Both are generated by the recorder and never
  edited by hand. When two branches both add runs Git reports a conflict in them: take either side and run
  `python3 scripts/history_test.py index`. `verify` fails when they do not match the run folders.
- **Size:** never commit model weights, container images, `node_modules`, virtualenvs or build caches; record their
  name, version and digest instead (the recorder leaves such files out and lists their size and SHA-256 in
  `manifest.json`). Files over 50 MB go through Git LFS or external storage with their SHA-256 recorded; the
  recorder keeps the first and last part of a longer log and notes the checksum of the original. A run over 200 MB
  stops taking files.
- **Results from other machines** (for example PC batch runs) are copied in by whoever ran or collected them,
  noting the source path (`--source-path`) and the time they were collected.
- **Every report of test results** (PR description, chat reply, docs page) links its `HistoryTest/runs/...` folder.
- The archive uses the shared recorder `scripts/history_test.py`; do not build run folders by hand.

## What is not here yet

This repository started on 2026-11-17; every run since then is here.

## Runs

<!-- index:start (generated by scripts/history_test.py index) -->
| Date (UTC) | Area | Commit | Verdict | Run |
|---|---|---|---|---|
| 2027-01-02 15:24:52 | ide-supply | `9afd8b2` | pass | [IDE supply-chain job after merging main again](runs/2027-01-02_152452Z_ide-supply_9afd8b2/RUN.md) |
| 2027-01-02 15:20:50 | ide | `9afd8b2` | pass | [IDE checks after merging main again](runs/2027-01-02_152050Z_ide_9afd8b2/RUN.md) |
| 2027-01-02 15:17:22 | ide-supply | `ff7ce47` | pass | [IDE supply-chain job](runs/2027-01-02_151722Z_ide-supply_ff7ce47/RUN.md) |
| 2027-01-02 15:12:29 | ide | `ff7ce47` | pass | [IDE checks after merging main](runs/2027-01-02_151229Z_ide_ff7ce47/RUN.md) |
| 2027-01-02 14:29:53 | core | `9cbf122` | pass | [IDE core tests with the used-approval-card import test](runs/2027-01-02_142953Z_core_9cbf122/RUN.md) |
| 2027-01-02 14:27:16 | webview | `7bd317b` | pass | [Webview tests covering PR 111 and the verdict fix](runs/2027-01-02_142716Z_webview_7bd317b/RUN.md) |
| 2027-01-02 14:24:49 | core | `b23c4a6` | pass | [IDE core tests after the pre-download verdict fix](runs/2027-01-02_142449Z_core_b23c4a6/RUN.md) |
| 2027-01-02 12:24:57 | core | `638fe00` | pass | [IDE core tests with Mend log conflicts (LTX-I1)](runs/2027-01-02_122457Z_core_638fe00/RUN.md) |
| 2026-12-26 23:13:18 | ci | `60b7c78` | pass | [Workflow replay: check list named among steering files](runs/2026-12-26_231318Z_ci_60b7c78/RUN.md) |
| 2026-12-26 22:52:14 | sheets | `6054a92` | pass | [PR 76 with main through 79: the workflow's commands](runs/2026-12-26_225214Z_sheets_6054a92/RUN.md) |
| 2026-12-26 22:24:26 | app | `48b0660` | pass | [Window: lineage of a community adapter](runs/2026-12-26_222426Z_app_48b0660/RUN.md) |
| 2026-12-26 22:22:16 | core | `48b0660` | pass | [Core and desktop shell: lineage of a community adapter](runs/2026-12-26_222216Z_core_48b0660/RUN.md) |
| 2026-12-26 20:53:27 | app | `8ba7f87` | pass | [Window: lint, tests, build and browser check after the merge with #73, #77, #78](runs/2026-12-26_205327Z_app_8ba7f87/RUN.md) |
| 2026-12-26 20:53:26 | core | `8ba7f87` | pass | [Core: format, lint and all tests after the merge with #73, #77, #78](runs/2026-12-26_205326Z_core_8ba7f87/RUN.md) |
| 2026-12-26 20:28:01 | site | `c80653b` | pass | [Whole IDE site after the comparison with main of 26 December, 20:30 UTC](runs/2026-12-26_202801Z_site_c80653b/RUN.md) |
| 2026-12-26 20:23:36 | ide-app | `85597e0` | pass | [IDE batch: core, desktop shell lint and extension tests after the repair](runs/2026-12-26_202336Z_ide-app_85597e0/RUN.md) |
| 2026-12-26 20:17:05 | sheets | `a0d53d4` | pass | [Corrections for sheets, merged with main (73)](runs/2026-12-26_201705Z_sheets_a0d53d4/RUN.md) |
| 2026-12-26 20:14:42 | ide-app | `68246a4` | fail | [Board, hand-off, missions and NEXUS checkpoints: full local replay](runs/2026-12-26_201442Z_ide-app_68246a4/RUN.md) |
| 2026-12-26 20:10:41 | site | `b16a16b` | pass | [Whole IDE site after the comparison with main of 26 December, 20:00 UTC](runs/2026-12-26_201041Z_site_b16a16b/RUN.md) |
| 2026-12-26 19:27:03 | app | `09216d4` | pass | [Window: lint, tests, build and browser check after the merge with #71](runs/2026-12-26_192703Z_app_09216d4/RUN.md) |
| 2026-12-26 19:27:02 | core | `09216d4` | pass | [Core: format, lint and all tests after the merge with #71](runs/2026-12-26_192702Z_core_09216d4/RUN.md) |
| 2026-12-26 19:09:12 | ide-core | `f3862e6` | pass | [IDE core tests again after one speed test ran out of time on a busy machine (joined with main #71)](runs/2026-12-26_190912Z_ide-core_f3862e6/RUN.md) |
| 2026-12-26 18:41:13 | ide-app | `f3862e6` | fail | [IDE findings joined with main (#71): local replay of the GitHub jobs](runs/2026-12-26_184113Z_ide-app_f3862e6/RUN.md) |
| 2026-12-26 17:48:05 | app | `6ca8f6e` | pass | [Shell, window, real browser and script checks](runs/2026-12-26_174805Z_app_6ca8f6e/RUN.md) |
| 2026-12-26 17:46:47 | core | `6ca8f6e` | pass | [Core: format, clippy, all tests](runs/2026-12-26_174647Z_core_6ca8f6e/RUN.md) |
| 2026-12-26 17:46:37 | community | `6ca8f6e` | pass | [Publish, list, vote and read scores with the real nexus-share and a real gateway hub](runs/2026-12-26_174637Z_community_6ca8f6e/RUN.md) |
| 2026-12-26 17:43:02 | core | `1689b5b` | pass | [Core: format, clippy, all tests](runs/2026-12-26_174302Z_core_1689b5b/RUN.md) |
| 2026-12-26 17:30:18 | core | `7394e05` | pass | [Community hub reader accepts collections](runs/2026-12-26_173018Z_core_7394e05/RUN.md) |
| 2026-12-26 17:30:18 | app | `7394e05` | pass | [IDE window: unit tests and type check](runs/2026-12-26_173018Z_app_7394e05/RUN.md) |
| 2026-12-26 17:08:15 | sheets | `79e5c6c` | pass | [Sheets, checkers and spec cards after merging main](runs/2026-12-26_170815Z_sheets_79e5c6c/RUN.md) |
| 2026-12-26 16:47:45 | ide-app | `99c8c3c` | pass | [IDE after merging main: core, shell, window, extension](runs/2026-12-26_164745Z_ide-app_99c8c3c/RUN.md) |
| 2026-12-26 16:34:54 | site | `3cf1f65` | pass | [IDE site after a second reading of the new texts, desktop and phone](runs/2026-12-26_163454Z_site_3cf1f65/RUN.md) |
| 2026-12-26 16:25:49 | site | `3969239` | pass | [IDE site with the hand-off guide, desktop and phone](runs/2026-12-26_162549Z_site_3969239/RUN.md) |
| 2026-12-26 15:18:14 | vscode-extension | `5cf025a` | pass | [VS Code extension with minimatch 11.0.10](runs/2026-12-26_151814Z_vscode-extension_5cf025a/RUN.md) |
| 2026-12-26 15:14:29 | ide-app | `5e1be66` | pass | [OMS-I1..I4: sheets, file checkers and specification cards](runs/2026-12-26_151429Z_ide-app_5e1be66/RUN.md) |
| 2026-12-26 15:14:04 | core | `6d81d5c` | pass | [Core: format, clippy and all tests of the hand-off branch](runs/2026-12-26_151404Z_core_6d81d5c/RUN.md) |
| 2026-12-26 15:13:51 | ide-app | `5cf025a` | pass | [Full replay: second fault list and the question before steering files change](runs/2026-12-26_151351Z_ide-app_5cf025a/RUN.md) |
| 2026-12-26 15:08:39 | security-scan | `5a3fa31` | pass | [Supply chain, secret scan and website check, final code (FQK-6/8/13/41/42)](runs/2026-12-26_150839Z_security-scan_5a3fa31/RUN.md) |
| 2026-12-26 15:06:17 | core | `5a3fa31` | pass | [IDE core, final code: format, lint, all tests (FQK-6/8/13/42)](runs/2026-12-26_150617Z_core_5a3fa31/RUN.md) |
| 2026-12-26 15:05:32 | security-scan | `d596c4c` | invalid | [INVALID (gitleaks stopped on an ordinary sentence in a new test (the words after 'token:' looked random to it; no secret). The sentence was changed; repeated in a later run of the same day.): Supply c](runs/2026-12-26_150532Z_security-scan_d596c4c/RUN.md) |
| 2026-12-26 15:03:37 | security-scan | `1bdfcfe` | invalid | [INVALID (cargo-audit was not on the search path, so the run stopped before cargo audit, the census, the website check and gitleaks. Repeated in a later run of the same day.): Supply chain, secret scan](runs/2026-12-26_150337Z_security-scan_1bdfcfe/RUN.md) |
| 2026-12-26 15:01:25 | ui | `1bdfcfe` | pass | [IDE window after the second review: type check, unit tests, build and browser smoke test](runs/2026-12-26_150125Z_ui_1bdfcfe/RUN.md) |
| 2026-12-26 15:01:20 | shell | `1bdfcfe` | pass | [One window per start on the final code: 20 second starts and 20 kills of the real program (FQK-41)](runs/2026-12-26_150120Z_shell_1bdfcfe/RUN.md) |
| 2026-12-26 14:59:24 | shell | `1bdfcfe` | pass | [Desktop shell after the second review: format, lint, unit tests](runs/2026-12-26_145924Z_shell_1bdfcfe/RUN.md) |
| 2026-12-26 14:57:24 | core | `1bdfcfe` | pass | [IDE core after the second review: format, lint, all tests (FQK-6/8/13/42)](runs/2026-12-26_145724Z_core_1bdfcfe/RUN.md) |
| 2026-12-26 14:41:52 | release-tools | `01a0366` | pass | [Release steps, test recorder and VS Code companion](runs/2026-12-26_144152Z_release-tools_01a0366/RUN.md) |
| 2026-12-26 14:35:01 | ide-app | `4b98ac2` | pass | [IDE checks with the easy-to-use window (UIX-31)](runs/2026-12-26_143501Z_ide-app_4b98ac2/RUN.md) |
| 2026-12-26 14:26:40 | site | `b11f188` | pass | [Public site after the changes of 26 December: tools, pages, step pictures and a browser check of every page](runs/2026-12-26_142640Z_site_b11f188/RUN.md) |
| 2026-12-26 14:25:24 | core | `957f38e` | pass | [IDE core, final code: format, lint, all tests (FQK-6/8/13/41/42)](runs/2026-12-26_142524Z_core_957f38e/RUN.md) |
| 2026-12-26 14:24:37 | ide-app | `b11f188` | pass | [Webview and supply chain jobs after the label change and the new pictures](runs/2026-12-26_142437Z_ide-app_b11f188/RUN.md) |
| 2026-12-26 14:20:44 | security-scan | `22106e7` | pass | [Supply chain and secret scan after joining today's main (FQK-6/8/13/41/42)](runs/2026-12-26_142044Z_security-scan_22106e7/RUN.md) |
| 2026-12-26 14:20:06 | security-scan | `22106e7` | invalid | [INVALID (gitleaks was not on the search path, so the last step did not run and the sentence about gitleaks in the results is not true. The steps before it passed. The run after this one repeats all of](runs/2026-12-26_142006Z_security-scan_22106e7/RUN.md) |
| 2026-12-26 14:18:23 | ui | `22106e7` | pass | [IDE window after joining today's main: type check, unit tests, build and browser smoke test (FQK-6/8/42)](runs/2026-12-26_141823Z_ui_22106e7/RUN.md) |
| 2026-12-26 14:18:03 | shell | `22106e7` | pass | [One window per start on today's main: 20 second starts and 20 kills of the real program (FQK-41)](runs/2026-12-26_141803Z_shell_22106e7/RUN.md) |
| 2026-12-26 14:18:02 | shell | `22106e7` | pass | [Desktop shell after joining today's main: format, lint, unit tests (FQK-6/8/41/42)](runs/2026-12-26_141802Z_shell_22106e7/RUN.md) |
| 2026-12-26 14:16:25 | core | `22106e7` | pass | [IDE core after joining today's main: format, lint, all tests (FQK-6/8/13/41/42)](runs/2026-12-26_141625Z_core_22106e7/RUN.md) |
| 2026-12-26 14:04:17 | security-scan | `36eab10` | pass | [Supply chain and secret scan of the hand-off, secret check and one-window change (FQK-6/8/13/41/42)](runs/2026-12-26_140417Z_security-scan_36eab10/RUN.md) |
| 2026-12-26 13:59:18 | core | `8f41244` | pass | [IDE core on the final code: format, lint, all tests (FQK-6/8/13/41/42)](runs/2026-12-26_135918Z_core_8f41244/RUN.md) |
| 2026-12-26 13:55:24 | ui | `9e979ad` | pass | [IDE window: type check, unit tests, build and browser smoke test with the hand-off panel (FQK-6/8/42)](runs/2026-12-26_135524Z_ui_9e979ad/RUN.md) |
| 2026-12-26 13:54:58 | shell | `9e979ad` | pass | [One window per start: the real program with 20 second starts and 20 kills (FQK-41)](runs/2026-12-26_135458Z_shell_9e979ad/RUN.md) |
| 2026-12-26 13:52:26 | shell | `24f10e1` | fail | [One window per start: the real program with 20 second starts and 20 kills (FQK-41)](runs/2026-12-26_135226Z_shell_24f10e1/RUN.md) |
| 2026-12-26 13:52:11 | shell | `24f10e1` | pass | [Desktop shell: format, lint, unit tests with the hand-off commands and the command line (FQK-6/8/41/42)](runs/2026-12-26_135211Z_shell_24f10e1/RUN.md) |
| 2026-12-26 13:48:35 | core | `24f10e1` | pass | [IDE core: format, lint, all tests with hand-off folders, secret check and one window per start (FQK-6/8/13/41/42)](runs/2026-12-26_134835Z_core_24f10e1/RUN.md) |
| 2026-12-26 13:20:42 | ide-app | `644e31b` | pass | [Finished protections connected to the window, and smaller faults: core, shell and webview jobs](runs/2026-12-26_132042Z_ide-app_644e31b/RUN.md) |
| 2026-12-26 12:52:40 | site | `496a72b` | pass | [Documentation site: every page opened in a real browser, page checks, site tools](runs/2026-12-26_125240Z_site_496a72b/RUN.md) |
| 2026-12-26 12:52:39 | core | `496a72b` | pass | [Rust core library tests, for the guide pages on licences, the orchestrator and the parts that are not connected yet](runs/2026-12-26_125239Z_core_496a72b/RUN.md) |
| 2026-12-26 12:50:45 | ide-app | `3291fb7` | pass | [IDE safety faults: full CI replay](runs/2026-12-26_125045Z_ide-app_3291fb7/RUN.md) |
| 2026-12-22 18:48:13 | docs | `8990f23` | pass | [Site check repeated with the build packages installed (FocusQueue and Kairos-IDE plan refresh)](runs/2026-12-22_184813Z_docs_8990f23/RUN.md) |
| 2026-12-22 18:48:01 | site | `90ffe1b` | pass | [Documentation site: every page opened in a real browser, page checks, site tools](runs/2026-12-22_184801Z_site_90ffe1b/RUN.md) |
| 2026-12-22 18:47:41 | docs | `12d9a4e` | fail | [Docs checks after refreshing the FocusQueue and Kairos-IDE plan](runs/2026-12-22_184741Z_docs_12d9a4e/RUN.md) |
| 2026-12-22 18:18:49 | security-scan | `f440241` | pass | [Dependency audits, marker check, census and site checks for the benchmark score panel (NBS-51)](runs/2026-12-22_181849Z_security-scan_f440241/RUN.md) |
| 2026-12-22 18:14:47 | core | `f0afe60` | pass | [Do the tests notice a missing check of the minimum scores (NBS-51)?](runs/2026-12-22_181447Z_core_f0afe60/RUN.md) |
| 2026-12-22 18:14:46 | core | `f0afe60` | pass | [Minimum scores behind two real gateways, a real node and a real model (NBS-51)](runs/2026-12-22_181446Z_core_f0afe60/RUN.md) |
| 2026-12-22 18:14:45 | ui | `f0afe60` | pass | [IDE window: unit tests, build, window checks, pictures (NBS-51)](runs/2026-12-22_181445Z_ui_f0afe60/RUN.md) |
| 2026-12-22 18:14:27 | shell | `f0afe60` | pass | [IDE shell: format and lint with the nine bench commands (NBS-51)](runs/2026-12-22_181427Z_shell_f0afe60/RUN.md) |
| 2026-12-22 18:14:26 | core | `f0afe60` | pass | [IDE core: format, lint, all tests with minimum benchmark scores (NBS-51)](runs/2026-12-22_181426Z_core_f0afe60/RUN.md) |
| 2026-12-22 17:51:41 | site | `1ba38af` | pass | [Documentation site: page, link, flow and diagram checks after the guides were rewritten](runs/2026-12-22_175141Z_site_1ba38af/RUN.md) |
| 2026-12-22 17:40:35 | docs-shots | `562eb95` | pass | [IDE documentation screenshots (10) from the built webview with the ui-smoke fake bridge](runs/2026-12-22_174035Z_docs-shots_562eb95/RUN.md) |
| 2026-12-22 16:26:22 | ide-memory | `785480e` | pass | [repo_memory test on Windows, recheck](runs/2026-12-22_162622Z_ide-memory_785480e/RUN.md) |
| 2026-12-22 14:58:28 | site | `17f6b35` | pass | [Documentation site: checks after rewording nine visuals](runs/2026-12-22_145828Z_site_17f6b35/RUN.md) |
| 2026-12-22 14:57:35 | docs | `1df044c` | pass | [Docs checks after refreshing the FocusQueue and Kairos-IDE plan (FQK-43)](runs/2026-12-22_145735Z_docs_1df044c/RUN.md) |
| 2026-12-22 14:56:26 | site | `bc397e9` | pass | [Documentation site: every visual checked against the code, strict mode](runs/2026-12-22_145626Z_site_bc397e9/RUN.md) |
| 2026-12-22 14:10:51 | site | `362212e` | pass | [Site: roadmap page from the plan files, goal totals removed, private name rule (36 tests) plus site checks](runs/2026-12-22_141051Z_site_362212e/RUN.md) |
| 2026-12-22 14:03:59 | docs | `785480e` | pass | [Docs checks after the FocusQueue row correction and the licence decision (FQK)](runs/2026-12-22_140359Z_docs_785480e/RUN.md) |
| 2026-12-22 13:30:45 | site | `92d0f97` | pass | [Visuals page rules: flow files checked against the code (13 tests) plus site checks](runs/2026-12-22_133045Z_site_92d0f97/RUN.md) |
| 2026-12-22 13:30:44 | ide-app | `8f42aef` | pass | [Third PC pass fixes: window scrolling, dark scroll bars, unsent text and forks, repo_memory test](runs/2026-12-22_133044Z_ide-app_8f42aef/RUN.md) |
| 2026-12-22 13:05:54 | site | `79ee0b3` | pass | [Site and docs checks after the FocusQueue credits row fix and the FQK plan refresh](runs/2026-12-22_130554Z_site_79ee0b3/RUN.md) |
| 2026-12-22 12:12:01 | tools-mender | `3f9d90a` | pass | [Conflict mender fix: an old entry that only gained a blank line is edited, not removed (28 tests, marker check, replay o](runs/2026-12-22_121201Z_tools-mender_3f9d90a/RUN.md) |
| 2026-12-22 12:09:25 | site | `9a20216` | pass | [site-live workflow script tests and site checks](runs/2026-12-22_120925Z_site_9a20216/RUN.md) |
| 2026-12-22 12:05:10 | docs | `d6e022a` | pass | [Docs checks after merging main into the FocusQueue and Kairos-IDE plan branch (FQK)](runs/2026-12-22_120510Z_docs_d6e022a/RUN.md) |
| 2026-12-22 11:57:40 | docs | `c926435` | pass | [Docs checks after adding the FocusQueue and Kairos-IDE concepts plan (FQK)](runs/2026-12-22_115740Z_docs_c926435/RUN.md) |
| 2026-12-22 11:50:10 | site | `74ec0ce` | pass | [Site checks after merging main into the site branch](runs/2026-12-22_115010Z_site_74ec0ce/RUN.md) |
| 2026-12-22 11:41:28 | tools-mender | `00bab48` | pass | [Conflict mender: first real use, merging origin/main (3 new commits) into the branch that adds the mender](runs/2026-12-22_114128Z_tools-mender_00bab48/RUN.md) |
| 2026-12-22 11:39:59 | tools-mender | `dbbf92f` | pass | [Conflict mender: the new CI step (25 tests, then the marker check)](runs/2026-12-22_113959Z_tools-mender_dbbf92f/RUN.md) |
| 2026-12-22 11:31:24 | ide-app | `9f08eb7` | pass | [Full ci.yml replay: worktree removal safety, long paths, empty-commit checkpoint, A2A panel width](runs/2026-12-22_113124Z_ide-app_9f08eb7/RUN.md) |
| 2026-12-22 11:11:45 | site | `1113f5b` | partial | [Audit of the 60 visuals on the site: all draw, 31 named source files do not exist](runs/2026-12-22_111145Z_site_1113f5b/RUN.md) |
| 2026-12-22 11:11:25 | site | `1113f5b` | pass | [Site checks after linking the NEXUS sites from one list](runs/2026-12-22_111125Z_site_1113f5b/RUN.md) |
| 2026-12-22 10:04:26 | ide-app | `c3bb91d` | pass | [Full ci.yml replay after the rebase onto repository memory (SHP-5): rewind and fork (SHP-9, IDE half)](runs/2026-12-22_100426Z_ide-app_c3bb91d/RUN.md) |
| 2026-12-22 10:00:56 | ide-app | `8fac7e8` | pass | [Full ci.yml replay: rewind and fork in Agent chat (SHP-9, IDE half)](runs/2026-12-22_100056Z_ide-app_8fac7e8/RUN.md) |
| 2026-12-22 09:59:36 | ide-app | `d59a3d8` | pass | [Full ci.yml replay: repository memory shared by all worktrees (SHP-5)](runs/2026-12-22_095936Z_ide-app_d59a3d8/RUN.md) |
| 2026-12-22 09:35:39 | ide-app | `5dfdf32` | pass | [Full ci.yml replay after the fix of one outdated test: checkpoint and lock table fixes](runs/2026-12-22_093539Z_ide-app_5dfdf32/RUN.md) |
| 2026-12-22 09:33:27 | ide-app | `eba6e6d` | fail | [Full ci.yml replay: checkpoint line-ending/long-path fix and cross-process lock table fix](runs/2026-12-22_093327Z_ide-app_eba6e6d/RUN.md) |
| 2026-12-22 09:16:27 | ide-app | `8badb87` | pass | [Full ci.yml replay: test rail (SHP-8), final tree](runs/2026-12-22_091627Z_ide-app_8badb87/RUN.md) |
| 2026-12-22 09:13:03 | ide-app | `6dddb3a` | pass | [Full ci.yml replay: test rail (SHP-8)](runs/2026-12-22_091303Z_ide-app_6dddb3a/RUN.md) |
| 2026-12-22 09:05:21 | ide-app | `bdfc937` | pass | [Full ci.yml replay of the merged tree: agent worktrees and overlap reports (SHP-3, SHP-4)](runs/2026-12-22_090521Z_ide-app_bdfc937/RUN.md) |
| 2026-12-22 09:00:52 | ide-app | `129e6c6` | pass | [Full ci.yml replay: agent worktrees and overlap reports (SHP-3, SHP-4)](runs/2026-12-22_090052Z_ide-app_129e6c6/RUN.md) |
| 2026-12-22 08:59:55 | ide-app | `2d05cb1` | pass | [Full ci.yml replay: checkpoints leave likely secrets out, restore keeps unsaved files, budget and folder-switch tests (S](runs/2026-12-22_085955Z_ide-app_2d05cb1/RUN.md) |
| 2026-12-22 08:16:25 | ide-app | `6031d87` | pass | [Webview job after the checkpoint label fix](runs/2026-12-22_081625Z_ide-app_6031d87/RUN.md) |
| 2026-12-22 08:08:37 | ide-app | `f10731d` | pass | [Full ci.yml replay of the merged tree: chat-agent path locks, automatic checkpoints, budget hook tests (SHP-1/2/14) with](runs/2026-12-22_080837Z_ide-app_f10731d/RUN.md) |
| 2026-12-22 08:06:24 | ide-app | `9dafff9` | pass | [Full ci.yml replay after chat-agent path locks, automatic checkpoints and budget hook tests (SHP-1/2/14)](runs/2026-12-22_080624Z_ide-app_9dafff9/RUN.md) |
| 2026-12-22 08:04:50 | community | `9d5970f` | pass | [CSH-23 publish after merging the SHP app views: ci.yml replay, real nexus-share and Go hub](runs/2026-12-22_080450Z_community_9d5970f/RUN.md) |
| 2026-12-22 08:00:46 | community | `62e10d9` | pass | [CSH-23 publish from the workspace: ci.yml replay, real nexus-share and real Go hub](runs/2026-12-22_080046Z_community_62e10d9/RUN.md) |
| 2026-12-22 07:38:33 | ide-app | `87f9284` | pass | [Full ci.yml replay after SHP-1/6/14 UI (path locks, review notes, task budget)](runs/2026-12-22_073833Z_ide-app_87f9284/RUN.md) |
| 2026-12-22 05:59:50 | community | `ab12117` | pass | [CSH-23 Community hub view: ci.yml replay (core, shell, webview, UI smoke)](runs/2026-12-22_055950Z_community_ab12117/RUN.md) |
| 2026-12-22 04:18:14 | ide-app | `3da371a` | pass | [Shell + webview CI replay after SHP-2 checkpoints UI](runs/2026-12-22_041814Z_ide-app_3da371a/RUN.md) |
| 2026-12-22 04:08:52 | ide-ci | `a18e3f7` | pass | [Full CI replay for A2A-4a adopt-from-directory in the IDE](runs/2026-12-22_040852Z_ide-ci_a18e3f7/RUN.md) |
| 2026-12-22 03:56:40 | ide-core | `83f4d17` | pass | [Core CI replay after SHP-6 review notes and SHP-14 task budgets](runs/2026-12-22_035640Z_ide-core_83f4d17/RUN.md) |
| 2026-12-21 10:00:02 | ide-core | `e87b7a9` | pass | [Core CI replay after agent path locks and turn checkpoints](runs/2026-12-21_100002Z_ide-core_e87b7a9/RUN.md) |
| 2026-12-21 04:20:43 | ide-supply-chain | `ec45035` | pass | [A2A-3 supply-chain job: npm audit gate + cargo audit 0.22.1 on both lock files](runs/2026-12-21_042043Z_ide-supply-chain_ec45035/RUN.md) |
| 2026-12-21 04:18:55 | ide-webview | `ec45035` | pass | [A2A-3 webview: npm test, build, ui-smoke (Playwright 1.63.0)](runs/2026-12-21_041855Z_ide-webview_ec45035/RUN.md) |
| 2026-12-21 04:18:54 | ide-shell | `ec45035` | pass | [A2A-3 shell: fmt + clippy -D warnings (Tauri, WebKitGTK installed)](runs/2026-12-21_041854Z_ide-shell_ec45035/RUN.md) |
| 2026-12-21 04:18:33 | ide-core | `ec45035` | pass | [A2A-3 core: fmt, clippy -D warnings, full cargo test (incl. 5 A2A tests)](runs/2026-12-21_041833Z_ide-core_ec45035/RUN.md) |
| 2026-12-20 16:30:05 | sbom-cli | `6735625` | pass | [nexus-sbom CLI unit tests + end-to-end attest/verify smoke](runs/2026-12-20_163005Z_sbom-cli_6735625/RUN.md) |
| 2026-12-20 16:12:15 | symbol-outline | `1cf2683` | pass | [Lexical symbol outline (core::symbol_outline)](runs/2026-12-20_161215Z_symbol-outline_1cf2683/RUN.md) |
| 2026-12-20 16:00:32 | sbom | `b8d309f` | pass | [SLSA provenance + CycloneDX SBOM (core::sbom)](runs/2026-12-20_160032Z_sbom_b8d309f/RUN.md) |
| 2026-12-20 15:48:05 | startup-integrity | `a08c8bd` | pass | [core startup_integrity: zero-trust startup integrity self-check (D08, audit #15)](runs/2026-12-20_154805Z_startup-integrity_a08c8bd/RUN.md) |
| 2026-12-20 15:40:04 | ext-lockfile | `04f7760` | pass | [core extension_lockfile: reproducible extension lockfiles (D08, audit #19)](runs/2026-12-20_154004Z_ext-lockfile_04f7760/RUN.md) |
| 2026-12-20 15:28:55 | command-risk | `2f6703f` | pass | [core command_risk: per-command risk classification badges (D04, audit #11)](runs/2026-12-20_152855Z_command-risk_2f6703f/RUN.md) |
| 2026-12-20 15:22:06 | exec-receipt | `17a5a63` | pass | [core exec_receipt: signed execution receipt archival (D04, audit #10)](runs/2026-12-20_152206Z_exec-receipt_17a5a63/RUN.md) |
| 2026-12-20 15:10:29 | mission-snapshot | `5b21c2d` | pass | [mission snapshot rollback unit tests](runs/2026-12-20_151029Z_mission-snapshot_5b21c2d/RUN.md) |
| 2026-12-20 14:54:34 | perhunk | `1318ca5` | pass | [per-hunk accept & undo-after-accept unit tests](runs/2026-12-20_145434Z_perhunk_1318ca5/RUN.md) |
| 2026-12-20 14:44:04 | supply-chain | `44db512` | pass | [supply-chain & CVE diff gate unit tests](runs/2026-12-20_144404Z_supply-chain_44db512/RUN.md) |
| 2026-12-20 14:34:11 | precommit | `61b5968` | pass | [pre-commit secret & private-key gate unit + e2e tests](runs/2026-12-20_143411Z_precommit_61b5968/RUN.md) |
| 2026-12-20 14:05:10 | workspace-lock | `f86f049` | pass | [core workspace_lock unit tests (cross-window lease)](runs/2026-12-20_140510Z_workspace-lock_f86f049/RUN.md) |
| 2026-12-20 13:57:40 | file-index | `736bf45` | pass | [core file_index unit tests (gitignore matcher + confined walk)](runs/2026-12-20_135740Z_file-index_736bf45/RUN.md) |
| 2026-12-20 13:44:11 | secret-redactor | `b5bea4f` | pass | [core::secret_redactor + chats save-redaction tests (D05 transcript redactor)](runs/2026-12-20_134411Z_secret-redactor_b5bea4f/RUN.md) |
| 2026-12-20 13:31:25 | audit-chain | `3fa4324` | pass | [core::audit_chain unit tests (SHA-256 activity audit hash chain, D02)](runs/2026-12-20_133125Z_audit-chain_3fa4324/RUN.md) |
| 2026-12-19 13:25:12 | collab-security | `e0a40b7` | pass | [collab-room security fixes: core lib tests](runs/2026-12-19_132512Z_collab-security_e0a40b7/RUN.md) |
| 2026-12-12 15:03:46 | tsc-check | `4906953` | pass | [app tsc --noEmit](runs/2026-12-12_150346Z_tsc-check_4906953/RUN.md) |
| 2026-12-12 15:03:46 | app-unit | `4906953` | pass | [app npm test](runs/2026-12-12_150346Z_app-unit_4906953/RUN.md) |
| 2026-12-12 15:03:44 | tauri-unit | `4906953` | pass | [cargo test of app/src-tauri command checks](runs/2026-12-12_150344Z_tauri-unit_4906953/RUN.md) |
| 2026-12-12 15:03:42 | tauri-check | `4906953` | pass | [cargo check of app/src-tauri (GTK/WebKit installed)](runs/2026-12-12_150342Z_tauri-check_4906953/RUN.md) |
| 2026-12-12 15:03:29 | core | `4906953` | pass | [core cargo test after app commands](runs/2026-12-12_150329Z_core_4906953/RUN.md) |
| 2026-12-12 14:45:28 | tsc-check | `82ce609` | pass | [app TypeScript check](runs/2026-12-12_144528Z_tsc-check_82ce609/RUN.md) |
| 2026-12-12 14:45:27 | vscode-extension | `82ce609` | pass | [VS Code extension tests (PRC-F-14 audit)](runs/2026-12-12_144527Z_vscode-extension_82ce609/RUN.md) |
| 2026-12-12 14:45:27 | app-unit | `82ce609` | pass | [app unit tests and type check (audit F-12..F-14)](runs/2026-12-12_144527Z_app-unit_82ce609/RUN.md) |
| 2026-12-12 14:45:07 | core | `82ce609` | pass | [core unit tests with codexbox, dev_orch, routing_pages (PRC-F-23..F-25)](runs/2026-12-12_144507Z_core_82ce609/RUN.md) |
| 2026-12-08 11:13:25 | ui-smoke | `6e09e26` | pass | [UI smoke with This build box (I9)](runs/2026-12-08_111325Z_ui-smoke_6e09e26/RUN.md) |
| 2026-12-08 11:13:25 | tauri-check | `6e09e26` | pass | [Tauri shell builds with profile_get](runs/2026-12-08_111325Z_tauri-check_6e09e26/RUN.md) |
| 2026-12-08 11:13:11 | core | `6e09e26` | pass | [core tests with distribution profiles (I9)](runs/2026-12-08_111311Z_core_6e09e26/RUN.md) |
| 2026-12-08 11:05:52 | vscode-extension | `7c5657f` | pass | [Extension tests with served engine (HX-12)](runs/2026-12-08_110552Z_vscode-extension_7c5657f/RUN.md) |
| 2026-12-08 11:05:23 | ui-smoke | `7c5657f` | pass | [UI smoke with served-engine label (HX-12)](runs/2026-12-08_110523Z_ui-smoke_7c5657f/RUN.md) |
| 2026-12-08 11:04:59 | core | `7c5657f` | pass | [core tests with served engine (HX-12)](runs/2026-12-08_110459Z_core_7c5657f/RUN.md) |
| 2026-12-08 09:40:44 | ui-smoke | `7309812` | pass | [UI smoke with NEXUS tools approval card (HX-17)](runs/2026-12-08_094044Z_ui-smoke_7309812/RUN.md) |
| 2026-12-08 09:40:42 | mcp-nx-real | `7309812` | pass | [HX-17 list + agent execute against a real nexus-proxy (nexus-engine e79c9bb3)](runs/2026-12-08_094042Z_mcp-nx-real_7309812/RUN.md) |
| 2026-12-08 09:40:40 | tauri-check | `7309812` | pass | [Tauri shell cargo check after NEXUS tools wiring (HX-17)](runs/2026-12-08_094040Z_tauri-check_7309812/RUN.md) |
| 2026-12-08 09:40:22 | core | `7309812` | pass | [core tests with NEXUS tools for the agent (HX-17 part 2)](runs/2026-12-08_094022Z_core_7309812/RUN.md) |
| 2026-12-08 09:33:31 | ui-smoke | `5a1c336` | pass | [UI smoke with the MCP tools panel (HX-17)](runs/2026-12-08_093331Z_ui-smoke_5a1c336/RUN.md) |
| 2026-12-08 09:33:30 | mcp-nx-real | `5a1c336` | pass | [HX-17 MCP-NX tool list against a real nexus-proxy (nexus-engine e79c9bb3)](runs/2026-12-08_093330Z_mcp-nx-real_5a1c336/RUN.md) |
| 2026-12-08 09:33:08 | core | `5a1c336` | pass | [core tests with the MCP-NX tool list (HX-17)](runs/2026-12-08_093308Z_core_5a1c336/RUN.md) |
| 2026-12-08 09:26:15 | vscode-extension-view | `f9e9394` | pass | [Chat view webview smoke with the licence label (I8b)](runs/2026-12-08_092615Z_vscode-extension-view_f9e9394/RUN.md) |
| 2026-12-08 09:26:14 | vscode-extension | `f9e9394` | pass | [Extension unit tests after licence receipts (I8b)](runs/2026-12-08_092614Z_vscode-extension_f9e9394/RUN.md) |
| 2026-12-08 09:24:23 | ui-smoke | `cded9fb` | pass | [UI smoke after agent-turn licence receipts (I8b), rebuilt dist](runs/2026-12-08_092423Z_ui-smoke_cded9fb/RUN.md) |
| 2026-12-08 09:23:29 | ui-smoke | `cded9fb` | fail | [UI smoke after agent-turn licence receipts (I8b)](runs/2026-12-08_092329Z_ui-smoke_cded9fb/RUN.md) |
| 2026-12-08 09:23:09 | core | `cded9fb` | pass | [core tests after turn-level licence receipts (I8b)](runs/2026-12-08_092309Z_core_cded9fb/RUN.md) |
| 2026-12-08 09:20:43 | security-audit | `0c6ad12` | pass | [HX-18 batch dependency audit refresh (core, Tauri shell, webview, extension)](runs/2026-12-08_092043Z_security-audit_0c6ad12/RUN.md) |
| 2026-12-08 08:56:47 | nexus-fit | `cacc3a1` | pass | [IDE fit display against a real nexus-runtime (cfc4d35e)](runs/2026-12-08_085647Z_nexus-fit_cacc3a1/RUN.md) |
| 2026-12-08 08:52:01 | ui-smoke | `5b7ef6d` | pass | [UI smoke incl. HX-13 fit verdict](runs/2026-12-08_085201Z_ui-smoke_5b7ef6d/RUN.md) |
| 2026-12-08 08:51:43 | context-ring | `5b7ef6d` | pass | [core lib tests incl. NEXUS fit parser + client (HX-13)](runs/2026-12-08_085143Z_context-ring_5b7ef6d/RUN.md) |
| 2026-12-08 08:21:36 | ui-smoke | `cb21eb9` | pass | [UI smoke incl. HX-9 Allowed model licences](runs/2026-12-08_082136Z_ui-smoke_cb21eb9/RUN.md) |
| 2026-12-08 08:21:30 | licence-gateway | `cb21eb9` | pass | [project licence view against a real P2P-AI gateway (58df9f76)](runs/2026-12-08_082130Z_licence-gateway_cb21eb9/RUN.md) |
| 2026-12-08 08:21:29 | vscode-extension | `cb21eb9` | pass | [VS Code extension tests incl. licence_unresolved vector](runs/2026-12-08_082129Z_vscode-extension_cb21eb9/RUN.md) |
| 2026-12-08 08:21:18 | licence | `cb21eb9` | pass | [core lib tests incl. project licence view (HX-9)](runs/2026-12-08_082118Z_licence_cb21eb9/RUN.md) |
| 2026-12-08 08:02:38 | security-sca | `3a0229b` | pass | [cargo audit core + Tauri after adding ring as a direct dep](runs/2026-12-08_080238Z_security-sca_3a0229b/RUN.md) |
| 2026-12-08 08:02:10 | ui-smoke | `3a0229b` | pass | [UI smoke incl. HX-16 share codes](runs/2026-12-08_080210Z_ui-smoke_3a0229b/RUN.md) |
| 2026-12-08 08:02:05 | settings-share-relay | `3a0229b` | pass | [IDE share codes through a real P2P-AI gateway relay (open + off)](runs/2026-12-08_080205Z_settings-share-relay_3a0229b/RUN.md) |
| 2026-12-08 08:02:05 | settings-envelope-xcheck | `3a0229b` | pass | [independent Python check of the share envelope (HX-16)](runs/2026-12-08_080205Z_settings-envelope-xcheck_3a0229b/RUN.md) |
| 2026-12-08 08:01:53 | settings-share | `3a0229b` | pass | [core lib tests incl. settings_share + relay client (HX-16)](runs/2026-12-08_080153Z_settings-share_3a0229b/RUN.md) |
| 2026-12-08 07:55:45 | ui-smoke | `92179f9` | pass | [UI smoke incl. HX-16 Move settings](runs/2026-12-08_075545Z_ui-smoke_92179f9/RUN.md) |
| 2026-12-08 07:55:29 | settings-io | `92179f9` | pass | [core lib tests incl. settings_io (HX-16)](runs/2026-12-08_075529Z_settings-io_92179f9/RUN.md) |
| 2026-12-08 07:51:41 | ui-smoke | `f510371` | pass | [UI smoke incl. HX-19 Explain this folder](runs/2026-12-08_075141Z_ui-smoke_f510371/RUN.md) |
| 2026-12-08 07:51:25 | folder-explain | `f510371` | pass | [core lib tests incl. folder_explain (HX-19)](runs/2026-12-08_075125Z_folder-explain_f510371/RUN.md) |
| 2026-12-08 07:47:41 | ui-smoke | `3c76ad8` | pass | [UI smoke incl. HX-13 context ring](runs/2026-12-08_074741Z_ui-smoke_3c76ad8/RUN.md) |
| 2026-12-08 07:47:25 | context-ring | `3c76ad8` | pass | [core lib tests incl. context window parser (HX-13)](runs/2026-12-08_074725Z_context-ring_3c76ad8/RUN.md) |
| 2026-12-08 07:43:32 | ui-smoke | `81a0456` | pass | [UI smoke incl. HX-14/15 panel](runs/2026-12-08_074332Z_ui-smoke_81a0456/RUN.md) |
| 2026-12-08 07:43:21 | nexus-node | `81a0456` | pass | [core lib tests incl. nexus_node (HX-14/15)](runs/2026-12-08_074321Z_nexus-node_81a0456/RUN.md) |
| 2026-12-08 07:38:45 | ui-smoke | `61ec8bf` | pass | [UI smoke incl. credits ledger (HX-11)](runs/2026-12-08_073845Z_ui-smoke_61ec8bf/RUN.md) |
| 2026-12-08 07:38:45 | ade-board | `61ec8bf` | pass | [ADE board incl. credits ledger (HX-11)](runs/2026-12-08_073845Z_ade-board_61ec8bf/RUN.md) |
| 2026-12-08 07:34:58 | security-sca | `b0393a1` | pass | [cargo audit Tauri shell after serde_json 1.0.157 and pin-project-lite 0.2.19](runs/2026-12-08_073458Z_security-sca_b0393a1/RUN.md) |
| 2026-12-08 07:34:57 | security-sca | `b0393a1` | pass | [cargo audit core after serde_json 1.0.157](runs/2026-12-08_073457Z_security-sca_b0393a1/RUN.md) |
| 2026-12-08 07:30:07 | openvsx-live | `a055104` | pass | [Live Open VSX API check: browse params and detail fields used by HX-5/HX-7](runs/2026-12-08_073007Z_openvsx-live_a055104/RUN.md) |
| 2026-12-08 07:29:39 | ui-smoke | `a055104` | pass | [UI smoke incl. browse, suggestions, install from file (HX-7, HX-8)](runs/2026-12-08_072939Z_ui-smoke_a055104/RUN.md) |
| 2026-12-08 07:29:24 | core | `a055104` | pass | [Core tests incl. Open VSX browse and local .vsix install (HX-7, HX-8)](runs/2026-12-08_072924Z_core_a055104/RUN.md) |
| 2026-12-08 07:24:49 | ui-smoke | `523ae45` | pass | [UI smoke incl. Agent workspace check run (HX-10)](runs/2026-12-08_072449Z_ui-smoke_523ae45/RUN.md) |
| 2026-12-08 07:24:48 | ade-board | `523ae45` | pass | [ADE board incl. stale-digest record refusal (HX-10)](runs/2026-12-08_072448Z_ade-board_523ae45/RUN.md) |
| 2026-12-08 07:22:31 | ui-smoke | `79f804a` | pass | [UI smoke incl. Develop export (I8e)](runs/2026-12-08_072231Z_ui-smoke_79f804a/RUN.md) |
| 2026-12-08 07:22:31 | ade-board | `79f804a` | pass | [ADE board incl. Develop export (I8e)](runs/2026-12-08_072231Z_ade-board_79f804a/RUN.md) |
| 2026-12-08 07:19:23 | ui-smoke | `42eec38` | pass | [UI smoke incl. served-model licence label (I8b)](runs/2026-12-08_071923Z_ui-smoke_42eec38/RUN.md) |
| 2026-12-08 07:19:22 | vscode-extension | `42eec38` | pass | [VS Code extension unit tests incl. shared licence vectors (I8b)](runs/2026-12-08_071922Z_vscode-extension_42eec38/RUN.md) |
| 2026-12-08 07:19:08 | core | `42eec38` | pass | [Core full test suite incl. licence refusals/receipts (I8b)](runs/2026-12-08_071908Z_core_42eec38/RUN.md) |
| 2026-12-08 07:13:51 | ui-smoke | `ea1b5fb` | pass | [UI smoke incl. Agent workspace and extension detail (HX-3/4/6)](runs/2026-12-08_071351Z_ui-smoke_ea1b5fb/RUN.md) |
| 2026-12-08 07:13:51 | ade-board | `ea1b5fb` | pass | [ADE board, reply blocks, extension detail: core unit tests](runs/2026-12-08_071351Z_ade-board_ea1b5fb/RUN.md) |
| 2026-12-08 06:12:02 | ade-board | `c5f8218` | pass | [ADE board and Open VSX detail unit tests](runs/2026-12-08_061202Z_ade-board_c5f8218/RUN.md) |
| 2026-12-07 04:37:53 | project-memory | `ec400da` | pass | [Project memory snapshot: sync tool security tests, check, gitleaks](runs/2026-12-07_043753Z_project-memory_ec400da/RUN.md) |
| 2026-12-05 15:18:46 | vscode-ext | `7b6b144` | pass | [VS Code extension tests and build (I8c/I8d shared vectors)](runs/2026-12-05_151846Z_vscode-ext_7b6b144/RUN.md) |
| 2026-12-05 15:18:35 | webview | `7b6b144` | pass | [IDE app: type check, tests, build, Tauri shell check (I8c/I8d UI)](runs/2026-12-05_151835Z_webview_7b6b144/RUN.md) |
| 2026-12-05 15:18:11 | core | `7b6b144` | pass | [IDE core tests incl. long_run (I8c tool lane, I8d run view)](runs/2026-12-05_151811Z_core_7b6b144/RUN.md) |
| 2026-12-05 15:01:15 | vscode-ext | `0efd22b` | pass | [I8a routing: VS Code extension tests and build](runs/2026-12-05_150115Z_vscode-ext_0efd22b/RUN.md) |
| 2026-12-05 15:01:08 | webview | `0efd22b` | pass | [I8a routing: app type check, tests, build, Tauri shell build](runs/2026-12-05_150108Z_webview_0efd22b/RUN.md) |
| 2026-12-05 15:00:48 | core | `0efd22b` | pass | [I8a routing: core tests (cargo test)](runs/2026-12-05_150048Z_core_0efd22b/RUN.md) |
| 2026-12-05 14:49:30 | roadmap | `0802254` | pass | [Universal roadmap census tests](runs/2026-12-05_144930Z_roadmap_0802254/RUN.md) |
| 2026-12-05 14:40:08 | security-scan | `69b1cb7` | pass | [Dependency, secret and hidden-character scan (security audit 2026-12-05)](runs/2026-12-05_144008Z_security-scan_69b1cb7/RUN.md) |
| 2026-12-05 14:39:46 | security-audit | `69b1cb7` | pass | [IDE app after the dompurify 3.5.1 bump (AUD-IDE-01)](runs/2026-12-05_143946Z_security-audit_69b1cb7/RUN.md) |
| 2026-12-01 07:06:35 | discovery | `119516b` | pass | [IDE discovery parser after P2P-AI ADR-039 M0 advert fields](runs/2026-12-01_070635Z_discovery_119516b/RUN.md) |
| 2026-12-01 06:33:54 | security-scan | `d1c9e43` | pass | [cargo audit of both lockfiles after RUSTSEC-2026-0620 fix](runs/2026-12-01_063354Z_security-scan_d1c9e43/RUN.md) |
| 2026-12-01 06:33:34 | core | `d1c9e43` | pass | [Core tests + clippy after ed25519-dalek 3.0.0](runs/2026-12-01_063334Z_core_d1c9e43/RUN.md) |
| 2026-12-01 05:32:31 | webview | `0bd17f0` | pass | [Webview type check and unit tests (PublicGateway fields)](runs/2026-12-01_053231Z_webview_0bd17f0/RUN.md) |
| 2026-12-01 05:32:19 | core | `0bd17f0` | pass | [Core tests + clippy with offers/tls_pin_sha256 advert fields](runs/2026-12-01_053219Z_core_0bd17f0/RUN.md) |
| 2026-11-23 15:01:16 | supply-chain | `f6a0000` | pass | [cargo audit of both IDE lockfiles after the cookie bump](runs/2026-11-23_150116Z_supply-chain_f6a0000/RUN.md) |
| 2026-11-23 13:48:03 | ui-click | `6f439af` | fail | [IDE main (6f439af) fresh clone: chat with a text-written tool call](runs/2026-11-23_134803Z_ui-click_6f439af/RUN.md) |
| 2026-11-23 13:41:00 | ide-pr30 | `f4bfbc6` | pass | [IDE PR #30 at f4bfbc6 on the PC: core, check, UI smoke, chat recheck of the JSON retract](runs/2026-11-23_134100Z_ide-pr30_f4bfbc6/RUN.md) |
| 2026-11-23 12:54:01 | ide-pr30 | `350aa68` | pass | [IDE PR #30 on the PC: core tests, shell check, app tests, UI smoke, release recheck](runs/2026-11-23_125401Z_ide-pr30_350aa68/RUN.md) |
| 2026-11-23 12:54:00 | ide-pr30 | `350aa68` | invalid | [INVALID (Recorded from Windows files with CRLF line endings; .gitattributes (HistoryTest/** eol=lf) rewrote them on commit, so the manifest SHA-256 no longer match. The same evidence is re-recorded wi](runs/2026-11-23_125400Z_ide-pr30_350aa68/RUN.md) |
| 2026-11-23 12:36:56 | ui-click | `ec50694` | partial | [IDE desktop click-through on latest main (run 2, fresh clone)](runs/2026-11-23_123656Z_ui-click_ec50694/RUN.md) |
| 2026-11-23 12:36:55 | ui-click | `ec50694` | invalid | [INVALID (Recorded from Windows files with CRLF line endings; .gitattributes (HistoryTest/** eol=lf) rewrote them on commit, so the manifest SHA-256 no longer match. The same evidence is re-recorded wi](runs/2026-11-23_123655Z_ui-click_ec50694/RUN.md) |
| 2026-11-23 12:23:01 | ui-click | `dc07c54` | partial | [IDE desktop click-through on main (run 1)](runs/2026-11-23_122301Z_ui-click_dc07c54/RUN.md) |
| 2026-11-23 12:23:00 | ui-click | `dc07c54` | invalid | [INVALID (Recorded from Windows files with CRLF line endings; .gitattributes (HistoryTest/** eol=lf) rewrote them on commit, so the manifest SHA-256 no longer match. The same evidence is re-recorded wi](runs/2026-11-23_122300Z_ui-click_dc07c54/RUN.md) |
| 2026-11-23 11:44:28 | vscode-ext-audit | `dc07c54` | pass | [Supply-chain npm audit gate on vscode-extension](runs/2026-11-23_114428Z_vscode-ext-audit_dc07c54/RUN.md) |
| 2026-11-23 11:44:26 | security-scan | `dc07c54` | pass | [Supply-chain npm audit gate on app and vscode-extension](runs/2026-11-23_114426Z_security-scan_dc07c54/RUN.md) |
| 2026-11-23 11:44:25 | app-unit | `dc07c54` | pass | [App unit tests and Vite webview build](runs/2026-11-23_114425Z_app-unit_dc07c54/RUN.md) |
| 2026-11-23 11:43:56 | vscode-ext-unit | `dc07c54` | pass | [VS Code extension unit tests incl. NEXUS Engine discovery and keyless client](runs/2026-11-23_114356Z_vscode-ext-unit_dc07c54/RUN.md) |
| 2026-11-23 11:43:53 | shell | `dc07c54` | pass | [Tauri shell clippy incl. nexus_status and nexus_connect commands](runs/2026-11-23_114353Z_shell_dc07c54/RUN.md) |
| 2026-11-23 11:43:48 | live-nexus | `dc07c54` | pass | [Live NEXUS Engine E2E against real nexus-proxy and nexus-runtime](runs/2026-11-23_114348Z_live-nexus_dc07c54/RUN.md) |
| 2026-11-23 11:43:45 | core | `dc07c54` | pass | [Core tests incl. NEXUS Engine module, keyless Client, and Kind::Nexus](runs/2026-11-23_114345Z_core_dc07c54/RUN.md) |
| 2026-11-23 11:42:50 | ui | `dc07c54` | pass | [UI smoke incl. NEXUS Engine and account-linked Chat/Missions](runs/2026-11-23_114250Z_ui_dc07c54/RUN.md) |
| 2026-11-23 04:24:14 | ide-core | `f256ea5` | pass | [PC IDE core checks for agent commits, run 3: pass (fmt, clippy, 122 tests)](runs/2026-11-23_042414Z_ide-core_f256ea5/RUN.md) |
| 2026-11-23 04:23:44 | ide-core | `5d10b7b` | fail | [PC IDE checks for agent commits, run 2: 1 core failure (test hook ran in the test's own setup)](runs/2026-11-23_042344Z_ide-core_5d10b7b/RUN.md) |
| 2026-11-23 04:23:44 | ide-core | `4bc367d` | fail | [PC IDE checks for agent commits, run 1: 1 core failure (Windows line endings in the test)](runs/2026-11-23_042344Z_ide-core_4bc367d/RUN.md) |
| 2026-11-23 04:07:11 | ide-core | `d834367` | fail | [IDE core scm tests for agent checkpoints (cloud, first try: 2 failures)](runs/2026-11-23_040711Z_ide-core_d834367/RUN.md) |
| 2026-11-23 03:58:00 | vscode-ext-unit | `9243fa4` | pass | [VS Code extension unit tests with P2P-AI account sign-in (A3)](runs/2026-11-23_035800Z_vscode-ext-unit_9243fa4/RUN.md) |
| 2026-11-23 03:57:59 | vscode-ext-check | `9243fa4` | pass | [VS Code extension type check with P2P-AI account sign-in (A3)](runs/2026-11-23_035759Z_vscode-ext-check_9243fa4/RUN.md) |
| 2026-11-23 03:56:28 | vscode-ext-unit | `9243fa4` | invalid | [INVALID (The test result itself is correct, but the manifest chain link is wrong: this clone had core.autocrlf=true, so the previous run's manifest was hashed as its CRLF working copy (c91e8cdc...) in](runs/2026-11-23_035628Z_vscode-ext-unit_9243fa4/RUN.md) |
| 2026-11-23 03:56:21 | vscode-ext-check | `9243fa4` | invalid | [INVALID (The test result itself is correct, but the manifest chain link is wrong: this clone had core.autocrlf=true, so the previous run's manifest was hashed as its CRLF working copy (c91e8cdc...) in](runs/2026-11-23_035621Z_vscode-ext-check_9243fa4/RUN.md) |
| 2026-11-23 03:28:14 | security-scan | `ffb62c3` | pass | [Accounts (A3) security scan: RustSec, npm audit, token grep](runs/2026-11-23_032814Z_security-scan_ffb62c3/RUN.md) |
| 2026-11-23 03:19:03 | live-accounts | `ffb62c3` | pass | [Account sign-in end to end: real p2p-accounts + Go gateway + Chromium](runs/2026-11-23_031903Z_live-accounts_ffb62c3/RUN.md) |
| 2026-11-23 03:18:39 | ui | `ffb62c3` | pass | [UI smoke incl. P2P-AI accounts panel](runs/2026-11-23_031839Z_ui_ffb62c3/RUN.md) |
| 2026-11-23 03:18:26 | core | `ffb62c3` | pass | [IDE core tests with the accounts module](runs/2026-11-23_031826Z_core_ffb62c3/RUN.md) |
| 2026-11-22 20:06:19 | desktop-node-ext-electron | `cc16e75` | pass | [I6d Electron compatibility host in the Windows desktop app](runs/2026-11-22_200619Z_desktop-node-ext-electron_cc16e75/RUN.md) |
| 2026-11-22 12:19:51 | core | `cf2e079` | pass | [Core tests after the Windows temp-folder fix in agent_vectors.rs](runs/2026-11-22_121951Z_core_cf2e079/RUN.md) |
| 2026-11-22 12:17:45 | security-scan | `882c782` | pass | [Phase I6d static checks after regenerating the notices](runs/2026-11-22_121745Z_security-scan_882c782/RUN.md) |
| 2026-11-22 12:16:53 | security-scan | `01bc30e` | fail | [Phase I6d static checks: tsc, rustfmt, clippy, cargo audit, npm audit gate, licence notices](runs/2026-11-22_121653Z_security-scan_01bc30e/RUN.md) |
| 2026-11-22 12:16:24 | node-host-electron | `01bc30e` | pass | [Phase I6d control: the same extension fails on the plain Node host (expected)](runs/2026-11-22_121624Z_node-host-electron_01bc30e/RUN.md) |
| 2026-11-22 12:15:49 | node-host-electron | `01bc30e` | pass | [Phase I6d: real server under Electron 43.8.3 runs an extension with an Electron-only native module](runs/2026-11-22_121549Z_node-host-electron_01bc30e/RUN.md) |
| 2026-11-22 12:15:22 | ui | `01bc30e` | pass | [Phase I6d: UI smoke test with the Electron compatibility switch](runs/2026-11-22_121522Z_ui_01bc30e/RUN.md) |
| 2026-11-22 12:15:08 | electron-pin | `01bc30e` | pass | [Phase I6d: Electron 43.8.3 pins equal our own downloads and Electron's SHASUMS256.txt](runs/2026-11-22_121508Z_electron-pin_01bc30e/RUN.md) |
| 2026-11-22 12:15:08 | core | `01bc30e` | pass | [Phase I6d core: unit tests with the Electron compatibility host](runs/2026-11-22_121508Z_core_01bc30e/RUN.md) |
| 2026-11-22 12:11:12 | core | `cf2e079` | fail | [PC local CI core check on PR 24: 3 agent vector tests fail on Windows](runs/2026-11-22_121112Z_core_cf2e079/RUN.md) |
| 2026-11-22 11:57:18 | vscode-ext-package | `0c3ceb5` | pass | [Extension .vsix package 0.3.0 (X3)](runs/2026-11-22_115718Z_vscode-ext-package_0c3ceb5/RUN.md) |
| 2026-11-22 11:57:18 | vscode-ext-audit | `0c3ceb5` | pass | [npm audit of the extension (X3)](runs/2026-11-22_115718Z_vscode-ext-audit_0c3ceb5/RUN.md) |
| 2026-11-22 11:57:15 | vscode-ext-integration | `0c3ceb5` | pass | [Extension in VS Code 1.95.0 with missions (X3)](runs/2026-11-22_115715Z_vscode-ext-integration_0c3ceb5/RUN.md) |
| 2026-11-22 11:56:17 | vscode-ext-unit | `0c3ceb5` | pass | [Extension unit tests with the state file (X3)](runs/2026-11-22_115617Z_vscode-ext-unit_0c3ceb5/RUN.md) |
| 2026-11-22 11:56:17 | vscode-ext-integration | `0c3ceb5` | pass | [Extension in real VS Code (stable) x10 with missions (X3)](runs/2026-11-22_115617Z_vscode-ext-integration_0c3ceb5/RUN.md) |
| 2026-11-22 11:45:06 | vscode-ext-package | `ae1f4aa` | pass | [Extension .vsix package 0.3.0 (X3)](runs/2026-11-22_114506Z_vscode-ext-package_ae1f4aa/RUN.md) |
| 2026-11-22 11:45:06 | vscode-ext-audit | `ae1f4aa` | pass | [npm audit of the extension (X3)](runs/2026-11-22_114506Z_vscode-ext-audit_ae1f4aa/RUN.md) |
| 2026-11-22 11:45:05 | vscode-ext-ui | `ae1f4aa` | pass | [Missions view webview (X3)](runs/2026-11-22_114505Z_vscode-ext-ui_ae1f4aa/RUN.md) |
| 2026-11-22 11:45:02 | vscode-ext-integration | `ae1f4aa` | pass | [Extension in VS Code 1.95.0 with missions (X3)](runs/2026-11-22_114502Z_vscode-ext-integration_ae1f4aa/RUN.md) |
| 2026-11-22 11:44:56 | vscode-ext-unit | `ae1f4aa` | pass | [Extension unit tests with missions (X3)](runs/2026-11-22_114456Z_vscode-ext-unit_ae1f4aa/RUN.md) |
| 2026-11-22 11:44:56 | vscode-ext-integration | `ae1f4aa` | fail | [Extension in real VS Code (stable) with missions (X3)](runs/2026-11-22_114456Z_vscode-ext-integration_ae1f4aa/RUN.md) |
| 2026-11-22 11:44:42 | core | `ae1f4aa` | pass | [Core tests with the shared mission cases (X3)](runs/2026-11-22_114442Z_core_ae1f4aa/RUN.md) |
| 2026-11-22 11:34:29 | vscode-ext-ui | `739ab5c` | pass | [Chat view webview with tool steps and change list (X2)](runs/2026-11-22_113429Z_vscode-ext-ui_739ab5c/RUN.md) |
| 2026-11-22 11:34:05 | vscode-ext-package | `67b1744` | pass | [Extension .vsix package 0.2.0 (X2)](runs/2026-11-22_113405Z_vscode-ext-package_67b1744/RUN.md) |
| 2026-11-22 11:34:05 | vscode-ext-audit | `67b1744` | pass | [npm audit of the extension (X2)](runs/2026-11-22_113405Z_vscode-ext-audit_67b1744/RUN.md) |
| 2026-11-22 11:33:52 | vscode-ext-integration | `67b1744` | pass | [Extension in VS Code 1.95.0 (oldest supported), with an agent turn (X2)](runs/2026-11-22_113352Z_vscode-ext-integration_67b1744/RUN.md) |
| 2026-11-22 11:33:46 | vscode-ext-integration | `67b1744` | pass | [Extension in real VS Code (stable), with an agent turn (X2)](runs/2026-11-22_113346Z_vscode-ext-integration_67b1744/RUN.md) |
| 2026-11-22 11:33:34 | vscode-ext-unit | `67b1744` | pass | [Extension unit tests with agent tools (X2)](runs/2026-11-22_113334Z_vscode-ext-unit_67b1744/RUN.md) |
| 2026-11-22 11:33:21 | core | `67b1744` | pass | [Core tests with the shared agent-tool cases (X2)](runs/2026-11-22_113321Z_core_67b1744/RUN.md) |
| 2026-11-22 11:22:23 | vscode-ext-package | `a704618` | pass | [Package the extension as a .vsix](runs/2026-11-22_112223Z_vscode-ext-package_a704618/RUN.md) |
| 2026-11-22 11:22:22 | vscode-ext-audit | `a704618` | pass | [npm audit of the extension's dev dependencies](runs/2026-11-22_112222Z_vscode-ext-audit_a704618/RUN.md) |
| 2026-11-22 11:22:20 | vscode-ext-integration | `a704618` | pass | [Extension in real VS Code 1.95.0 (oldest supported) against a fake gateway](runs/2026-11-22_112220Z_vscode-ext-integration_a704618/RUN.md) |
| 2026-11-22 11:22:14 | vscode-ext-unit | `a704618` | pass | [VS Code extension unit tests: shared cases, client vs fake gateway, pinned-CA TLS, webview messages](runs/2026-11-22_112214Z_vscode-ext-unit_a704618/RUN.md) |
| 2026-11-22 11:22:14 | vscode-ext-integration | `a704618` | pass | [Extension in real VS Code 1.147.0 (stable) against a fake gateway](runs/2026-11-22_112214Z_vscode-ext-integration_a704618/RUN.md) |
| 2026-11-22 11:21:52 | core | `a704618` | pass | [Core tests with the shared gateway-client cases (X1)](runs/2026-11-22_112152Z_core_a704618/RUN.md) |
| 2026-11-22 10:12:42 | security-scan | `9ebb059` | pass | [cargo audit of the desktop app after url 2.5.9](runs/2026-11-22_101242Z_security-scan_9ebb059/RUN.md) |
| 2026-11-22 10:03:16 | desktop-node-ext | `311cb8d` | pass | [Real Node extension (Code Spell Checker) in the Windows desktop app with our pinned 1.145.2 server](runs/2026-11-22_100316Z_desktop-node-ext_311cb8d/RUN.md) |
| 2026-11-22 07:19:29 | node-host-real | `0c3d711` | pass | [Core downloads the pinned Windows Node host from the public pre-release, checks it, starts it, token enforced](runs/2026-11-22_071929Z_node-host-real_0c3d711/RUN.md) |
| 2026-11-22 07:19:04 | node-host-build | `87b8c86` | pass | [Windows x64 Node host server build from VS Code 1.145.2 on the PC](runs/2026-11-22_071904Z_node-host-build_87b8c86/RUN.md) |
| 2026-11-22 06:16:12 | ui | `dab272f` | pass | [UI smoke after pinning our own Node host build](runs/2026-11-22_061612Z_ui_dab272f/RUN.md) |
| 2026-11-22 06:15:50 | core | `dab272f` | pass | [Core tests after pinning our own Node host build](runs/2026-11-22_061550Z_core_dab272f/RUN.md) |
| 2026-11-22 06:15:44 | node-host-pin | `dab272f` | pass | [Pinned Linux x64 Node host downloads anonymously from the public pre-release with the pinned SHA-256](runs/2026-11-22_061544Z_node-host-pin_dab272f/RUN.md) |
| 2026-11-22 05:37:59 | node-host-build | `4096b2e` | pass | [Node extension host server built from VS Code 1.145.2, Linux x64](runs/2026-11-22_053759Z_node-host-build_4096b2e/RUN.md) |
| 2026-11-22 05:37:20 | ui-node-host-real | `832a0a7` | pass | [Editor with a real Node host built from VS Code 1.145.2 (Linux x64), fresh logs only](runs/2026-11-22_053720Z_ui-node-host-real_832a0a7/RUN.md) |
| 2026-11-22 05:36:24 | ui-node-host-real | `4096b2e` | pass | [Editor with a real Node host built from VS Code 1.145.2 (Linux x64)](runs/2026-11-22_053624Z_ui-node-host-real_4096b2e/RUN.md) |
| 2026-11-22 04:29:52 | node-host | `c727219` | partial | [Real Node extension in the desktop app on the PC: 3 bugs fixed, version mismatch found, version check verified](runs/2026-11-22_042952Z_node-host_c727219/RUN.md) |
| 2026-11-22 04:26:00 | ui | `c727219` | pass | [UI smoke with a mismatched Node host](runs/2026-11-22_042600Z_ui_c727219/RUN.md) |
| 2026-11-22 04:26:00 | app-unit | `c727219` | pass | [App unit tests incl. the VS Code version match rule](runs/2026-11-22_042600Z_app-unit_c727219/RUN.md) |
| 2026-11-22 04:25:49 | core | `c727219` | pass | [Core unit tests after the I6c-3 version check](runs/2026-11-22_042549Z_core_c727219/RUN.md) |
| 2026-11-22 01:59:16 | core | `506f165` | pass | [Phase I6c-3 core unit tests with the real pins (plus clippy on all targets)](runs/2026-11-22_015916Z_core_506f165/RUN.md) |
| 2026-11-22 01:59:08 | node-host | `506f165` | pass | [Phase I6c-3: the real pinned VSCodium 1.140.06880 server downloads, starts and needs its token (PC, Windows x64)](runs/2026-11-22_015908Z_node-host_506f165/RUN.md) |
| 2026-11-22 01:46:48 | security-scan | `10da8d4` | pass | [Phase I6c-2 static checks: tsc, rustfmt, clippy, cargo audit, npm audit gate, licence notices](runs/2026-11-22_014648Z_security-scan_10da8d4/RUN.md) |
| 2026-11-22 01:46:47 | app-unit | `10da8d4` | pass | [Phase I6c-2 app unit tests](runs/2026-11-22_014647Z_app-unit_10da8d4/RUN.md) |
| 2026-11-22 01:46:26 | ui | `10da8d4` | pass | [Phase I6c-2 UI smoke test: Node extensions panel, trust, download, connection to the host (headless Chromium, shipped CS](runs/2026-11-22_014626Z_ui_10da8d4/RUN.md) |
| 2026-11-22 01:46:15 | core | `10da8d4` | pass | [Phase I6c-2 core unit tests (Node extensions install, staged for the host, pinned commit)](runs/2026-11-22_014615Z_core_10da8d4/RUN.md) |
| 2026-11-22 00:42:43 | core | `48f004d` | pass | [Phase I6c-1 core unit tests after the Windows trust-test fix](runs/2026-11-22_004243Z_core_48f004d/RUN.md) |
| 2026-11-21 23:29:48 | security-scan | `f363048` | pass | [Phase I6c-1 static checks (re-run after notices update)](runs/2026-11-21_232948Z_security-scan_f363048/RUN.md) |
| 2026-11-21 23:29:14 | security-scan | `3e0d986` | fail | [Phase I6c-1 static checks: tsc, rustfmt, clippy, cargo audit, npm audit gate, licence notices](runs/2026-11-21_232914Z_security-scan_3e0d986/RUN.md) |
| 2026-11-21 23:28:57 | core | `3e0d986` | pass | [Phase I6c-1 Node extension host core: unit tests](runs/2026-11-21_232857Z_core_3e0d986/RUN.md) |
| 2026-11-21 23:18:29 | security-scan | `caf40d4` | pass | [Phase I6b internet consent static checks: tsc, rustfmt, clippy, cargo audit, npm audit gate, licence notices](runs/2026-11-21_231829Z_security-scan_caf40d4/RUN.md) |
| 2026-11-21 23:18:29 | app-unit | `caf40d4` | pass | [Phase I6b internet consent: app unit tests](runs/2026-11-21_231829Z_app-unit_caf40d4/RUN.md) |
| 2026-11-21 23:18:13 | ui | `caf40d4` | pass | [Phase I6b UI smoke test: internet for web extensions asked once per extension (headless Chromium, shipped CSP)](runs/2026-11-21_231813Z_ui_caf40d4/RUN.md) |
| 2026-11-21 23:18:02 | core | `caf40d4` | pass | [Phase I6b internet consent: core unit tests (ext_net request checks, network grant)](runs/2026-11-21_231802Z_core_caf40d4/RUN.md) |
| 2026-11-21 21:50:28 | security-scan | `fd65ba7` | pass | [Phase I6b static checks: tsc, rustfmt, clippy, cargo audit, npm audit gate, licence notices](runs/2026-11-21_215028Z_security-scan_fd65ba7/RUN.md) |
| 2026-11-21 21:50:28 | app-unit | `fd65ba7` | pass | [Phase I6b app unit tests](runs/2026-11-21_215028Z_app-unit_fd65ba7/RUN.md) |
| 2026-11-21 21:50:16 | ui | `fd65ba7` | pass | [Phase I6b UI smoke test with a web extension in the worker host (headless Chromium, shipped CSP)](runs/2026-11-21_215016Z_ui_fd65ba7/RUN.md) |
| 2026-11-21 21:50:05 | core | `fd65ba7` | pass | [Phase I6b core unit tests (web extensions install, Node and proposed-API extensions refused)](runs/2026-11-21_215005Z_core_fd65ba7/RUN.md) |
| 2026-11-21 20:56:39 | security-scan | `1e284ce` | pass | [Phase I7 static checks: tsc, rustfmt, clippy, cargo audit, npm audit gate, licence notices](runs/2026-11-21_205639Z_security-scan_1e284ce/RUN.md) |
| 2026-11-21 20:56:30 | tf-engine-e2e | `1e284ce` | pass | [Phase I7 end to end: IDE core against a real TandemForge backend (fake Ollama)](runs/2026-11-21_205630Z_tf-engine-e2e_1e284ce/RUN.md) |
| 2026-11-21 20:56:04 | app-unit | `1e284ce` | pass | [Phase I7 app unit tests](runs/2026-11-21_205604Z_app-unit_1e284ce/RUN.md) |
| 2026-11-21 20:55:57 | ui | `1e284ce` | pass | [Phase I7 UI smoke test with TandemForge pairing (headless Chromium, shipped CSP)](runs/2026-11-21_205557Z_ui_1e284ce/RUN.md) |
| 2026-11-21 20:55:45 | core | `1e284ce` | pass | [Phase I7 core unit tests (tandemforge module, TandemForge gateway kind)](runs/2026-11-21_205545Z_core_1e284ce/RUN.md) |
| 2026-11-21 17:35:22 | security-scan | `848b60e` | pass | [Phase I6a static checks: tsc, rustfmt, clippy, cargo audit, npm audit gate, licence notices](runs/2026-11-21_173522Z_security-scan_848b60e/RUN.md) |
| 2026-11-21 17:34:18 | app-unit | `848b60e` | pass | [App unit tests (paths, language ids)](runs/2026-11-21_173418Z_app-unit_848b60e/RUN.md) |
| 2026-11-21 17:34:12 | ui | `848b60e` | pass | [UI smoke test under the shipped CSP, with the new Extensions view checks](runs/2026-11-21_173412Z_ui_848b60e/RUN.md) |
| 2026-11-21 17:33:57 | ovsx-cached | `848b60e` | pass | [Real install path on Open VSX files cached with curl](runs/2026-11-21_173357Z_ovsx-cached_848b60e/RUN.md) |
| 2026-11-21 17:33:47 | core | `848b60e` | pass | [Core unit tests incl. 9 new Open VSX extension tests](runs/2026-11-21_173347Z_core_848b60e/RUN.md) |
| 2026-11-18 01:11:29 | security-scan | `aee787c` | pass | [npm audit gate on app/ and its unit tests before merging PR 15](runs/2026-11-18_011129Z_security-scan_aee787c/RUN.md) |
| 2026-11-17 23:52:09 | security-scan | `dc6d647` | pass | [npm audit gate: unit tests and live gate on app/](runs/2026-11-17_235209Z_security-scan_dc6d647/RUN.md) |
| 2026-11-17 23:29:34 | security-scan | `64acea3` | partial | [npm audit for GHSA-fc5q-39xc-vjpf (picomatch ReDoS)](runs/2026-11-17_232934Z_security-scan_64acea3/RUN.md) |
| 2026-11-17 22:52:40 | ui | `64acea3` | pass | [UI smoke test after adding the docs screenshot script](runs/2026-11-17_225240Z_ui_64acea3/RUN.md) |
| 2026-11-17 22:52:31 | docs-shots | `64acea3` | pass | [IDE documentation screenshots (10) from the built webview with the ui-smoke fake bridge](runs/2026-11-17_225231Z_docs-shots_64acea3/RUN.md) |
| 2026-11-17 19:38:21 | installers | `377af6f` | pass | [Licence gate after regenerating THIRD-PARTY-NOTICES.txt (I5c/I5d crates)](runs/2026-11-17_193821Z_installers_377af6f/RUN.md) |
| 2026-11-17 14:08:46 | windows-containers | `8bba2b4` | pass | [Container runner on the PC with Docker Desktop 29.9.2 at 8bba2b4: core tests and real containers](runs/2026-11-17_140846Z_windows-containers_8bba2b4/RUN.md) |
| 2026-11-17 14:07:53 | security-scan | `104f232` | pass | [cargo audit and npm audit (I5d)](runs/2026-11-17_140753Z_security-scan_104f232/RUN.md) |
| 2026-11-17 14:07:43 | ui-smoke | `104f232` | pass | [Webview tests, build and UI smoke with container runner (I5d)](runs/2026-11-17_140743Z_ui-smoke_104f232/RUN.md) |
| 2026-11-17 14:07:41 | windows-cross | `104f232` | pass | [Core clippy for the Windows target (I5d)](runs/2026-11-17_140741Z_windows-cross_104f232/RUN.md) |
| 2026-11-17 14:07:39 | shell | `104f232` | pass | [Tauri shell fmt and clippy (I5d)](runs/2026-11-17_140739Z_shell_104f232/RUN.md) |
| 2026-11-17 14:07:06 | local-containers | `104f232` | pass | [Real Docker container runs (I5d)](runs/2026-11-17_140706Z_local-containers_104f232/RUN.md) |
| 2026-11-17 14:06:53 | core | `104f232` | pass | [Core fmt, clippy and tests (I5d)](runs/2026-11-17_140653Z_core_104f232/RUN.md) |
| 2026-11-17 13:47:17 | security-scan | `dbbc5cd` | pass | [cargo audit (core, shell) and npm audit](runs/2026-11-17_134717Z_security-scan_dbbc5cd/RUN.md) |
| 2026-11-17 13:47:13 | shell | `dbbc5cd` | pass | [Tauri shell fmt and clippy with the updated lockfile](runs/2026-11-17_134713Z_shell_dbbc5cd/RUN.md) |
| 2026-11-17 13:47:12 | windows-cross | `dbbc5cd` | pass | [Cross clippy of the core for x86_64-pc-windows-msvc (Windows sandbox code)](runs/2026-11-17_134712Z_windows-cross_dbbc5cd/RUN.md) |
| 2026-11-17 13:47:06 | local-toolchains | `dbbc5cd` | pass | [Real toolchains in the Linux sandbox with the corrected cache check](runs/2026-11-17_134706Z_local-toolchains_dbbc5cd/RUN.md) |
| 2026-11-17 13:46:51 | core | `dbbc5cd` | pass | [Core on Linux with the Windows sandbox added (Linux code unchanged in behaviour)](runs/2026-11-17_134651Z_core_dbbc5cd/RUN.md) |
| 2026-11-17 13:46:40 | windows-sandbox | `dbbc5cd` | partial | [Windows local sandbox (AppContainer) on the PC at dbbc5cd: confinement test and real toolchains](runs/2026-11-17_134640Z_windows-sandbox_dbbc5cd/RUN.md) |
| 2026-11-17 13:42:23 | windows-sandbox | `8819a48` | fail | [Second Windows sandbox run on the PC at 8819a48 (excerpt only)](runs/2026-11-17_134223Z_windows-sandbox_8819a48/RUN.md) |
| 2026-11-17 13:34:00 | windows-sandbox | `5b8a053` | fail | [First real run of the Windows local sandbox (AppContainer) on the PC at 5b8a053](runs/2026-11-17_133400Z_windows-sandbox_5b8a053/RUN.md) |
| 2026-11-17 13:23:00 | windows | `a8b439e` | pass | [Windows build and tests of phase I5c (local sandbox, Linux code left out) at a8b439e](runs/2026-11-17_132300Z_windows_a8b439e/RUN.md) |
| 2026-11-17 13:19:37 | security-scan | `e980a8c` | pass | [cargo audit (core, shell) and npm audit](runs/2026-11-17_131937Z_security-scan_e980a8c/RUN.md) |
| 2026-11-17 13:19:28 | ui-smoke | `e980a8c` | pass | [Webview UI smoke with the runner picker and local sandbox card text](runs/2026-11-17_131928Z_ui-smoke_e980a8c/RUN.md) |
| 2026-11-17 13:19:26 | shell | `e980a8c` | pass | [Tauri shell: fmt and clippy with runners_list and run_on](runs/2026-11-17_131926Z_shell_e980a8c/RUN.md) |
| 2026-11-17 13:19:00 | local-toolchains | `e980a8c` | pass | [Real toolchains in the local sandbox (cargo x2, go, npm, make, unittest)](runs/2026-11-17_131900Z_local-toolchains_e980a8c/RUN.md) |
| 2026-11-17 13:18:47 | core | `e980a8c` | pass | [Core: fmt, clippy, tests incl. real-kernel local sandbox confinement](runs/2026-11-17_131847Z_core_e980a8c/RUN.md) |
| 2026-11-17 13:11:35 | live-gateway | `a6170be` | pass | [Live run and test after merging main (cap-std workspace) into PR #9](runs/2026-11-17_131135Z_live-gateway_a6170be/RUN.md) |
| 2026-11-17 13:03:06 | release | `a687f4e` | pass | [IDE PR 6 (installers) with main merged: config parses, merge has no conflict markers](runs/2026-11-17_130306Z_release_a687f4e/RUN.md) |
| 2026-11-17 13:01:13 | windows | `391278c` | pass | [Windows build and tests of phase I5b (Run and test) at 391278c](runs/2026-11-17_130113Z_windows_391278c/RUN.md) |
| 2026-11-17 12:59:53 | live-gateway | `618354d` | pass | [Live run and test against a real P2P-AI gateway, node and sandbox (live_runs)](runs/2026-11-17_125953Z_live-gateway_618354d/RUN.md) |
| 2026-11-17 12:59:44 | security-scan | `618354d` | pass | [cargo audit and npm audit for phase I5b](runs/2026-11-17_125944Z_security-scan_618354d/RUN.md) |
| 2026-11-17 12:59:34 | ui-smoke | `618354d` | pass | [Webview unit tests, build and UI smoke 75 checks incl. Run and test and the approval card](runs/2026-11-17_125934Z_ui-smoke_618354d/RUN.md) |
| 2026-11-17 12:59:32 | shell | `618354d` | pass | [Tauri shell fmt and clippy with run_start and agent_decide](runs/2026-11-17_125932Z_shell_618354d/RUN.md) |
| 2026-11-17 12:59:30 | core | `618354d` | pass | [Core fmt, clippy and tests for phase I5b (runner, agent run tools)](runs/2026-11-17_125930Z_core_618354d/RUN.md) |
| 2026-11-17 12:52:33 | security-scan | `6ebd731` | pass | [OSV lookup of the crates cap-std adds](runs/2026-11-17_125233Z_security-scan_6ebd731/RUN.md) |
| 2026-11-17 12:52:26 | shell | `6ebd731` | invalid | [INVALID (The cloud container has no GTK/WebKit development libraries (gdk-sys build script failed), so the Tauri shell cannot build here. No public function of core changed, so the shell's calls are u](runs/2026-11-17_125226Z_shell_6ebd731/RUN.md) |
| 2026-11-17 12:52:23 | core | `6ebd731` | pass | [Core tests, fmt and clippy after moving workspace file access to cap-std handles](runs/2026-11-17_125223Z_core_6ebd731/RUN.md) |
| 2026-11-17 09:15:18 | windows | `71c6f12` | pass | [Windows core re-run after the real-git test fix (71c6f12)](runs/2026-11-17_091518Z_windows_71c6f12/RUN.md) |
| 2026-11-17 09:13:14 | core | `71c6f12` | pass | [Core fmt, clippy and tests after the Windows-safe real-git test fix](runs/2026-11-17_091314Z_core_71c6f12/RUN.md) |
| 2026-11-17 09:08:45 | windows | `3a1a8bd` | fail | [Windows build and tests of phase I5a (Source Control) at 3a1a8bd](runs/2026-11-17_090845Z_windows_3a1a8bd/RUN.md) |
| 2026-11-17 09:07:57 | security-scan | `86e1c4f` | pass | [cargo audit and npm audit for I5a](runs/2026-11-17_090757Z_security-scan_86e1c4f/RUN.md) |
| 2026-11-17 09:07:46 | ui-smoke | `86e1c4f` | pass | [Webview: UI smoke with the Source Control view](runs/2026-11-17_090746Z_ui-smoke_86e1c4f/RUN.md) |
| 2026-11-17 09:07:45 | shell | `86e1c4f` | pass | [Tauri shell: fmt and clippy with the source control commands](runs/2026-11-17_090745Z_shell_86e1c4f/RUN.md) |
| 2026-11-17 09:07:43 | core | `86e1c4f` | pass | [Core: fmt, clippy and tests with I5a source control](runs/2026-11-17_090743Z_core_86e1c4f/RUN.md) |
| 2026-11-17 08:59:43 | windows | `bfae51f` | pass | [Windows build and tests of phase I4 (bfae51f)](runs/2026-11-17_085943Z_windows_bfae51f/RUN.md) |
| 2026-11-17 08:55:09 | installers | `1b95d91` | pass | [Linux .deb/.rpm bundle of the IDE with the new bundle settings](runs/2026-11-17_085509Z_installers_1b95d91/RUN.md) |
| 2026-11-17 08:55:07 | installers | `1b95d91` | pass | [Licence gate: IDE](runs/2026-11-17_085507Z_installers_1b95d91/RUN.md) |
| 2026-11-17 08:52:25 | live-gateway | `bfae51f` | pass | [Live: IDE core against a real Go gateway, node and sandbox (Autopilot mission)](runs/2026-11-17_085225Z_live-gateway_bfae51f/RUN.md) |
| 2026-11-17 08:23:59 | security-scan | `7e32c2d` | pass | [cargo audit and npm audit for I4](runs/2026-11-17_082359Z_security-scan_7e32c2d/RUN.md) |
| 2026-11-17 08:23:40 | ui-smoke | `7e32c2d` | pass | [Webview: UI smoke with the Missions view](runs/2026-11-17_082340Z_ui-smoke_7e32c2d/RUN.md) |
| 2026-11-17 08:23:40 | shell | `7e32c2d` | pass | [Tauri shell: fmt and clippy with the missions commands](runs/2026-11-17_082340Z_shell_7e32c2d/RUN.md) |
| 2026-11-17 08:23:36 | core | `7e32c2d` | pass | [Core: fmt, clippy and tests with I4 projects sync](runs/2026-11-17_082336Z_core_7e32c2d/RUN.md) |
| 2026-11-17 07:46:10 | windows | `0a3a48f` | partial | [Windows click-through of I2 keychain and I3 chat tools against a local model](runs/2026-11-17_074610Z_windows_0a3a48f/RUN.md) |
| 2026-11-17 07:45:53 | windows | `0a3a48f` | pass | [Windows build and tests of phase I3 (f3cde42, then 0a3a48f with the CRLF fix)](runs/2026-11-17_074553Z_windows_0a3a48f/RUN.md) |
| 2026-11-17 07:13:48 | core | `0a3a48f` | pass | [Core fmt, clippy and tests with the CRLF edit fix](runs/2026-11-17_071348Z_core_0a3a48f/RUN.md) |
| 2026-11-17 06:52:49 | security-scan | `e919fcd` | pass | [cargo audit and npm audit after phase I3 (no new dependencies)](runs/2026-11-17_065249Z_security-scan_e919fcd/RUN.md) |
| 2026-11-17 06:52:40 | ui-smoke | `e919fcd` | pass | [Webview: type check, unit tests, build, UI smoke with tool steps and diff review](runs/2026-11-17_065240Z_ui-smoke_e919fcd/RUN.md) |
| 2026-11-17 06:52:39 | shell | `e919fcd` | pass | [Tauri shell: fmt and clippy with the agent commands](runs/2026-11-17_065239Z_shell_e919fcd/RUN.md) |
| 2026-11-17 06:52:36 | core | `e919fcd` | pass | [Core: fmt, clippy, tests incl. agent tools and pending changes (phase I3)](runs/2026-11-17_065236Z_core_e919fcd/RUN.md) |
| 2026-11-17 06:38:32 | security-scan | `545bdf4` | pass | [cargo audit of both lockfiles after adding ed25519-dalek, base64, getrandom](runs/2026-11-17_063832Z_security-scan_545bdf4/RUN.md) |
| 2026-11-17 06:38:23 | ui-smoke | `545bdf4` | pass | [Webview: type check, unit tests, build, UI smoke with the public gateway list](runs/2026-11-17_063823Z_ui-smoke_545bdf4/RUN.md) |
| 2026-11-17 06:38:21 | shell | `545bdf4` | pass | [Tauri shell: fmt and clippy with the public list commands](runs/2026-11-17_063821Z_shell_545bdf4/RUN.md) |
| 2026-11-17 06:38:19 | core | `545bdf4` | pass | [Core: fmt, clippy, tests incl. shared advert vectors (phase I2b)](runs/2026-11-17_063819Z_core_545bdf4/RUN.md) |
| 2026-11-17 06:20:58 | branding | `ea76006` | pass | [IDE icons verified (run in the P2P-AI repository)](runs/2026-11-17_062058Z_branding_ea76006/RUN.md) |
| 2026-11-17 06:20:16 | security-scan | `bd2763f` | pass | [cargo audit of both lockfiles after adding ureq, serde_json, keyring](runs/2026-11-17_062016Z_security-scan_bd2763f/RUN.md) |
| 2026-11-17 06:20:08 | ui-smoke | `bd2763f` | pass | [Webview type check, unit tests, build and UI smoke (30 checks incl. gateways and chat)](runs/2026-11-17_062008Z_ui-smoke_bd2763f/RUN.md) |
| 2026-11-17 06:20:07 | shell | `bd2763f` | pass | [Tauri shell fmt and clippy with net.rs and keyring](runs/2026-11-17_062007Z_shell_bd2763f/RUN.md) |
| 2026-11-17 06:20:06 | core | `bd2763f` | pass | [Core fmt, clippy, tests with gateways/client/chats (31 tests)](runs/2026-11-17_062006Z_core_bd2763f/RUN.md) |
| 2026-11-17 06:18:00 | windows | `71a1e22` | pass | [Windows build and tests of phase I2a (core 29 tests, webview, shell, release exe)](runs/2026-11-17_061800Z_windows_71a1e22/RUN.md) |
| 2026-11-17 05:51:29 | ui-smoke | `e428736` | pass | [Type check, unit tests, build and UI smoke with the tab-language check](runs/2026-11-17_055129Z_ui-smoke_e428736/RUN.md) |
| 2026-11-17 05:45:00 | windows | `e30cb3e` | pass | [Windows rebuild of the fix (e30cb3e) and manual click-through: 9/9](runs/2026-11-17_054500Z_windows_e30cb3e/RUN.md) |
| 2026-11-17 05:44:04 | ui-smoke | `e30cb3e` | pass | [UI smoke after the blank-window fix (freezePrototype off; test now applies the freeze when configured)](runs/2026-11-17_054404Z_ui-smoke_e30cb3e/RUN.md) |
| 2026-11-17 05:40:00 | windows | `ba63e5c` | fail | [Windows real-window check of ba63e5c: blank window (invalidates the earlier launch-only pass)](runs/2026-11-17_054000Z_windows_ba63e5c/RUN.md) |
| 2026-11-17 05:14:58 | windows | `ba63e5c` | pass | [Windows PC build and tests of phase I1 (core, webview, shell, release exe)](runs/2026-11-17_051458Z_windows_ba63e5c/RUN.md) |
| 2026-11-17 05:00:05 | docs | `70537dc` | pass | [Link check of README and docs](runs/2026-11-17_050005Z_docs_70537dc/RUN.md) |
| 2026-11-17 04:59:33 | security-scan | `fe528ba` | pass | [cargo audit of both Rust lockfiles (RustSec)](runs/2026-11-17_045933Z_security-scan_fe528ba/RUN.md) |
| 2026-11-17 04:58:08 | security-scan | `fe528ba` | pass | [npm audit of the webview dependencies (after the DOMPurify override)](runs/2026-11-17_045808Z_security-scan_fe528ba/RUN.md) |
| 2026-11-17 04:58:06 | ui-smoke | `fe528ba` | pass | [UI smoke: built webview in headless Chromium with a fake workspace, under the shipped CSP](runs/2026-11-17_045806Z_ui-smoke_fe528ba/RUN.md) |
| 2026-11-17 04:57:46 | webview | `fe528ba` | pass | [Webview: type check, unit tests, production build, patched DOMPurify in the bundle](runs/2026-11-17_045746Z_webview_fe528ba/RUN.md) |
| 2026-11-17 04:57:41 | shell | `fe528ba` | pass | [Tauri shell: fmt, clippy and debug build on Linux (WebKitGTK 2.52)](runs/2026-11-17_045741Z_shell_fe528ba/RUN.md) |
| 2026-11-17 04:57:40 | core | `fe528ba` | pass | [Rust core: fmt, clippy and unit tests (path confinement, saves, search)](runs/2026-11-17_045740Z_core_fe528ba/RUN.md) |
<!-- index:end -->
